"""
Ragnarok — stages/stage14_bfla.py
Valhalla Security Labs

Stage 14: Broken Function Level Authorization (BFLA).

HOW BFLA WORKS (and how this stage detects it):
  BFLA is an AUTHORIZATION flaw, not an injection. A "function" (an admin
  endpoint, a privileged API action) is reachable by a principal who should be
  refused. The proof is the server's AUTHORIZATION DECISION — a 2xx (with
  privileged content) where a 401/403 belongs — invoked under reduced privilege.

Detection techniques (OWASP API5:2023 / WSTG-ATHZ-02):
  1. Direct access — request the privileged endpoint as the current low-priv /
     anonymous identity. 2xx + privileged content = missing authz (CWE-862).
  2. Verb / method tampering — authz applied to GET/POST but not HEAD/OPTIONS or
     an unexpected verb (CWE-863). HEAD/OPTIONS run by default; write verbs gated.
  3. Override / trust headers — X-HTTP-Method-Override, X-Original-URL /
     X-Rewrite-URL (front-end vs back-end path-auth mismatch), X-Forwarded-For
     127.0.0.1 (gateway "internal" trust). All GET — read-safe.
  4. Path normalization — case swap, trailing slash, matrix params (;/),
     encoded dot, extension suffix: front-end matches exact path, back-end
     normalizes. All GET — read-safe.

8-step contract (identical to stages 8–13): pull domain + ALL pages (Stage-4
site_mapping first), find privileged functions, test authz under reduced
privilege, (AI agentic loop when enabled) confirm or dead-end, map CWE
285/862/863 + CRT + reward, save to runs/<target>/bfla/<domain>.json, Telegram,
next page, next domain.

SAFETY — detection is NOT held back; irreversible third-party harm is:
  - full_scope.txt host gate before EVERY request; redirects never followed.
  - Read/probe/verb(HEAD,OPTIONS)/header/path techniques run by default.
  - State-changing verbs (POST/PUT/PATCH/DELETE) to privileged endpoints are
    sent ONLY with cfg.bfla.allow_state_changing.
  - never_execute endpoints (account deletion, money movement, wipe) are
    HARD-BLOCKED even with allow_state_changing. The authorization decision is
    the PoC; the scanner never completes an irreversible action against a third
    party's account or funds.
  - AI suggestions are validated against scope + this gate before execution.
"""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse, urlunparse

from lib import ledger, notifier
from lib import crt, findings_io, page_inventory
from lib.normalize import dedupe_urls, normalize_url, url_host
from lib.runner import Runner
from lib.schema import ARTIFACTS


ALLOWED_HOSTS: set[str] = set()
_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


# =============================================================================
# Atomic IO + helpers
# =============================================================================

def _write_text_atomic(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content); fh.flush(); os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
    return path


def _write_json_atomic(path: Path, data: Any) -> Path:
    return _write_text_atomic(path, json.dumps(data, indent=2, default=str) + "\n")


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _resolve_payloads_path(configured: str) -> Path:
    p = Path(configured)
    return p if p.is_absolute() else _project_root() / configured


def _safe_token(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._") or "unknown"


def _body_snippet(body: bytes, length: int = 300) -> str:
    return (body.decode("utf-8", errors="replace")[:length].strip() if body else "")


# =============================================================================
# Scope gate
# =============================================================================

def _load_allowed_hosts(run_dir: Path) -> set[str]:
    p = run_dir / ARTIFACTS.get("full_scope", "full_scope.txt")
    if not p.exists():
        return set()
    return {line.strip().lower().rstrip(".")
            for line in p.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")}


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _is_host_allowed(url: str) -> bool:
    h = _host_from_url(url)
    return bool(h) and h in ALLOWED_HOSTS


# =============================================================================
# Safety gate
# =============================================================================

def _is_never_execute(url: str, never_execute: list[str]) -> bool:
    low = url.lower()
    return any(p and p.lower() in low for p in never_execute)


def _is_safe_bfla_request(method: str, url: str, allow_state_changing: bool,
                          never_execute: list[str]) -> tuple[bool, str]:
    if _is_never_execute(url, never_execute):
        return False, "never_execute_endpoint"
    m = method.upper()
    if m in _SAFE_METHODS:
        return True, "read_safe"
    if allow_state_changing:
        return True, "state_changing_allowed"
    return False, f"write_method_blocked:{m}"


# =============================================================================
# HTTP (no-redirect, body cap)
# =============================================================================

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_opener(verify_tls: bool):
    handlers = [_NoRedirectHandler()]
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _http_request(method: str, url: str, timeout: int, headers: dict,
                  max_body_bytes: int = 10 * 1024 * 1024, verify_tls: bool = True) -> dict:
    req = urllib.request.Request(url, method=method.upper())
    for k, v in (headers or {}).items():
        if v is not None:
            req.add_header(k, v)
    opener = _make_opener(verify_tls)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_body_bytes + 1)
            if len(raw) > max_body_bytes:
                raw = raw[:max_body_bytes]
            return {"ok": True, "status": resp.status, "body": raw,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "url": url, "final_url": resp.geturl(),
                    "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.HTTPError as e:
        raw = b""
        try: raw = e.read(max_body_bytes)
        except Exception: pass
        return {"ok": True, "status": e.code, "body": raw,
                "headers": {k.lower(): v for k, v in (e.headers.items() if e.headers else [])},
                "url": url, "final_url": getattr(e, "url", url),
                "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.URLError as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "final_url": url, "error": str(e.reason), "duration": round(time.time() - t0, 3)}
    except Exception as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "final_url": url, "error": repr(e), "duration": round(time.time() - t0, 3)}


def _build_auth_headers(cfg: dict) -> dict:
    auth = cfg.get("auth", {}) or {}
    if not auth.get("enabled"):
        return {}
    mode = auth.get("mode", "none"); h: dict = {}
    if mode == "bearer_token":
        b = auth.get("bearer_token", {}) or {}
        if b.get("token"):
            h[b.get("header_name", "Authorization")] = f"{b.get('header_prefix', 'Bearer ')}{b['token']}"
    elif mode == "basic":
        b = auth.get("basic", {}) or {}
        if b.get("username") and b.get("password"):
            cred = base64.b64encode(f"{b['username']}:{b['password']}".encode()).decode()
            h["Authorization"] = f"Basic {cred}"
    elif mode == "cookie":
        tok = (auth.get("cookie", {}) or {}).get("value")
        if tok:
            h["Cookie"] = tok
    return h


# =============================================================================
# URL inventory (shared contract + Stage-4 site_mapping)
# =============================================================================

def _load_ffuf_urls(run_dir, host):
    p = run_dir / ARTIFACTS.get("ffuf_dir", "ffuf") / f"{_safe_token(host)}.json"
    if not p.exists(): return []
    try:
        return [str(u) for u in (json.loads(p.read_text(encoding="utf-8")).get("all_urls") or []) if u]
    except Exception: return []


def _load_generic_json_urls(run_dir, host, subdir, extractor):
    base = run_dir / subdir
    if not base.exists(): return []
    out: list[str] = []
    for ext in (".json", ".jsonl"):
        p = base / f"{_safe_token(host)}{ext}"
        if not p.exists(): continue
        try: out.extend(extractor(json.loads(p.read_text(encoding="utf-8"))))
        except Exception: pass
    return out


def _load_katana_urls(run_dir, host):
    base = run_dir / "katana_raw"; out: list[str] = []
    if not base.exists(): return out
    tok = _safe_token(host)
    for ext in ("txt", "jsonl", "json"):
        p = base / f"{tok}.{ext}"
        if not p.exists(): continue
        if ext == "txt":
            out.extend(l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip())
        else:
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line: continue
                try:
                    d = json.loads(line)
                    if isinstance(d, dict):
                        u = d.get("endpoint") or d.get("url") or (d.get("request") or {}).get("endpoint")
                        if u: out.append(str(u))
                    elif isinstance(d, str): out.append(d)
                except json.JSONDecodeError:
                    if ext == "jsonl": out.append(line)
    return out


def _aggregate_url_inventory(run_dir, host, base_url):
    def nikto_ex(data):
        return [str(v.get("url") or v.get("uri") or v.get("path")) for v in
                (data.get("vulnerabilities") or data.get("findings") or []) if isinstance(v, dict) and (v.get("url") or v.get("uri") or v.get("path"))]
    def zap_ex(data):
        out = []
        for site in (data.get("site") or data.get("sites") or []):
            for alert in (site.get("alerts") or []):
                for inst in (alert.get("instances") or []):
                    u = inst.get("uri") or inst.get("url")
                    if u: out.append(str(u))
        return out
    by_source = {
        "ffuf": _load_ffuf_urls(run_dir, host),
        "katana": _load_katana_urls(run_dir, host),
        "nikto": _load_generic_json_urls(run_dir, host, "nikto", nikto_ex),
        "zap": _load_generic_json_urls(run_dir, host, "zap", zap_ex),
        "site_mapping": page_inventory.load_site_mapping_urls(run_dir, host),
    }
    all_urls: list[str] = []
    for u in by_source.values(): all_urls.extend(u)
    if base_url and base_url not in all_urls:
        all_urls.insert(0, base_url)
    return dedupe_urls(all_urls), by_source


# =============================================================================
# Library + privileged-endpoint detection
# =============================================================================

def _load_library(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "techniques": [t for t in (data.get("techniques") or []) if t.get("enabled", True)],
        "priv_paths": [p.lower() for p in (data.get("privileged_path_patterns") or [])],
        "priv_content": [p.lower() for p in (data.get("privileged_content_indicators") or [])],
        "refusal": [p.lower() for p in (data.get("refusal_indicators") or [])],
        "never_execute": list(data.get("never_execute_endpoints") or []),
    }


def _is_privileged_path(url: str, patterns: list[str]) -> Optional[str]:
    path = (urlparse(url).path or "").lower()
    for p in patterns:
        if p in path:
            return p
    return None


def _auth_contexts(cfg: dict) -> list[dict]:
    """Reduced-privilege identities to test with. Anonymous is always included;
    additional low-priv contexts come from cfg.bfla.auth_contexts."""
    ctxs: list[dict] = [{"name": "anonymous", "headers": {}}]
    for c in (cfg.get("bfla", {}) or {}).get("auth_contexts", []) or []:
        if isinstance(c, dict) and c.get("name"):
            ctxs.append({"name": c["name"], "headers": dict(c.get("headers", {}) or {})})
    return ctxs


# =============================================================================
# Classification — is this response privileged, refused, or ambiguous?
# =============================================================================

def _classify_response(resp: dict, lib: dict) -> dict:
    status = resp.get("status")
    body = (resp.get("body") or b"").decode("utf-8", errors="replace")
    low = body.lower()
    # Redirect to a login page (no-redirect opener: see Location header + 3xx)
    loc = (resp.get("headers") or {}).get("location", "")
    login_redirect = bool(status and 300 <= status < 400 and re.search(r"login|signin|auth", str(loc), re.I))
    refused = (status in (401, 403)) or login_redirect or any(r in low for r in lib["refusal"])
    has_priv = any(ind in low for ind in lib["priv_content"])
    is_2xx = bool(status and 200 <= status < 300)
    return {"status": status, "refused": refused, "has_priv_content": has_priv,
            "is_2xx": is_2xx, "login_redirect": login_redirect,
            "priv_hits": [ind for ind in lib["priv_content"] if ind in low][:5]}


def _score_bfla(reduced_cls: dict, technique_kind: str, primary_cls: Optional[dict]) -> dict:
    """Decide confidence that this is BFLA. The reduced-privilege principal
    reaching a privileged function is the signal."""
    indicators: list[str] = []
    score = 0.0
    if reduced_cls["refused"]:
        return {"confidence": "none", "score": 0.0, "indicators": ["refused"], "fp_hit": True}

    if reduced_cls["is_2xx"] and reduced_cls["has_priv_content"]:
        indicators.append(f"priv_content_2xx:{','.join(reduced_cls['priv_hits'][:3])}")
        score += 0.8
    elif reduced_cls["is_2xx"]:
        indicators.append("2xx_no_clear_priv_content")
        score += 0.4

    # Comparison vs a privileged (primary) baseline strengthens the case:
    # same privileged content visible to BOTH the admin and the reduced identity.
    if primary_cls and primary_cls.get("has_priv_content") and reduced_cls["has_priv_content"]:
        indicators.append("matches_privileged_baseline")
        score += 0.2

    if technique_kind in ("method", "header", "path") and reduced_cls["is_2xx"]:
        indicators.append(f"bypass_via_{technique_kind}")
        score += 0.1

    if score >= 0.8:
        conf = "high"
    elif score >= 0.4:
        conf = "medium"
    elif score > 0:
        conf = "low"
    else:
        conf = "none"
    return {"confidence": conf, "score": round(min(score, 1.2), 3),
            "indicators": indicators or ["no_signal"], "fp_hit": False}


def _categorize(confidence: str, fp_hit: bool) -> str:
    if fp_hit: return "FALSE"
    if confidence == "high": return "CONFIRMED"
    if confidence == "medium": return "MEDIUM"
    return "FALSE"


# =============================================================================
# Technique request builders
# =============================================================================

def _path_variant(url: str, variant_tmpl: str) -> str:
    p = urlparse(url)
    path = p.path or "/"
    sub = (variant_tmpl.replace("{{PATH}}", path)
                       .replace("{{PATH_UPPER}}", path.upper()))
    if sub.startswith("/"):
        new_path, _, extra = sub.partition("#")
        return urlunparse((p.scheme, p.netloc, new_path, p.params, p.query, ""))
    # relative tweak -> join
    return urljoin(url, sub)


# =============================================================================
# AI agentic loop
# =============================================================================

def _ai_enabled(cfg: dict) -> tuple[bool, Optional[str]]:
    ai_cfg = cfg.get("ai", {}) or {}
    if str(ai_cfg.get("enabled")) == "false":
        return False, None
    key = ai_cfg.get("api_key") or os.environ.get(ai_cfg.get("api_key_env", "ANTHROPIC_API_KEY"))
    if not key:
        return False, None
    try:
        if ledger.tier(cfg) == "disabled":
            return False, None
    except Exception:
        pass
    return True, key


def _ai_investigate(cfg: dict, runner: Runner, context: dict, ai_state: dict) -> Optional[dict]:
    """AI reads the privileged-endpoint responses under reduced privilege and
    decides BFLA vs not, optionally proposing the next technique to try. The
    caller validates any suggestion against scope + the safety gate."""
    if ai_state["calls"] >= ai_state["max_calls"]:
        return None
    enabled, key = _ai_enabled(cfg)
    if not enabled:
        return None
    try:
        import anthropic
    except ImportError:
        return None
    ai_cfg = cfg.get("ai", {}) or {}
    model = (ai_cfg.get("triage", {}) or {}).get("model") or ai_cfg.get("model", "claude-sonnet-5-6")
    max_tokens = min(int(ai_cfg.get("max_tokens_per_call", 4096)), 900)
    prompt = (
        "You are assisting an AUTHORIZED bug-bounty Broken Function Level Authorization (BFLA) test. "
        "A privileged endpoint was requested under a reduced-privilege identity. Decide whether the "
        "authorization check is missing/bypassed (a privileged function answered a principal that should "
        "be refused), and optionally propose ONE next detection technique. Propose only read-safe steps "
        "(GET/HEAD/OPTIONS verbs, override/trust headers, or a path variant); never propose completing a "
        "destructive action.\n\n"
        f"Endpoint: {context.get('endpoint')}\n"
        f"Reduced identity: {context.get('context_name')}\n"
        f"Technique tried: {context.get('technique')} ({context.get('detail')})\n"
        f"Reduced response status: {context.get('reduced_status')} | refused={context.get('reduced_refused')} | "
        f"priv_content={context.get('reduced_priv')}\n"
        f"Privileged-baseline status: {context.get('primary_status')} | priv_content={context.get('primary_priv')}\n"
        f"Detection indicators: {context.get('indicators')}\n"
        f"Already tried: {context.get('tried')}\n"
        f"Reduced response snippet:\n{context.get('reduced_snippet','')[:400]}\n\n"
        "Return JSON ONLY:\n"
        '{"is_vulnerable": true|false, "confidence": "high"|"medium"|"low"|"none", '
        '"severity": "low"|"medium"|"high"|"critical", '
        '"cwe": "CWE-862|CWE-863|CWE-285", '
        '"crt_category": "bfla_privileged_function|bfla_method_bypass|bfla_header_bypass|bfla_path_bypass", '
        '"reasoning": "<=200 chars", '
        '"next_action": {"technique": "method|header|path", "value": "<verb|HeaderName:Value|path-variant>", "reason": "<=120 chars"} or null}'
    )
    try:
        client = anthropic.Anthropic(api_key=key)
        resp = client.messages.create(model=model, max_tokens=max_tokens,
                                       messages=[{"role": "user", "content": prompt}])
        text = "".join(getattr(b, "text", "") for b in resp.content)
        ai_state["calls"] += 1
        usage = getattr(resp, "usage", None)
        if usage:
            pricing = ai_cfg.get("pricing", {}) or {}
            try:
                ledger.record_spend(cfg, getattr(usage, "input_tokens", 0) or 0,
                                    getattr(usage, "output_tokens", 0) or 0,
                                    pricing.get("input_per_mtok", 2.00),
                                    pricing.get("output_per_mtok", 10.00))
            except Exception:
                pass
        m = re.search(r"\{.*\}", text, re.DOTALL)
        return json.loads(m.group(0)) if m else None
    except Exception as e:
        runner.log_event("bfla", "all", "ai_call_failed", error=str(e))
        return None


def _merge_ai(analysis: dict, decision: dict) -> None:
    if not decision:
        return
    order = {"none": 0, "low": 1, "medium": 2, "high": 3}
    conf = str(decision.get("confidence") or "").lower()
    if decision.get("is_vulnerable") is False and conf in ("none", "low"):
        analysis["confidence"] = "none"; analysis["fp_hit"] = True
    elif conf in order and order[conf] > order.get(str(analysis.get("confidence")), 0):
        analysis["confidence"] = conf
    if decision.get("severity"): analysis["severity"] = decision["severity"]
    if decision.get("cwe"): analysis["cwe"] = decision["cwe"]
    if decision.get("crt_category"): analysis["crt_category"] = decision["crt_category"]
    analysis["ai_reasoning"] = decision.get("reasoning")
    analysis.setdefault("indicators", []).append("ai_reviewed")


# =============================================================================
# Finding + artifacts + telegram
# =============================================================================

def _build_finding(host, counter, endpoint, technique, detail, ctx_name,
                   reduced_resp, analysis, ai_decision) -> dict:
    status = _categorize(analysis["confidence"], analysis.get("fp_hit", False))
    severity = analysis.get("severity") or ("high" if status == "CONFIRMED" else "medium")
    return {
        "finding_id": f"VSL-BFLA-{_safe_token(host)}-{counter:04d}",
        "status": status,
        "url": endpoint,
        "url_clean": endpoint,
        "method": detail if technique == "method" else "GET",
        "injection_point": {"location": "function_endpoint", "name": technique,
                            "original_value": ctx_name, "display": f"{technique}:{detail}"},
        "payload": {
            "raw": f"{technique}={detail} as {ctx_name}",
            "technique": technique, "detail": detail, "context": ctx_name,
            "description": f"Privileged endpoint reached via {technique} ({detail}) under '{ctx_name}'",
        },
        "evidence": {
            "reduced_response": {"status": reduced_resp.get("status"),
                                 "length": len(reduced_resp.get("body") or b""),
                                 "body_snippet": _body_snippet(reduced_resp.get("body") or b"")},
            "indicators": analysis.get("indicators", []),
        },
        "classification": {
            "vulnerability": "Broken Function Level Authorization",
            "cwe": analysis.get("cwe", "CWE-862"),
            "crt_category": analysis.get("crt_category", "bfla_privileged_function"),
            "confidence": analysis["confidence"],
            "severity": severity,
            "probability": round(min(analysis.get("score", 0.0) / 1.2, 0.99), 3),
        },
        "estimated_reward": None,
        "ai_analysis": {"used": ai_decision is not None,
                        "verdict": (ai_decision or {}).get("reasoning"),
                        "agentic": bool((ai_decision or {}).get("_agentic"))},
        "timestamp": time.time(),
    }


def _write_host_artifact(path, host, base_url, stats, findings, url_sources):
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    _write_json_atomic(path, {
        "schema_version": "1.0", "stage": "bfla", "host": host, "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"), "generated_at_epoch": time.time(),
        "summary": {
            "privileged_endpoints_found": stats["priv_endpoints"],
            "endpoints_tested": stats["endpoints_tested"],
            "requests_sent": stats["requests_sent"],
            "ai_iterations": stats["ai_iterations"],
            "findings_total": len(findings), "findings_by_status": by_status,
            "writes_safety_skipped": stats["safety_skipped"],
            "hosts_gated_denied": stats["gated_denials"],
            "duration_seconds": stats["duration_s"], "ai_calls_used": stats["ai_calls"],
        },
        "url_inventory_sources": {k: len(v) for k, v in url_sources.items()},
        "findings": findings, "errors": stats["errors"],
    })


def _format_telegram_summary(run_dir, findings, hosts_processed, duration_s) -> str:
    esc = notifier.escape_html
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    medium = [f for f in findings if f["status"] == "MEDIUM"]
    lines = [
        "⚔️ <b>RAGNAROK // BFLA STAGE COMPLETE</b> ⚔️", "<i>Valhalla Security Labs</i>", "",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"🎯 <b>Hosts scanned:</b> {hosts_processed}",
        f"⏱ <b>Duration:</b> {duration_s:.1f}s",
        f"📊 <b>Findings:</b> {len(confirmed)} CONFIRMED, {len(medium)} MEDIUM",
    ]

    def emit(title, icon, group):
        if not group: return
        lines.append(""); lines.append(f"<b>{icon} {title} ({len(group)})</b>"); lines.append("━" * 22)
        for f in group[:15]:
            url = esc(str(f.get("url") or ""))[:120]
            tech = esc(str(f.get("payload", {}).get("raw") or ""))[:60]
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            conf = esc(str(f.get("classification", {}).get("confidence") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}"
                       if rew.get("available") else rew.get("reason", "n/a"))
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   🔓 <code>{tech}</code>")
            lines.append(f"   🏷 {cwe} • CRT: {crt_disp} • {conf}")
            ai_v = f.get("ai_analysis", {}).get("verdict")
            if ai_v:
                lines.append(f"   🧠 <i>{esc(str(ai_v)[:160])}</i>")
            lines.append(f"   💰 {esc(rew_str)}")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    emit("CONFIRMED", "🔴", confirmed)
    emit("MEDIUM", "🟡", medium)
    if not confirmed and not medium:
        lines.append(""); lines.append("✅ <i>No BFLA authorization gaps confirmed.</i>")
    lines.append(""); lines.append("ᛋ <i>Stage 14 complete. Artifacts in bfla/.</i>")
    return "\n".join(lines)


# =============================================================================
# Per-host scan — the BFLA core + agentic loop
# =============================================================================

def _run_technique(technique, detail, endpoint, ctx_headers, base_headers,
                   timeout, max_body, verify_tls):
    """Return (method, url, headers) for a technique attempt, or None."""
    headers = {**base_headers, **ctx_headers}
    if technique == "direct":
        return "GET", endpoint, headers
    if technique == "method":
        return detail.upper(), endpoint, headers
    if technique == "header":
        # detail is "Name: Value" (Value may contain {{PATH}})
        name, _, val = detail.partition(":")
        name, val = name.strip(), val.strip().replace("{{PATH}}", urlparse(endpoint).path or "/")
        return "GET", endpoint, {**headers, name: val}
    if technique == "path":
        return "GET", _path_variant(endpoint, detail), headers
    return None


def _scan_host(runner, host, base_url, run_dir, cfg, lib, base_headers, scope_snap, ai_state):
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    t0 = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    bl = cfg.get("bfla", {}) or {}
    rate = float(bl.get("rate_limit_seconds", 1.0))
    prof = (cfg.get("profile") or {}).get("active", "balanced")
    mult = float((cfg.get("profile") or {}).get(prof, {}).get("rate_multiplier", 1.0)) or 1.0
    rate = rate / mult if mult > 0 else rate
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", bl.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(bl.get("max_requests_per_host", 400))
    max_endpoints = int(bl.get("max_endpoints_per_host", 60))
    max_ai_iters = int(bl.get("max_ai_iterations", 3))
    allow_state = bool(bl.get("allow_state_changing", False))
    never_execute = lib["never_execute"]

    priv_endpoints = [u for u in urls if _is_privileged_path(u, lib["priv_paths"])]
    priv_endpoints = dedupe_urls(priv_endpoints)[:max_endpoints]

    contexts = _auth_contexts(cfg)              # reduced identities (anon + low-priv)
    primary_headers = _build_auth_headers(cfg)  # researcher's own (privileged?) baseline

    requests_sent = endpoints_tested = ai_iterations = 0
    gated_denials = safety_skipped = 0
    findings: list[dict] = []
    counter = 0
    ai_on, _ = _ai_enabled(cfg)

    for endpoint in priv_endpoints:
        if requests_sent >= max_requests:
            runner.log_event("bfla", host, "cap", reason="max_requests_per_host")
            break
        if not _is_host_allowed(endpoint):
            gated_denials += 1; continue
        safe, reason = runner.guard_host(_host_from_url(endpoint))
        if not safe:
            gated_denials += 1; errors.append({"host": _host_from_url(endpoint), "error": f"guard:{reason}"}); continue

        endpoints_tested += 1

        # Optional privileged baseline (what a privileged response looks like)
        primary_cls = None
        if primary_headers:
            pr = _http_request("GET", endpoint, timeout, primary_headers, max_body, verify_tls)
            requests_sent += 1
            if pr.get("ok"):
                primary_cls = _classify_response(pr, lib)

        endpoint_confirmed = False
        # Build the technique queue (read-safe first)
        queue: list[tuple[str, str, str]] = []  # (technique, detail, context_name)
        for ctx in contexts:
            queue.append(("direct", "GET", ctx["name"]))
        for tech in lib["techniques"]:
            if not tech.get("enabled", True):
                continue
            kind = tech.get("category", "")
            if "method" in kind:
                for verb in tech.get("methods", []):
                    for ctx in contexts:
                        queue.append(("method", verb, ctx["name"]))
            elif "header" in kind:
                for hd in tech.get("headers", []):
                    if isinstance(hd, dict):
                        for k, v in hd.items():
                            for ctx in contexts:
                                queue.append(("header", f"{k}: {v}", ctx["name"]))
            elif "path" in kind:
                for pv in tech.get("path_variants", []):
                    for ctx in contexts:
                        queue.append(("path", pv, ctx["name"]))

        tried: set = set()
        ctx_map = {c["name"]: c["headers"] for c in contexts}
        ai_iters_here = 0

        while queue and requests_sent < max_requests and not endpoint_confirmed:
            technique, detail, ctx_name = queue.pop(0)
            sig = (technique, detail, ctx_name)
            if sig in tried:
                continue
            tried.add(sig)

            built = _run_technique(technique, detail, endpoint,
                                   ctx_map.get(ctx_name, {}), base_headers, timeout, max_body, verify_tls)
            if not built:
                continue
            method, req_url, req_headers = built

            safe_ok, why = _is_safe_bfla_request(method, req_url, allow_state, never_execute)
            if not safe_ok:
                safety_skipped += 1
                runner.log_event("bfla", host, "safety_skip", endpoint=endpoint, method=method, reason=why)
                continue
            if not _is_host_allowed(req_url):
                gated_denials += 1
                continue

            resp = _http_request(method, req_url, timeout, req_headers, max_body, verify_tls)
            requests_sent += 1
            if not resp.get("ok"):
                continue

            reduced_cls = _classify_response(resp, lib)
            analysis = _score_bfla(reduced_cls, technique if technique != "direct" else "direct", primary_cls)
            analysis.setdefault("severity", "high")
            analysis.setdefault("cwe", "CWE-862" if technique in ("direct",) else "CWE-863")
            analysis.setdefault("crt_category",
                                {"direct": "bfla_privileged_function", "method": "bfla_method_bypass",
                                 "header": "bfla_header_bypass", "path": "bfla_path_bypass"}.get(technique, "bfla"))

            # --- Agentic AI loop: review + propose next technique ---
            ai_decision = None
            if ai_on and ai_iters_here < max_ai_iters and ai_state["calls"] < ai_state["max_calls"] and not reduced_cls["refused"]:
                context = {
                    "endpoint": endpoint, "context_name": ctx_name,
                    "technique": technique, "detail": detail,
                    "reduced_status": reduced_cls["status"], "reduced_refused": reduced_cls["refused"],
                    "reduced_priv": reduced_cls["has_priv_content"],
                    "primary_status": (primary_cls or {}).get("status"),
                    "primary_priv": (primary_cls or {}).get("has_priv_content"),
                    "indicators": analysis.get("indicators"), "tried": sorted(str(t) for t in tried)[:20],
                    "reduced_snippet": _body_snippet(resp.get("body") or b"", 400),
                }
                ai_decision = _ai_investigate(cfg, runner, context, ai_state)
                if ai_decision is not None:
                    ai_iters_here += 1; ai_iterations += 1
                    ai_decision["_agentic"] = True
                    _merge_ai(analysis, ai_decision)
                    na = ai_decision.get("next_action") or {}
                    if isinstance(na, dict) and na.get("technique") in ("method", "header", "path"):
                        nt, nv = na["technique"], str(na.get("value") or "")
                        if nv:
                            # Validate the AI's proposed step before queueing it
                            probe = _run_technique(nt, nv, endpoint, ctx_map.get(ctx_name, {}),
                                                   base_headers, timeout, max_body, verify_tls)
                            if probe:
                                pm, pu, _ph = probe
                                ok2, _w = _is_safe_bfla_request(pm, pu, allow_state, never_execute)
                                if ok2 and _is_host_allowed(pu) and (nt, nv, ctx_name) not in tried:
                                    queue.append((nt, nv, ctx_name))
                                    runner.log_event("bfla", host, "ai_next", endpoint=endpoint, technique=nt, value=nv[:40])

            status = _categorize(analysis["confidence"], analysis.get("fp_hit", False))
            if status in ("CONFIRMED", "MEDIUM"):
                counter += 1
                findings.append(_build_finding(host, counter, endpoint, technique, detail,
                                               ctx_name, resp, analysis, ai_decision))
                if status == "CONFIRMED":
                    endpoint_confirmed = True
            if rate > 0:
                time.sleep(rate)

    for f in findings:
        crt.enrich_finding(f, scope_snap)

    return findings, {
        "priv_endpoints": len(priv_endpoints), "endpoints_tested": endpoints_tested,
        "requests_sent": requests_sent, "ai_iterations": ai_iterations,
        "gated_denials": gated_denials, "safety_skipped": safety_skipped,
        "duration_s": round(time.time() - t0, 2), "errors": errors,
        "url_sources": url_sources, "ai_calls": ai_state["calls"],
    }


# =============================================================================
# Entry point
# =============================================================================

def run_stage(runner: Runner, live_scope_path: Path, run_dir: Path,
              cfg: dict, force: bool = False) -> Path:
    run_dir = Path(run_dir)
    result_path = run_dir / "bfla_result.json"
    bfla_dir = run_dir / "bfla"
    bfla_dir.mkdir(parents=True, exist_ok=True)

    global ALLOWED_HOSTS
    ALLOWED_HOSTS = _load_allowed_hosts(run_dir)
    if not ALLOWED_HOSTS:
        raise RuntimeError(f"full_scope.txt not found or empty at {run_dir}. Run stage 1 (scope) first.")

    scope_snap: Optional[dict] = None
    scope_path = run_dir / ARTIFACTS.get("scope_policy", "scope.json")
    if scope_path.exists():
        try: scope_snap = json.loads(scope_path.read_text(encoding="utf-8"))
        except Exception: scope_snap = None

    if not live_scope_path.exists():
        raise FileNotFoundError(f"live_scope.json not found at {live_scope_path} — run stage 2 first")

    bl_cfg = cfg.get("bfla", {}) or {}
    payloads_path = _resolve_payloads_path(bl_cfg.get("payloads_file", "payloads/bfla_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")
    lib = _load_library(payloads_path)
    if not lib["techniques"]:
        _write_json_atomic(result_path, {"error": "no enabled BFLA techniques"})
        return result_path

    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})

    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {"calls": 0, "max_calls": int(ai_cfg.get("max_calls_per_run", 200))}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    hosts_processed = 0
    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url: continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host: continue
        if host not in ALLOWED_HOSTS:
            runner.log_event("bfla", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"}); continue

        out_path = bfla_dir / f"{_safe_token(host)}.json"
        if out_path.exists() and not force:
            runner.log_event("bfla", host, "skip", reason="cached", path=str(out_path)); continue

        try:
            host_findings, stats = _scan_host(runner, host, base_url, run_dir, cfg,
                                              lib, base_headers, scope_snap, ai_state)
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("bfla", host, "error", error=repr(e)); continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])
        # Step 5: persist confirmed/medium findings grouped by CWE -> bfla/<CWE>.json
        findings_io.save_by_cwe(run_dir, "bfla", host_findings)

        hosts_processed += 1
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)
        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")
        processed.append({
            "host": host, "privileged_endpoints": stats["priv_endpoints"],
            "endpoints_tested": stats["endpoints_tested"], "requests_sent": stats["requests_sent"],
            "ai_iterations": stats["ai_iterations"], "writes_safety_skipped": stats["safety_skipped"],
            "findings_confirmed": confirmed, "findings_medium": medium,
            "findings_total": len(host_findings), "duration_seconds": stats["duration_s"],
            "artifact": str(out_path),
        })
        runner.log_event("bfla", host, "complete", priv_endpoints=stats["priv_endpoints"],
                         tested=stats["endpoints_tested"], requests=stats["requests_sent"],
                         ai_iters=stats["ai_iterations"], confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    _write_json_atomic(result_path, {
        "schema_version": "1.0", "stage": "bfla",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"), "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts), "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS), "duration_seconds": stage_duration,
        "totals": {"findings_total": len(all_findings), "findings_by_status": by_status,
                   "ai_calls_used": ai_state["calls"], "ai_calls_budget": ai_state["max_calls"]},
        "technique_library": {"path": str(payloads_path), "techniques": len(lib["techniques"]),
                              "privileged_path_patterns": len(lib["priv_paths"])},
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "safety": {"allow_state_changing": bool(bl_cfg.get("allow_state_changing", False)),
                   "never_executes_irreversible_actions": True},
        "hosts": processed, "errors": all_errors,
    })

    runner.log_event("bfla", "all", "complete", hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"], duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="bfla")

    return result_path
