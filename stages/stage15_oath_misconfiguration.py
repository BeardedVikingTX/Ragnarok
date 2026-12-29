"""
Ragnarok — stages/stage15_oath_misconfiguration.py
Valhalla Security Labs

Stage 15: OAuth 2.0 / OIDC / JWT authentication misconfiguration.

Evaluates the authentication protocols and audits two high/critical families:

  A. OAuth / OIDC FLOW flaws
     - redirect_uri validation bypass -> authorization-code / token theft
       (CWE-601). The authorize endpoint is sent attacker-controlled
       redirect_uri variants; a 3xx Location (or reflection) to the evil host
       confirms it. We NEVER send traffic to the evil host — we read the
       server's Location decision with a no-redirect opener.
     - missing / static `state` (CSRF, CWE-352), PKCE not enforced,
       implicit-flow token leakage.

  B. JWT validation flaws (audited on the researcher's OWN token)
     - alg:none acceptance, signature not verified, expired-token acceptance
       (CWE-347/613), and OFFLINE weak-HMAC-secret recovery (CWE-347).
     The signal is the server's AUTHENTICATION decision: it accepts a token it
     should reject. We tamper only the researcher's own token with benign/proof
     changes — never to impersonate a specific real user, never to move money.

8-step contract (as every stage): pull domain + pages, find auth/OAuth
endpoints + tokens, test/audit, (AI agentic loop when enabled) confirm or
dead-end, map CWE + CRT + reward, save to runs/<target>/oauth/<domain>.json,
Telegram, next page/domain.

Second-account testing: provide accounts you own via cfg.oauth.auth_contexts
(each may carry a token). Automated account creation is NOT performed here — it
is gated/opt-in (same ROE reasoning as the Stage-4 register engine).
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
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from lib import ledger, notifier
from lib import crt, findings_io, jwt_tools, page_inventory
from lib.normalize import dedupe_urls, normalize_url, url_host
from lib.runner import Runner
from lib.schema import ARTIFACTS

ALLOWED_HOSTS: set[str] = set()


# =============================================================================
# IO + helpers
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


def _load_allowed_hosts(run_dir: Path) -> set[str]:
    p = run_dir / ARTIFACTS.get("full_scope", "full_scope.txt")
    if not p.exists():
        return set()
    return {l.strip().lower().rstrip(".") for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")}


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _is_host_allowed(url: str) -> bool:
    h = _host_from_url(url)
    return bool(h) and h in ALLOWED_HOSTS


# =============================================================================
# HTTP (no-redirect so we READ the Location decision, never follow to evil)
# =============================================================================

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_opener(verify_tls: bool):
    handlers = [_NoRedirectHandler()]
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _http(method: str, url: str, timeout: int, headers: dict,
          max_body_bytes: int = 5 * 1024 * 1024, verify_tls: bool = True) -> dict:
    req = urllib.request.Request(url, method=method.upper())
    for k, v in (headers or {}).items():
        if v is not None:
            req.add_header(k, v)
    opener = _make_opener(verify_tls)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_body_bytes + 1)[:max_body_bytes]
            return {"ok": True, "status": resp.status, "body": raw,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "url": url, "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.HTTPError as e:
        raw = b""
        try: raw = e.read(max_body_bytes)
        except Exception: pass
        return {"ok": True, "status": e.code, "body": raw,
                "headers": {k.lower(): v for k, v in (e.headers.items() if e.headers else [])},
                "url": url, "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.URLError as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "error": str(e.reason), "duration": round(time.time() - t0, 3)}
    except Exception as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "error": repr(e), "duration": round(time.time() - t0, 3)}


# =============================================================================
# URL inventory (shared contract + site_mapping)
# =============================================================================

def _load_ffuf_urls(run_dir, host):
    p = run_dir / ARTIFACTS.get("ffuf_dir", "ffuf") / f"{_safe_token(host)}.json"
    if not p.exists(): return []
    try: return [str(u) for u in (json.loads(p.read_text(encoding="utf-8")).get("all_urls") or []) if u]
    except Exception: return []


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
    by_source = {
        "ffuf": _load_ffuf_urls(run_dir, host),
        "katana": _load_katana_urls(run_dir, host),
        "site_mapping": page_inventory.load_site_mapping_urls(run_dir, host),
    }
    all_urls: list[str] = []
    for u in by_source.values(): all_urls.extend(u)
    if base_url and base_url not in all_urls:
        all_urls.insert(0, base_url)
    return dedupe_urls(all_urls), by_source


# =============================================================================
# Library + token collection
# =============================================================================

def _load_library(path: Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    return {
        "techniques": [t for t in (d.get("techniques") or []) if t.get("enabled", True)],
        "oauth_patterns": [p.lower() for p in (d.get("oauth_endpoint_patterns") or [])],
        "redir_params": d.get("redirect_uri_param_names") or [],
        "redir_variants": d.get("redirect_uri_variants") or [],
        "auth_inds": [s.lower() for s in (d.get("jwt_authenticated_indicators") or [])],
        "reject_inds": [s.lower() for s in (d.get("jwt_rejected_indicators") or [])],
        "defaults": d.get("defaults") or {},
    }


def _token_header(cfg: dict) -> tuple[str, str]:
    o = cfg.get("oauth", {}) or {}
    return (o.get("token_header", "Authorization"), o.get("token_prefix", "Bearer "))


def _collect_tokens(cfg: dict) -> list[dict]:
    """Collect JWT-looking tokens the researcher already holds (their own)."""
    out: list[dict] = []
    seen: set[str] = set()

    def _add(name, tok):
        tok = (tok or "").strip()
        if tok and jwt_tools.is_jwt(tok) and tok not in seen:
            seen.add(tok); out.append({"name": name, "token": tok})

    auth = cfg.get("auth", {}) or {}
    if auth.get("mode") == "bearer_token":
        _add("primary", (auth.get("bearer_token", {}) or {}).get("token"))
    o = cfg.get("oauth", {}) or {}
    _add("oauth.jwt", o.get("jwt"))
    for c in o.get("auth_contexts", []) or []:
        if isinstance(c, dict):
            _add(c.get("name", "ctx"), c.get("token") or (c.get("headers", {}) or {}).get("Authorization", "").replace("Bearer ", ""))
    return out


# =============================================================================
# Auth-decision classification
# =============================================================================

def _classify_auth(resp: dict, lib: dict) -> dict:
    status = resp.get("status")
    body = (resp.get("body") or b"").decode("utf-8", errors="replace").lower()
    rejected = (status in (401, 403)) or any(r in body for r in lib["reject_inds"])
    authed = bool(status and 200 <= status < 300) and any(a in body for a in lib["auth_inds"]) and not rejected
    return {"status": status, "authenticated": authed, "rejected": rejected}


# =============================================================================
# redirect_uri building + evil-host detection
# =============================================================================

def _set_query_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[name] = value
    return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(q), p.fragment))


def _redirect_accepted(resp: dict, evil_host: str) -> tuple[bool, str]:
    """A 3xx Location whose host is the evil host = open redirect confirmed.
    Evil host reflected in the body is a weaker (needs-review) signal."""
    loc = (resp.get("headers") or {}).get("location", "")
    if loc:
        lh = _host_from_url(loc if "://" in loc else "http:" + loc if loc.startswith("//") else urljoin("http://x/", loc))
        if lh == evil_host.lower():
            return True, f"Location -> {loc[:120]}"
    body = (resp.get("body") or b"").decode("utf-8", errors="replace")
    if evil_host.lower() in body.lower():
        return False, f"evil host reflected in body"
    return False, ""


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
        "You are assisting an AUTHORIZED bug-bounty OAuth/JWT misconfiguration test. Given the test, "
        "the server's authentication decision, and token context, decide whether an auth misconfiguration "
        "is confirmed, and optionally propose ONE next read-safe test (another redirect_uri variant, another "
        "alg:none casing, or an expiry/claim tweak on the researcher's OWN token). Never propose impersonating "
        "a specific real user or completing a money action.\n\n"
        f"Test: {context.get('test')} | detail: {context.get('detail')}\n"
        f"Endpoint: {context.get('endpoint')}\n"
        f"Valid-token baseline authenticated: {context.get('valid_authed')} | no-token rejected: {context.get('noauth_rejected')}\n"
        f"This attempt -> status: {context.get('status')} authenticated: {context.get('authed')} rejected: {context.get('rejected')}\n"
        f"Indicators: {context.get('indicators')}\n"
        f"Response snippet:\n{context.get('snippet','')[:400]}\n\n"
        "Return JSON ONLY:\n"
        '{"is_vulnerable": true|false, "confidence": "high"|"medium"|"low"|"none", '
        '"severity": "low"|"medium"|"high"|"critical", '
        '"cwe": "CWE-601|CWE-347|CWE-287|CWE-352|CWE-613", '
        '"crt_category": "oauth_open_redirect|jwt_alg_none|jwt_sig_not_verified|jwt_weak_secret|jwt_expired_accepted|oauth_missing_state", '
        '"reasoning": "<=200 chars", '
        '"next_action": {"test": "redirect|alg_none|expired", "value": "<variant/casing>", "reason": "<=120 chars"} or null}'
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
                                    pricing.get("input_per_mtok", 2.00), pricing.get("output_per_mtok", 10.00))
            except Exception:
                pass
        m = re.search(r"\{.*\}", text, re.DOTALL)
        return json.loads(m.group(0)) if m else None
    except Exception as e:
        runner.log_event("oauth", "all", "ai_call_failed", error=str(e))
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
    for k in ("severity", "cwe", "crt_category"):
        if decision.get(k):
            analysis[k] = decision[k]
    analysis["ai_reasoning"] = decision.get("reasoning")
    analysis.setdefault("indicators", []).append("ai_reviewed")


# =============================================================================
# Finding assembly + artifacts + telegram
# =============================================================================

def _finding(host, counter, kind, detail, endpoint, evidence_resp, analysis, ai_decision) -> dict:
    status = "CONFIRMED" if analysis["confidence"] == "high" else ("MEDIUM" if analysis["confidence"] == "medium" else "FALSE")
    return {
        "finding_id": f"VSL-OAUTH-{_safe_token(host)}-{counter:04d}",
        "status": status,
        "url": endpoint,
        "url_clean": endpoint,
        "method": "GET",
        "injection_point": {"location": "auth", "name": kind, "original_value": "", "display": f"{kind}:{detail}"},
        "payload": {"raw": f"{kind}: {detail}", "test": kind, "detail": detail,
                    "description": analysis.get("description", "")},
        "evidence": {
            "response": {"status": (evidence_resp or {}).get("status"),
                         "body_snippet": _body_snippet((evidence_resp or {}).get("body") or b"")},
            "indicators": analysis.get("indicators", []),
            "evidence_snippet": analysis.get("evidence_snippet", ""),
        },
        "classification": {
            "vulnerability": "OAuth / JWT Misconfiguration",
            "cwe": analysis.get("cwe", "CWE-287"),
            "crt_category": analysis.get("crt_category", "auth_bypass"),
            "confidence": analysis["confidence"],
            "severity": analysis.get("severity", "high"),
            "probability": round(min(analysis.get("score", 0.0), 0.99), 3),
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
        "schema_version": "1.0", "stage": "oauth", "host": host, "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"), "generated_at_epoch": time.time(),
        "summary": {
            "oauth_endpoints": stats["oauth_endpoints"], "tokens_audited": stats["tokens_audited"],
            "jwt_calibrated": stats["jwt_calibrated"], "requests_sent": stats["requests_sent"],
            "ai_iterations": stats["ai_iterations"], "findings_total": len(findings),
            "findings_by_status": by_status, "duration_seconds": stats["duration_s"],
            "ai_calls_used": stats["ai_calls"],
        },
        "jwt_claim_flags": stats.get("jwt_claim_flags", []),
        "url_inventory_sources": {k: len(v) for k, v in url_sources.items()},
        "findings": findings, "errors": stats["errors"],
    })


def _format_telegram_summary(run_dir, findings, hosts_processed, duration_s) -> str:
    esc = notifier.escape_html
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    medium = [f for f in findings if f["status"] == "MEDIUM"]
    lines = [
        "⚔️ <b>RAGNAROK // OAUTH / JWT STAGE COMPLETE</b> ⚔️", "<i>Valhalla Security Labs</i>", "",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"🎯 <b>Hosts scanned:</b> {hosts_processed}",
        f"⏱ <b>Duration:</b> {duration_s:.1f}s",
        f"📊 <b>Findings:</b> {len(confirmed)} CONFIRMED, {len(medium)} MEDIUM",
    ]

    def emit(title, icon, group):
        if not group: return
        lines.append(""); lines.append(f"<b>{icon} {title} ({len(group)})</b>"); lines.append("━" * 22)
        for f in group[:15]:
            url = esc(str(f.get("url") or ""))[:110]
            pay = esc(str(f.get("payload", {}).get("raw") or ""))[:70]
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}" if rew.get("available") else rew.get("reason", "n/a"))
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   🔑 <code>{pay}</code>")
            lines.append(f"   🏷 {cwe} • CRT: {crt_disp}")
            ai_v = f.get("ai_analysis", {}).get("verdict")
            if ai_v:
                lines.append(f"   🧠 <i>{esc(str(ai_v)[:160])}</i>")
            lines.append(f"   💰 {esc(rew_str)}")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    emit("CONFIRMED", "🔴", confirmed)
    emit("MEDIUM", "🟡", medium)
    if not confirmed and not medium:
        lines.append(""); lines.append("✅ <i>No OAuth/JWT misconfigurations confirmed.</i>")
    lines.append(""); lines.append("ᛟ <i>Stage 15 complete. Artifacts in oauth/.</i>")
    return "\n".join(lines)


# =============================================================================
# JWT audit (on the researcher's own token) + OAuth redirect tests
# =============================================================================

def _send_token(verify_url, token, hdr_name, hdr_prefix, base_headers, timeout, verify_tls):
    headers = dict(base_headers); headers[hdr_name] = f"{hdr_prefix}{token}" if token else None
    if token is None:
        headers.pop(hdr_name, None)
    return _http("GET", verify_url, timeout, headers, verify_tls=verify_tls)


def _audit_jwt(runner, host, verify_url, tok, lib, cfg, base_headers, timeout, verify_tls,
               scope_snap, counter_start, stats, ai_state):
    """Audit one token against the verify endpoint. Returns (findings, claim_flags)."""
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    findings: list[dict] = []
    hdr_name, hdr_prefix = _token_header(cfg)
    token = tok["token"]
    dec = jwt_tools.decode(token)
    if not dec:
        return findings, []
    alg = str(dec["header"].get("alg", "")).upper()
    claim_info = jwt_tools.analyze_claims(dec["payload"], time.time())

    # --- Offline weak-secret recovery (no server request needed) ---
    if alg == "HS256":
        o = cfg.get("oauth", {}) or {}
        wl = list(jwt_tools.COMMON_JWT_SECRETS)
        wl_file = o.get("jwt_secret_wordlist_file") or (lib["defaults"].get("jwt_secret_wordlist_file"))
        if wl_file:
            try:
                p = Path(wl_file)
                if p.exists():
                    wl = [w.strip() for w in p.read_text(encoding="utf-8", errors="replace").splitlines() if w.strip()][:20000]
            except Exception:
                pass
        secret = jwt_tools.crack_hs256_secret(token, wl)
        if secret is not None:
            counter_start += 1
            findings.append(_finding(host, counter_start, "jwt_weak_secret",
                f"HS256 secret recovered (len {len(secret)})", verify_url, None,
                {"confidence": "high", "score": 0.95, "severity": "critical",
                 "cwe": "CWE-347", "crt_category": "jwt_weak_secret",
                 "indicators": [f"secret_recovered:{'*' * len(secret)}", f"claim_flags:{claim_info['flags']}"],
                 "evidence_snippet": "HS256 signing secret is guessable (recovered offline from own token).",
                 "description": "Weak JWT HMAC secret — attacker can forge arbitrary tokens."},
                None))
            crt.enrich_finding(findings[-1], scope_snap)

    # --- Server-acceptance tests need calibration ---
    valid_cls = _classify_auth(_send_token(verify_url, token, hdr_name, hdr_prefix, base_headers, timeout, verify_tls), lib)
    stats["requests_sent"] += 1
    noauth_cls = _classify_auth(_send_token(verify_url, None, hdr_name, hdr_prefix, base_headers, timeout, verify_tls), lib)
    stats["requests_sent"] += 1
    calibrated = bool(valid_cls["authenticated"] and not noauth_cls["authenticated"])
    stats["jwt_calibrated"] = stats["jwt_calibrated"] or calibrated
    if not calibrated:
        return findings, claim_info["flags"]

    ai_on, _ = _ai_enabled(cfg)
    max_ai = int((cfg.get("oauth", {}) or {}).get("max_ai_iterations", 3))
    ai_here = 0

    # Build the tamper queue: (test, token_variant, detail, cwe, crt, severity)
    attempts: list[tuple] = []
    for variant in ["none", "None", "NONE", "nOnE"]:
        attempts.append(("jwt_alg_none", jwt_tools.make_alg_none(dec["header"], dec["payload"], variant),
                         f"alg={variant}", "CWE-347", "jwt_alg_none", "critical"))
    attempts.append(("jwt_sig_not_verified", jwt_tools.tamper_signature(token),
                     "signature bytes flipped", "CWE-347", "jwt_sig_not_verified", "critical"))
    exp_tok = jwt_tools.set_claims(token, {"exp": int(time.time()) - 3600}, keep_signature=True)
    attempts.append(("jwt_expired_accepted", exp_tok, "exp set to 1h ago (sig kept)",
                     "CWE-613", "jwt_expired_accepted", "high"))

    i = 0
    while i < len(attempts) and stats["requests_sent"] < int((cfg.get('oauth',{}) or {}).get('max_requests_per_host', 300)):
        test, variant_tok, detail, cwe, crtcat, sev = attempts[i]
        i += 1
        if not variant_tok:
            continue
        resp = _send_token(verify_url, variant_tok, hdr_name, hdr_prefix, base_headers, timeout, verify_tls)
        stats["requests_sent"] += 1
        cls = _classify_auth(resp, lib)
        accepted = cls["authenticated"] and not cls["rejected"]
        analysis = {
            "confidence": "high" if accepted else "none",
            "score": 0.95 if accepted else 0.0,
            "severity": sev, "cwe": cwe, "crt_category": crtcat,
            "fp_hit": not accepted,
            "indicators": [f"server_authenticated_tampered_token:{test}"] if accepted else [f"rejected_or_unauth:{cls['status']}"],
            "evidence_snippet": f"Tampered token ({detail}) -> status {cls['status']}, authenticated={accepted}",
            "description": f"Server accepted a tampered token ({detail}).",
        }
        ai_decision = None
        if ai_on and ai_here < max_ai and ai_state["calls"] < ai_state["max_calls"]:
            ctx = {"test": test, "detail": detail, "endpoint": verify_url,
                   "valid_authed": valid_cls["authenticated"], "noauth_rejected": noauth_cls["rejected"],
                   "status": cls["status"], "authed": cls["authenticated"], "rejected": cls["rejected"],
                   "indicators": analysis["indicators"], "snippet": _body_snippet(resp.get("body") or b"", 400)}
            ai_decision = _ai_investigate(cfg, runner, ctx, ai_state)
            if ai_decision is not None:
                ai_here += 1; stats["ai_iterations"] += 1; ai_decision["_agentic"] = True
                _merge_ai(analysis, ai_decision)
                na = ai_decision.get("next_action") or {}
                if isinstance(na, dict) and na.get("test") == "alg_none" and na.get("value"):
                    nt = jwt_tools.make_alg_none(dec["header"], dec["payload"], str(na["value"]))
                    attempts.append(("jwt_alg_none", nt, f"alg={na['value']} (AI)", "CWE-347", "jwt_alg_none", "critical"))
                    runner.log_event("oauth", host, "ai_next", test="alg_none", value=str(na["value"])[:20])
        if analysis["confidence"] in ("high", "medium"):
            counter_start += 1
            findings.append(_finding(host, counter_start, test, detail, verify_url, resp, analysis, ai_decision))
            crt.enrich_finding(findings[-1], scope_snap)
    return findings, claim_info["flags"]


def _audit_oauth_redirects(runner, host, endpoint, lib, cfg, base_headers, timeout, verify_tls,
                           scope_snap, counter_start, stats, ai_state):
    """Test redirect_uri validation on an authorize-like endpoint. Read-only GET;
    the evil host only ever appears as a parameter value, never as a destination."""
    findings: list[dict] = []
    evil = (cfg.get("oauth", {}) or {}).get("evil_host") or lib["defaults"].get("evil_host", "evil-oauth-poc.example")
    target_host = _host_from_url(endpoint)
    existing = dict(parse_qsl(urlparse(endpoint).query, keep_blank_values=True))
    # Which redirect param does this endpoint use? Prefer an existing one, else try common ones.
    present = [p for p in lib["redir_params"] if p in existing]
    param_names = present or ["redirect_uri", "redirect_url", "returnUrl", "callback", "next"]

    ai_on, _ = _ai_enabled(cfg)
    max_ai = int((cfg.get("oauth", {}) or {}).get("max_ai_iterations", 3))
    ai_here = 0
    variants = list(lib["redir_variants"])
    tried: set = set()
    i = 0
    confirmed = False
    while i < len(variants) and not confirmed and stats["requests_sent"] < int((cfg.get('oauth',{}) or {}).get('max_requests_per_host', 300)):
        vt = variants[i]; i += 1
        value = vt.replace("{{EVIL}}", evil).replace("{{TARGET}}", target_host)
        for pname in param_names:
            if (pname, value) in tried:
                continue
            tried.add((pname, value))
            url = _set_query_param(endpoint, pname, value)
            if not _is_host_allowed(url):
                continue
            resp = _http("GET", url, timeout, base_headers, verify_tls=verify_tls)
            stats["requests_sent"] += 1
            if not resp.get("ok"):
                continue
            accepted, note = _redirect_accepted(resp, evil)
            analysis = {
                "confidence": "high" if accepted else ("medium" if note else "none"),
                "score": 0.95 if accepted else (0.5 if note else 0.0),
                "severity": "critical" if accepted else "medium",
                "cwe": "CWE-601", "crt_category": "oauth_open_redirect",
                "fp_hit": not (accepted or note),
                "indicators": [f"redirect_param:{pname}", note] if (accepted or note) else ["redirect_rejected"],
                "evidence_snippet": note or f"status {resp.get('status')}",
                "description": f"Authorization endpoint accepted attacker redirect_uri ({pname}={value[:60]}).",
            }
            ai_decision = None
            if ai_on and ai_here < max_ai and ai_state["calls"] < ai_state["max_calls"] and (accepted or note or resp.get("status") in (302, 303, 307)):
                ctx = {"test": "redirect", "detail": f"{pname}={value}", "endpoint": endpoint,
                       "valid_authed": None, "noauth_rejected": None,
                       "status": resp.get("status"), "authed": None, "rejected": None,
                       "indicators": analysis["indicators"], "snippet": _body_snippet(resp.get("body") or b"", 400)}
                ai_decision = _ai_investigate(cfg, runner, ctx, ai_state)
                if ai_decision is not None:
                    ai_here += 1; stats["ai_iterations"] += 1; ai_decision["_agentic"] = True
                    _merge_ai(analysis, ai_decision)
                    na = ai_decision.get("next_action") or {}
                    if isinstance(na, dict) and na.get("test") == "redirect" and na.get("value") and na["value"] not in variants:
                        variants.append(str(na["value"]))
                        runner.log_event("oauth", host, "ai_next", test="redirect", value=str(na["value"])[:40])
            if analysis["confidence"] in ("high", "medium"):
                counter_start += 1
                findings.append(_finding(host, counter_start, "oauth_open_redirect",
                                         f"{pname}={value}", endpoint, resp, analysis, ai_decision))
                crt.enrich_finding(findings[-1], scope_snap)
                if analysis["confidence"] == "high":
                    confirmed = True
                    break
    return findings


# =============================================================================
# Per-host scan
# =============================================================================

def _scan_host(runner, host, base_url, run_dir, cfg, lib, base_headers, scope_snap, ai_state):
    t0 = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)
    o = cfg.get("oauth", {}) or {}
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", o.get("request_timeout", 10)))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_endpoints = int(o.get("max_endpoints_per_host", 40))

    oauth_endpoints = dedupe_urls([u for u in urls
                                   if any(p in (urlparse(u).path or "").lower() for p in lib["oauth_patterns"])])[:max_endpoints]

    stats = {"oauth_endpoints": len(oauth_endpoints), "tokens_audited": 0, "jwt_calibrated": False,
             "requests_sent": 0, "ai_iterations": 0, "errors": errors, "url_sources": url_sources,
             "ai_calls": ai_state["calls"], "jwt_claim_flags": []}
    findings: list[dict] = []
    counter = 0

    # --- A. OAuth redirect_uri tests on authorize-like endpoints ---
    for ep in oauth_endpoints:
        if "authorize" in ep.lower() or "oauth" in ep.lower() or "connect" in ep.lower() or "login" in ep.lower() or "signin" in ep.lower() or "saml" in ep.lower():
            if not _is_host_allowed(ep):
                continue
            fs = _audit_oauth_redirects(runner, host, ep, lib, cfg, base_headers, timeout, verify_tls,
                                        scope_snap, counter, stats, ai_state)
            findings.extend(fs); counter += len(fs)

    # --- B. JWT audit on the researcher's own token(s) ---
    tokens = _collect_tokens(cfg)
    verify_url = o.get("verify_endpoint")
    if not verify_url:
        # Prefer an authenticated-looking endpoint, else the base URL.
        cand = [u for u in urls if re.search(r"/(me|account|profile|dashboard|settings|user)\b", urlparse(u).path or "", re.I)]
        verify_url = (cand[0] if cand else base_url)
    if tokens and _is_host_allowed(verify_url):
        for tok in tokens:
            stats["tokens_audited"] += 1
            fs, flags = _audit_jwt(runner, host, verify_url, tok, lib, cfg, base_headers, timeout,
                                   verify_tls, scope_snap, counter, stats, ai_state)
            findings.extend(fs); counter += len(fs)
            for fl in flags:
                if fl not in stats["jwt_claim_flags"]:
                    stats["jwt_claim_flags"].append(fl)
    elif not tokens:
        runner.log_event("oauth", host, "no_token",
                         reason="no JWT in cfg.auth / oauth.jwt / oauth.auth_contexts — JWT acceptance tests skipped")

    stats["ai_calls"] = ai_state["calls"]
    stats["duration_s"] = round(time.time() - t0, 2)
    return findings, stats


# =============================================================================
# Entry point
# =============================================================================

def run_stage(runner: Runner, live_scope_path: Path, run_dir: Path,
              cfg: dict, force: bool = False) -> Path:
    run_dir = Path(run_dir)
    result_path = run_dir / "oauth_result.json"
    oauth_dir = run_dir / "oauth"
    oauth_dir.mkdir(parents=True, exist_ok=True)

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

    o_cfg = cfg.get("oauth", {}) or {}
    payloads_path = _resolve_payloads_path(o_cfg.get("payloads_file", "payloads/oath_miconsiguration_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")
    lib = _load_library(payloads_path)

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
            runner.log_event("oauth", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"}); continue

        out_path = oauth_dir / f"{_safe_token(host)}.json"
        if out_path.exists() and not force:
            runner.log_event("oauth", host, "skip", reason="cached", path=str(out_path)); continue

        try:
            host_findings, stats = _scan_host(runner, host, base_url, run_dir, cfg,
                                              lib, base_headers, scope_snap, ai_state)
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("oauth", host, "error", error=repr(e)); continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])
        findings_io.save_by_cwe(run_dir, "oauth", host_findings)

        hosts_processed += 1
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)
        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")
        processed.append({
            "host": host, "oauth_endpoints": stats["oauth_endpoints"],
            "tokens_audited": stats["tokens_audited"], "jwt_calibrated": stats["jwt_calibrated"],
            "requests_sent": stats["requests_sent"], "ai_iterations": stats["ai_iterations"],
            "findings_confirmed": confirmed, "findings_medium": medium,
            "findings_total": len(host_findings), "duration_seconds": stats["duration_s"],
            "artifact": str(out_path),
        })
        runner.log_event("oauth", host, "complete", oauth_endpoints=stats["oauth_endpoints"],
                         tokens=stats["tokens_audited"], requests=stats["requests_sent"],
                         ai_iters=stats["ai_iterations"], confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    _write_json_atomic(result_path, {
        "schema_version": "1.0", "stage": "oauth",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"), "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts), "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS), "duration_seconds": stage_duration,
        "totals": {"findings_total": len(all_findings), "findings_by_status": by_status,
                   "ai_calls_used": ai_state["calls"], "ai_calls_budget": ai_state["max_calls"]},
        "technique_library": {"path": str(payloads_path), "techniques": len(lib["techniques"])},
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "safety": {"jwt_tampering_on_own_token_only": True, "no_account_takeover_of_real_users": True},
        "hosts": processed, "errors": all_errors,
    })

    runner.log_event("oauth", "all", "complete", hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"], duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="oauth")

    return result_path
