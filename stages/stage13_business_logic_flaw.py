"""
Ragnarok — stages/stage13_business_logic_flow.py
Valhalla Security Labs

Stage 13: Business Logic Flaw audit — the highest-skill, highest-payout class.

Follows the exact 8-step contract of stages 8–12:
  1. Pull the domain + ALL pages discovered by prior tools (Stage-4 site_mapping
     first, then ffuf/katana/nuclei/nikto/zap) — gated by full_scope.txt.
  2. Enumerate each page's injectable surfaces (URL params, form fields, cookies).
  3. Tamper business-value parameters (price→0, quantity→negative, workflow→
     'completed', role→'admin', inject hidden params) and read the response.
     When AI is enabled, an AGENTIC INVESTIGATION LOOP drives the exploration:
     the model reads each baseline/tamper response, decides whether the logic was
     bypassed, and proposes the next safe value to try — the script validates that
     proposal against scope + the safety gate before sending it, then feeds the
     result back. The AI understands; the script decides and executes.
  4. Map CWE (472/840/841/639) + HackerOne CRT rating with a numeric score, and
     pull the reward estimate from scope.json.
  5. IF vulnerability == True -> save under bizlogic/<CWE>.json (+ per-host file).
  6. Telegram dispatch with everything discovered.
  7. Next page. 8. Next domain.

SAFETY — this stage can touch state, so it is deliberately non-committing:
  - full_scope.txt host gate before EVERY request; redirects never followed.
  - It NEVER completes a purchase, payment, transfer, or deletion. Any URL whose
    path matches payloads' destructive_endpoint_patterns, and any non-GET method,
    is skipped unless cfg.bizlogic.allow_state_changing is explicitly true.
  - The proof-of-concept is that a tampered value is ACCEPTED/REFLECTED — not that
    it was abused. The AI's suggested next step is validated (same host, same page,
    safe method, non-destructive endpoint) before execution; AI output is data,
    never a command to obey blindly.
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
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from lib import ledger, notifier
from lib import crt, findings_io, page_inventory
from lib.normalize import dedupe_urls, normalize_url, url_host
from lib.runner import Runner
from lib.schema import ARTIFACTS


# =============================================================================
# Constants
# =============================================================================

ALLOWED_HOSTS: set[str] = set()

_SET_COOKIE_RE = re.compile(r"(?:^|,\s*)([A-Za-z0-9_\-]+)=([^;,\r\n]*)")
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INPUT_RE = re.compile(r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_SELECT_RE = re.compile(r"""<select\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)

_RAW_SCORE_CAP = 1.5


# =============================================================================
# Utilities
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
# Scope gate (identical contract to stages 8–12)
# =============================================================================

def _load_allowed_hosts(run_dir: Path) -> set[str]:
    p = run_dir / ARTIFACTS.get("full_scope", "full_scope.txt")
    if not p.exists():
        return set()
    return {
        line.strip().lower().rstrip(".")
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }


def _host_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _is_host_allowed(url: str) -> bool:
    h = _host_from_url(url)
    return bool(h) and h in ALLOWED_HOSTS


# =============================================================================
# Safety gate — never complete a purchase / payment / transfer
# =============================================================================

def _endpoint_is_destructive(url: str, patterns: list[str]) -> bool:
    low = (urlparse(url).path or "").lower()
    full = url.lower()
    return any(pat and (pat.lower() in low or pat.lower() in full) for pat in patterns)


def _is_safe_request(method: str, url: str, allow_state_changing: bool,
                     destructive_patterns: list[str]) -> tuple[bool, str]:
    """Decide whether we may send this tamper. Returns (ok, reason)."""
    if allow_state_changing:
        return True, "state_changing_allowed"
    if method.upper() not in ("GET", "HEAD"):
        return False, f"non_get_method_blocked:{method}"
    if _endpoint_is_destructive(url, destructive_patterns):
        return False, "destructive_endpoint_blocked"
    return True, "ok"


# =============================================================================
# HTTP layer (no-redirect, body cap)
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


def _build_auth_headers(cfg: dict) -> dict:
    auth = cfg.get("auth", {}) or {}
    if not auth.get("enabled"):
        return {}
    mode = auth.get("mode", "none")
    h: dict = {}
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


def _http_request(method: str, url: str, timeout: int, headers: dict,
                  body: Optional[bytes] = None,
                  max_body_bytes: int = 10 * 1024 * 1024,
                  verify_tls: bool = True) -> dict:
    req = urllib.request.Request(url, method=method, data=body)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    opener = _make_opener(verify_tls)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_body_bytes + 1)
            truncated = len(raw) > max_body_bytes
            if truncated:
                raw = raw[:max_body_bytes]
            return {"ok": True, "status": resp.status, "body": raw,
                    "headers": dict(resp.headers), "url": url, "final_url": resp.geturl(),
                    "redirected": resp.geturl() != url, "truncated": truncated,
                    "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.HTTPError as e:
        raw = b""
        try: raw = e.read(max_body_bytes)
        except Exception: pass
        return {"ok": True, "status": e.code, "body": raw,
                "headers": dict(e.headers) if e.headers else {}, "url": url,
                "final_url": getattr(e, "url", url), "redirected": False,
                "truncated": False, "error": None, "duration": round(time.time() - t0, 3)}
    except urllib.error.URLError as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "final_url": url, "redirected": False, "truncated": False,
                "error": str(e.reason), "duration": round(time.time() - t0, 3)}
    except Exception as e:
        return {"ok": False, "status": None, "body": b"", "headers": {}, "url": url,
                "final_url": url, "redirected": False, "truncated": False,
                "error": repr(e), "duration": round(time.time() - t0, 3)}


# =============================================================================
# URL inventory aggregation (shared contract + Stage-4 site_mapping)
# =============================================================================

def _load_ffuf_urls(run_dir: Path, host: str) -> list[str]:
    p = run_dir / ARTIFACTS.get("ffuf_dir", "ffuf") / f"{_safe_token(host)}.json"
    if not p.exists(): return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return [str(u) for u in (data.get("all_urls") or []) if u]
    except Exception: return []


def _load_katana_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "katana_raw"
    if not base.exists(): return []
    tok = _safe_token(host); urls: list[str] = []
    for ext in ("txt", "jsonl", "json"):
        p = base / f"{tok}.{ext}"
        if not p.exists(): continue
        if ext == "txt":
            urls.extend(l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip())
        elif ext == "jsonl":
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line: continue
                try:
                    d = json.loads(line)
                    if isinstance(d, dict):
                        u = d.get("endpoint") or d.get("url") or (d.get("request") or {}).get("endpoint")
                        if u: urls.append(str(u))
                    elif isinstance(d, str): urls.append(d)
                except json.JSONDecodeError: urls.append(line)
        else:
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, str): urls.append(item)
                        elif isinstance(item, dict) and (item.get("endpoint") or item.get("url")):
                            urls.append(str(item.get("endpoint") or item.get("url")))
            except Exception: pass
    return urls


def _load_nuclei_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "nuclei"
    if not base.exists(): return []
    urls: list[str] = []
    for p in (base / f"{_safe_token(host)}.jsonl", base / f"{_safe_token(host)}.json",
              base / "results.jsonl", base / "results.json"):
        if not p.exists(): continue
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line: continue
            try:
                d = json.loads(line)
                if isinstance(d, dict):
                    m = str(d.get("matched-at") or d.get("host") or d.get("url") or "")
                    if host in m or _host_from_url(m) == host.lower():
                        urls.append(m)
            except json.JSONDecodeError: pass
    return urls


def _load_nikto_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "nikto"
    if not base.exists(): return []
    for ext in (".json", ".jsonl"):
        p = base / f"{_safe_token(host)}{ext}"
        if not p.exists(): continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out = []
            for v in (data.get("vulnerabilities") or data.get("findings") or []):
                if isinstance(v, dict):
                    u = v.get("url") or v.get("uri") or v.get("path")
                    if u: out.append(str(u))
            return out
        except Exception: pass
    return []


def _load_zap_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "zap"
    if not base.exists(): return []
    for ext in (".json", ".jsonl"):
        p = base / f"{_safe_token(host)}{ext}"
        if not p.exists(): continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            out = []
            for site in (data.get("site") or data.get("sites") or []):
                for alert in (site.get("alerts") or []):
                    for inst in (alert.get("instances") or []):
                        u = inst.get("uri") or inst.get("url")
                        if u: out.append(str(u))
            return out
        except Exception: pass
    return []


def _aggregate_url_inventory(run_dir: Path, host: str, base_url: str) -> tuple[list[str], dict[str, list[str]]]:
    by_source = {
        "ffuf":   _load_ffuf_urls(run_dir, host),
        "katana": _load_katana_urls(run_dir, host),
        "nuclei": _load_nuclei_urls(run_dir, host),
        "nikto":  _load_nikto_urls(run_dir, host),
        "zap":    _load_zap_urls(run_dir, host),
        "site_mapping": page_inventory.load_site_mapping_urls(run_dir, host),
    }
    all_urls: list[str] = []
    for u in by_source.values(): all_urls.extend(u)
    if base_url and base_url not in all_urls:
        all_urls.insert(0, base_url)
    return dedupe_urls(all_urls), by_source


# =============================================================================
# HTML parsing
# =============================================================================

def _extract_forms(html: str, base_url: str) -> list[dict]:
    forms: list[dict] = []
    for m in _FORM_RE.finditer(html):
        start = m.start(); end = html.find("</form>", start)
        if end == -1: end = len(html)
        block = html[start:end]
        action_m = _FORM_ACTION_RE.search(block)
        action_raw = action_m.group(1) if action_m else ""
        action = urljoin(base_url, action_raw) if action_raw else base_url
        method_m = _FORM_METHOD_RE.search(block)
        method = (method_m.group(1) if method_m else "GET").upper()
        fields: list[str] = []
        for rx in (_INPUT_RE, _TEXTAREA_RE, _SELECT_RE):
            for im in rx.finditer(block):
                fields.append(im.group(1))
        forms.append({"action": action, "method": method, "fields": fields})
    return forms


def _parse_set_cookies(headers: dict) -> dict[str, str]:
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    if isinstance(raw, (list, tuple)): raw = ", ".join(raw)
    cookies: dict[str, str] = {}
    for m in _SET_COOKIE_RE.finditer(str(raw)):
        name, val = m.group(1), m.group(2)
        if name and name.lower() not in ("path", "domain", "expires", "max-age", "samesite"):
            cookies[name] = val
    return cookies


# =============================================================================
# ScanPoint (shared) + add-parameter builder
# =============================================================================

@dataclass
class ScanPoint:
    url: str
    method: str
    location: str
    name: str
    original_value: str
    base_headers: dict = field(default_factory=dict)
    base_content_type: str = ""
    other_params: dict = field(default_factory=dict)

    def build(self, payload: str) -> tuple[str, str, Optional[bytes], dict]:
        if self.location == "url_query":
            params = dict(self.other_params); params[self.name] = payload
            p = urlparse(self.url)
            return self.method, urlunparse(
                (p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment)
            ), None, dict(self.base_headers)
        if self.location == "form_body":
            params = dict(self.other_params); params[self.name] = payload
            h = dict(self.base_headers)
            h["Content-Type"] = self.base_content_type or "application/x-www-form-urlencoded"
            return self.method, self.url, urlencode(params).encode(), h
        if self.location == "cookie":
            cookies = dict(self.other_params); cookies[self.name] = payload
            h = dict(self.base_headers)
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            return self.method, self.url, None, h
        raise ValueError(f"unknown location: {self.location}")

    def build_with_added(self, add_name: str, add_value: str) -> tuple[str, str, Optional[bytes], dict]:
        """Build a request that keeps this point's own param and ADDS a new one
        (hidden-parameter / mass-assignment injection)."""
        if self.location == "form_body":
            params = dict(self.other_params); params[self.name] = self.original_value
            params[add_name] = add_value
            h = dict(self.base_headers)
            h["Content-Type"] = self.base_content_type or "application/x-www-form-urlencoded"
            return self.method, self.url, urlencode(params).encode(), h
        # default: url_query
        params = dict(self.other_params); params[self.name] = self.original_value
        params[add_name] = add_value
        p = urlparse(self.url)
        return "GET", urlunparse(
            (p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment)
        ), None, dict(self.base_headers)

    def clean_url(self) -> str:
        if self.location == "url_query":
            params = dict(self.other_params); params[self.name] = self.original_value
            p = urlparse(self.url)
            return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment))
        return self.url

    def display_name(self) -> str:
        return {"url_query": f"?{self.name}", "form_body": f"POST:{self.name}",
                "cookie": f"Cookie:{self.name}"}.get(self.location, self.name)


def _discover_scan_points(url: str, html: str, resp_headers: dict, base_headers: dict) -> list[ScanPoint]:
    points: list[ScanPoint] = []
    parsed = urlparse(url)
    qp = parse_qsl(parsed.query, keep_blank_values=True)
    if qp:
        qp_map = dict(qp)
        for name, val in qp:
            other = {k: v for k, v in qp_map.items() if k != name}
            points.append(ScanPoint(url=url, method="GET", location="url_query",
                                    name=name, original_value=val,
                                    base_headers=dict(base_headers), other_params=other))
    for form in _extract_forms(html, url):
        if not form["fields"]: continue
        action, method = form["action"], form["method"]
        if method == "GET":
            action_qp = dict(parse_qsl(urlparse(action).query, keep_blank_values=True))
            full = {**action_qp, **{f: "" for f in form["fields"]}}
            for fn in form["fields"]:
                other = {k: v for k, v in full.items() if k != fn}
                points.append(ScanPoint(url=action, method="GET", location="url_query",
                                        name=fn, original_value="",
                                        base_headers=dict(base_headers), other_params=other))
        else:
            base_fields = {f: "" for f in form["fields"]}
            for fn in form["fields"]:
                other = {k: v for k, v in base_fields.items() if k != fn}
                points.append(ScanPoint(url=action, method="POST", location="form_body",
                                        name=fn, original_value="",
                                        base_headers=dict(base_headers),
                                        base_content_type="application/x-www-form-urlencoded",
                                        other_params=other))
    cookies = _parse_set_cookies(resp_headers)
    for name in cookies:
        other = {k: v for k, v in cookies.items() if k != name}
        points.append(ScanPoint(url=url, method="GET", location="cookie",
                                name=name, original_value=cookies[name],
                                base_headers=dict(base_headers), other_params=other))
    return points


# =============================================================================
# Payload / strategy library
# =============================================================================

def _load_strategies(path: Path) -> tuple[list[dict], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = [c for c in (data.get("test_cases") or [])
             if isinstance(c, dict) and c.get("enabled", True)]
    destructive = list(data.get("destructive_endpoint_patterns") or [])
    return cases, destructive


def _param_matches(name: str, patterns: list[str]) -> bool:
    n = (name or "").lower()
    for p in patterns:
        if p == "*":
            return True
        if p.lower() in n:
            return True
    return False


# =============================================================================
# Verification — did the tamper get ACCEPTED? (response-differential)
# =============================================================================

def _analyze_bizlogic(baseline: dict, tampered: dict, case: dict, tamper_value: str) -> dict:
    verification = case.get("verification") or {}
    classification = case.get("classification") or {}
    body_base = (baseline.get("body") or b"").decode("utf-8", errors="replace")
    body_test = (tampered.get("body") or b"").decode("utf-8", errors="replace")
    low_base, low_test = body_base.lower(), body_test.lower()

    indicators: list[str] = []
    score = 0.0

    base_status = baseline.get("status")
    test_status = tampered.get("status")

    # Rejected outright -> not a finding
    if test_status in (400, 401, 403, 422):
        return {"indicators": [f"rejected_status:{test_status}"], "confidence": "none",
                "severity": None, "fp_hit": True, "raw_score": 0.0,
                "cwe": classification.get("cwe", "CWE-840"),
                "crt_category": classification.get("crt_category", "business_logic"),
                "evidence_snippet": body_test[:240]}

    # Explicit failure / FP language that wasn't in baseline -> rejected
    failure_inds = verification.get("failure_indicators") or []
    fp_patterns = verification.get("false_positive_patterns") or []
    fp_hit = any(fp and fp.lower() in low_test and fp.lower() not in low_base for fp in fp_patterns)
    failed = any(fi and fi.lower() in low_test and fi.lower() not in low_base for fi in failure_inds)
    if fp_hit or failed:
        return {"indicators": ["tamper_rejected"], "confidence": "none", "severity": None,
                "fp_hit": True, "raw_score": 0.0,
                "cwe": classification.get("cwe", "CWE-840"),
                "crt_category": classification.get("crt_category", "business_logic"),
                "evidence_snippet": body_test[:240]}

    # Signal 1: tampered value reflected into the response but NOT the baseline
    tv = str(tamper_value).strip()
    if tv and tv in body_test and tv not in body_base:
        indicators.append(f"tamper_value_reflected:{tv}")
        score += 0.7

    # Signal 2: a success indicator present and not an error
    success_inds = verification.get("success_indicators") or []
    hit_success = [s for s in success_inds if s and s.lower() in low_test]
    if hit_success:
        indicators.append(f"success_indicator:{hit_success[0]}")
        score += 0.3

    # Signal 3: moved from an error/4xx baseline to a 2xx with the tamper
    if base_status and test_status and base_status >= 400 and test_status < 300:
        indicators.append(f"error_to_success:{base_status}->{test_status}")
        score += 0.2

    if not indicators:
        indicators.append("no_acceptance_signal")

    if score >= 0.8:
        confidence = "high"
    elif score >= 0.4:
        confidence = "medium"
    elif score > 0:
        confidence = "low"
    else:
        confidence = "none"

    severity = verification.get("suggested_severity", "medium")
    if confidence in ("low", "none"):
        severity = "low" if confidence == "low" else None

    # Evidence window around the reflected value
    evidence = ""
    if tv and tv in body_test:
        pos = body_test.find(tv)
        evidence = body_test[max(0, pos - 80):pos + 160].strip()[:240]
    if not evidence:
        evidence = body_test[:240].strip()

    return {"indicators": indicators, "confidence": confidence, "severity": severity,
            "fp_hit": fp_hit, "raw_score": round(score, 3),
            "cwe": classification.get("cwe", "CWE-840"),
            "crt_category": classification.get("crt_category", "business_logic"),
            "evidence_snippet": evidence}


def _categorize(confidence: str, fp_hit: bool) -> str:
    if fp_hit: return "FALSE"
    if confidence == "high": return "CONFIRMED"
    if confidence == "medium": return "MEDIUM"
    return "FALSE"


def _probability(raw_score: float, status: str) -> float:
    if status == "FALSE":
        return round(min(raw_score / _RAW_SCORE_CAP, 0.3), 3)
    return round(min(raw_score / _RAW_SCORE_CAP, 0.99), 3)


# =============================================================================
# AI — agentic investigation loop (budget-capped, validated, scope-safe)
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
    """Ask Claude to read the baseline/tamper responses and decide whether the
    business logic was bypassed, and what safe value to try next. Returns a
    decision dict or None (AI off / over budget / parse failure).

    The returned next_action is a SUGGESTION — the caller validates it against
    scope and the safety gate before ever sending it.
    """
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
        "You are assisting an AUTHORIZED bug-bounty business-logic test. You are given a "
        "parameter tamper and the server's responses. Decide whether the business logic was "
        "bypassed (the server trusted a client-controlled value), and optionally propose ONE "
        "next value to try to strengthen or confirm the finding. You never request completing a "
        "purchase/payment/transfer; suggest only read/observe tampers.\n\n"
        f"Strategy: {context.get('strategy_name')} ({context.get('crt_category')})\n"
        f"Parameter: {context.get('param')} (location: {context.get('location')})\n"
        f"Original value: {context.get('original_value')}\n"
        f"Tampered value: {context.get('tamper_value')}\n"
        f"Baseline status: {context.get('baseline_status')} | Tamper status: {context.get('tamper_status')}\n"
        f"Detection indicators: {context.get('indicators')}\n"
        f"Already tried values: {context.get('tried')}\n"
        f"Baseline snippet:\n{context.get('baseline_snippet','')[:400]}\n"
        f"Tamper response snippet:\n{context.get('tamper_snippet','')[:400]}\n\n"
        "Return JSON ONLY:\n"
        '{"is_vulnerable": true|false, "confidence": "high"|"medium"|"low"|"none", '
        '"severity": "low"|"medium"|"high"|"critical", '
        '"cwe": "CWE-472|CWE-840|CWE-841|CWE-639", '
        '"crt_category": "price_tampering|quantity_tampering|workflow_bypass|discount_abuse|role_tampering|parameter_pollution", '
        '"reasoning": "<=200 chars", '
        '"next_action": {"value": "<value to try on the same parameter>", "reason": "<=120 chars"} or null}'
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
                ledger.record_spend(cfg,
                    getattr(usage, "input_tokens", 0) or 0,
                    getattr(usage, "output_tokens", 0) or 0,
                    pricing.get("input_per_mtok", 2.00),
                    pricing.get("output_per_mtok", 10.00))
            except Exception:
                pass
        m = re.search(r"\{.*\}", text, re.DOTALL)
        return json.loads(m.group(0)) if m else None
    except Exception as e:  # noqa: BLE001
        runner.log_event("bizlogic", "all", "ai_call_failed", error=str(e))
        return None


def _merge_ai_decision(analysis: dict, decision: dict) -> None:
    """Fold the AI verdict into the heuristic analysis (AI can raise or lower)."""
    if not decision:
        return
    conf = str(decision.get("confidence") or "").lower()
    order = {"none": 0, "low": 1, "medium": 2, "high": 3}
    if conf in order:
        # AI confirms up, or flags a false positive down
        if decision.get("is_vulnerable") is False:
            analysis["confidence"] = "none" if order[conf] <= 1 else analysis["confidence"]
            analysis["fp_hit"] = analysis["fp_hit"] or (decision.get("is_vulnerable") is False and conf in ("none", "low"))
        else:
            if order.get(conf, 0) > order.get(str(analysis.get("confidence")), 0):
                analysis["confidence"] = conf
    if decision.get("severity"):
        analysis["severity"] = decision["severity"]
    if decision.get("cwe"):
        analysis["cwe"] = decision["cwe"]
    if decision.get("crt_category"):
        analysis["crt_category"] = decision["crt_category"]
    analysis["ai_reasoning"] = decision.get("reasoning")
    analysis.setdefault("indicators", []).append("ai_reviewed")


# =============================================================================
# Reward (delegated to crt) + finding assembly
# =============================================================================

def _build_finding(host, counter, sp, tamper_value, case, baseline, injected,
                   analysis, ai_decision, add_param=None) -> dict:
    status = _categorize(analysis["confidence"], analysis.get("fp_hit", False))
    display_payload = (f"add {add_param[0]}={add_param[1]}" if add_param
                       else f"{sp.name}={tamper_value}")
    return {
        "finding_id": f"VSL-BLF-{_safe_token(host)}-{counter:04d}",
        "status": status,
        "url": injected.get("final_url") or injected.get("url"),
        "url_clean": sp.clean_url(),
        "method": sp.method,
        "injection_point": {
            "location": sp.location, "name": (add_param[0] if add_param else sp.name),
            "original_value": sp.original_value, "display": sp.display_name(),
        },
        "payload": {
            "raw": display_payload,
            "tamper_value": (add_param[1] if add_param else tamper_value),
            "strategy": case.get("category"),
            "case_id": case.get("id"),
            "case_name": case.get("name"),
            "tier": case.get("tier", 1),
            "is_param_injection": bool(add_param),
            "description": (case.get("description") or "")[:240],
        },
        "evidence": {
            "baseline": {"status": baseline.get("status"),
                         "length": len(baseline.get("body") or b""),
                         "body_snippet": _body_snippet(baseline.get("body") or b"")},
            "injected": {"status": injected.get("status"),
                         "length": len(injected.get("body") or b""),
                         "body_snippet": _body_snippet(injected.get("body") or b"")},
            "indicators": analysis.get("indicators", []),
            "evidence_snippet": analysis.get("evidence_snippet", ""),
        },
        "classification": {
            "vulnerability": "Business Logic Flaw",
            "cwe": analysis.get("cwe", "CWE-840"),
            "crt_category": analysis.get("crt_category", "business_logic"),
            "confidence": analysis["confidence"],
            "severity": analysis["severity"],
            "probability": _probability(analysis["raw_score"], status),
        },
        "estimated_reward": None,
        "ai_analysis": {
            "used": ai_decision is not None,
            "verdict": (ai_decision or {}).get("reasoning"),
            "agentic": bool((ai_decision or {}).get("_agentic")),
        },
        "timestamp": time.time(),
    }


def _write_host_artifact(path, host, base_url, stats, findings, url_sources):
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    _write_json_atomic(path, {
        "schema_version": "1.0", "stage": "bizlogic", "host": host, "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "summary": {
            "pages_scanned": stats["pages_scanned"],
            "params_evaluated": stats["params_evaluated"],
            "tampers_sent": stats["tampers_sent"],
            "ai_iterations": stats["ai_iterations"],
            "findings_total": len(findings),
            "findings_by_status": by_status,
            "endpoints_safety_skipped": stats["safety_skipped"],
            "hosts_gated_denied": stats["gated_denials"],
            "duration_seconds": stats["duration_s"],
            "ai_calls_used": stats["ai_calls"],
        },
        "url_inventory_sources": {k: len(v) for k, v in url_sources.items()},
        "findings": findings,
        "errors": stats["errors"],
    })


# =============================================================================
# Telegram
# =============================================================================

def _format_telegram_summary(run_dir, findings, hosts_processed, duration_s) -> str:
    esc = notifier.escape_html
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    medium = [f for f in findings if f["status"] == "MEDIUM"]
    lines = [
        "⚔️ <b>RAGNAROK // BUSINESS LOGIC STAGE COMPLETE</b> ⚔️",
        "<i>Valhalla Security Labs</i>", "",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"🎯 <b>Hosts scanned:</b> {hosts_processed}",
        f"⏱ <b>Duration:</b> {duration_s:.1f}s",
        f"📊 <b>Findings:</b> {len(confirmed)} CONFIRMED, {len(medium)} MEDIUM",
    ]

    def emit(title, icon, group):
        if not group: return
        lines.append(""); lines.append(f"<b>{icon} {title} ({len(group)})</b>"); lines.append("━" * 22)
        for f in group[:15]:
            url = esc(str(f.get("url_clean") or f.get("url") or ""))[:120]
            pay = esc(str(f.get("payload", {}).get("raw") or ""))[:60]
            strat = esc(str(f.get("payload", {}).get("strategy") or ""))
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            conf = esc(str(f.get("classification", {}).get("confidence") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}"
                       if rew.get("available") else rew.get("reason", "n/a"))
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   💉 <code>{pay}</code> <i>({strat})</i>")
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
        lines.append(""); lines.append("✅ <i>No confirmed or medium-confidence business-logic findings.</i>")
    lines.append(""); lines.append("ᛋ <i>Stage 13 complete. Artifacts in bizlogic/.</i>")
    return "\n".join(lines)


# =============================================================================
# Per-host scan — the agentic core
# =============================================================================

def _scan_host(runner, host, base_url, run_dir, cfg, cases, destructive_patterns,
               base_headers, scope_snap, force, ai_state):
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    host_start = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    bl_cfg = cfg.get("bizlogic", {}) or {}
    rate_base = float(bl_cfg.get("rate_limit_seconds", 1.0))
    profile_name = (cfg.get("profile") or {}).get("active", "balanced")
    multiplier = float((cfg.get("profile") or {}).get(profile_name, {}).get("rate_multiplier", 1.0)) or 1.0
    rate_limit = rate_base / multiplier if multiplier > 0 else rate_base
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", bl_cfg.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(bl_cfg.get("max_requests_per_host", 400))
    max_pages = int(bl_cfg.get("max_pages_per_host", 50))
    max_ai_iters = int(bl_cfg.get("max_ai_iterations", 3))
    allow_state_changing = bool(bl_cfg.get("allow_state_changing", False))

    pages_scanned = params_evaluated = tampers_sent = 0
    gated_denials = safety_skipped = ai_iterations = requests_made = 0
    findings: list[dict] = []
    finding_counter = 0
    tested_sigs: set = set()

    if not urls and bl_cfg.get("require_url_inventory", True):
        return findings, {"pages_scanned": 0, "params_evaluated": 0, "tampers_sent": 0,
                          "ai_iterations": 0, "gated_denials": 0, "safety_skipped": 0,
                          "duration_s": 0.0, "errors": [{"host": host, "error": "no URL inventory"}],
                          "url_sources": url_sources, "ai_calls": ai_state["calls"]}

    ai_on, _ = _ai_enabled(cfg)

    for url in urls[:max_pages]:
        if requests_made >= max_requests:
            runner.log_event("bizlogic", host, "cap", reason="max_requests_per_host")
            break
        if not _is_host_allowed(url):
            gated_denials += 1
            runner.log_event("bizlogic", host, "denied", reason="host_not_in_scope", url=url)
            continue
        safe, reason = runner.guard_host(_host_from_url(url))
        if not safe:
            gated_denials += 1
            errors.append({"host": _host_from_url(url), "error": f"guard_denied:{reason}"})
            continue

        resp = _http_request("GET", url, timeout=timeout, headers=base_headers,
                             max_body_bytes=max_body, verify_tls=verify_tls)
        requests_made += 1
        pages_scanned += 1
        if not resp.get("ok"):
            continue
        html = (resp.get("body") or b"").decode("utf-8", errors="replace")
        scan_points = _discover_scan_points(url, html, resp.get("headers") or {}, base_headers)

        for sp in scan_points:
            if requests_made >= max_requests:
                break
            if sp.url and not _is_host_allowed(sp.url):
                gated_denials += 1
                continue
            sig = (sp.location, urlparse(sp.url).path, sp.name)
            if sig in tested_sigs:
                continue
            tested_sigs.add(sig)
            params_evaluated += 1

            # Baseline (original value) — must itself be a safe request
            try:
                bm, bu, bb, bh = sp.build(sp.original_value)
            except Exception as e:
                errors.append({"host": host, "error": f"build_baseline:{e!r}"})
                continue
            ok_safe, _r = _is_safe_request(bm, bu, allow_state_changing, destructive_patterns)
            if not ok_safe:
                safety_skipped += 1
                runner.log_event("bizlogic", host, "safety_skip", param=sp.name, reason=_r, url=bu)
                continue
            baseline = _http_request(bm, bu, timeout=timeout, headers=bh, body=bb,
                                     max_body_bytes=max_body, verify_tls=verify_tls)
            requests_made += 1
            if not baseline.get("ok"):
                continue

            for case in cases:
                if requests_made >= max_requests:
                    break
                patterns = case.get("param_patterns") or []
                is_injection = bool(case.get("add_parameters"))
                if not is_injection and not _param_matches(sp.name, patterns):
                    continue
                if is_injection and not _param_matches(sp.name, patterns):
                    # "*" wildcard still gates injection to existing params
                    if "*" not in patterns:
                        continue

                tried: set = set()
                # Build the work queue: declared tampers, or injection pairs
                if is_injection:
                    queue = [("__add__", a) for a in case.get("add_parameters", [])]
                else:
                    queue = [("val", v) for v in (case.get("tamper_values") or [])]
                case_ai_iters = 0
                param_confirmed = False

                while queue and requests_made < max_requests and not param_confirmed:
                    kind, item = queue.pop(0)
                    add_param = None
                    if kind == "__add__":
                        add_name, add_val = item.get("name"), item.get("value")
                        if not add_name or (add_name, add_val) in tried:
                            continue
                        tried.add((add_name, add_val))
                        pm, pu, pb, ph = sp.build_with_added(add_name, str(add_val))
                        add_param = (add_name, str(add_val))
                        tamper_value = str(add_val)
                    else:
                        tamper_value = str(item)
                        if tamper_value in tried:
                            continue
                        tried.add(tamper_value)
                        try:
                            pm, pu, pb, ph = sp.build(tamper_value)
                        except Exception:
                            continue

                    ok_safe, _r = _is_safe_request(pm, pu, allow_state_changing, destructive_patterns)
                    if not ok_safe:
                        safety_skipped += 1
                        runner.log_event("bizlogic", host, "safety_skip", param=sp.name, reason=_r, url=pu)
                        continue

                    resp_t = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                           max_body_bytes=max_body, verify_tls=verify_tls)
                    requests_made += 1
                    tampers_sent += 1
                    if not resp_t.get("ok"):
                        continue

                    analysis = _analyze_bizlogic(baseline, resp_t, case, tamper_value)

                    # --- Agentic AI loop: review + propose next safe value ---
                    ai_decision = None
                    if ai_on and case_ai_iters < max_ai_iters and ai_state["calls"] < ai_state["max_calls"]:
                        context = {
                            "strategy_name": case.get("name"), "crt_category": analysis.get("crt_category"),
                            "param": (add_param[0] if add_param else sp.name), "location": sp.location,
                            "original_value": sp.original_value, "tamper_value": tamper_value,
                            "baseline_status": baseline.get("status"), "tamper_status": resp_t.get("status"),
                            "indicators": analysis.get("indicators"), "tried": sorted(str(t) for t in tried),
                            "baseline_snippet": _body_snippet(baseline.get("body") or b"", 400),
                            "tamper_snippet": _body_snippet(resp_t.get("body") or b"", 400),
                        }
                        ai_decision = _ai_investigate(cfg, runner, context, ai_state)
                        if ai_decision is not None:
                            case_ai_iters += 1
                            ai_iterations += 1
                            ai_decision["_agentic"] = True
                            _merge_ai_decision(analysis, ai_decision)
                            # The AI feeds the next command — validated before queued
                            na = ai_decision.get("next_action") or {}
                            nv = str(na.get("value")) if isinstance(na, dict) and na.get("value") is not None else None
                            if nv and not is_injection and nv not in tried:
                                try:
                                    tm, tu, _tb, _th = sp.build(nv)
                                    ok2, _ = _is_safe_request(tm, tu, allow_state_changing, destructive_patterns)
                                    if ok2 and _is_host_allowed(tu):
                                        queue.append(("val", nv))
                                        runner.log_event("bizlogic", host, "ai_next", param=sp.name, value=nv[:40])
                                except Exception:
                                    pass

                    status = _categorize(analysis["confidence"], analysis.get("fp_hit", False))
                    if status in ("CONFIRMED", "MEDIUM"):
                        finding_counter += 1
                        findings.append(_build_finding(
                            host, finding_counter, sp, tamper_value, case,
                            baseline, resp_t, analysis, ai_decision, add_param=add_param))
                        if status == "CONFIRMED":
                            param_confirmed = True
                    if rate_limit > 0:
                        time.sleep(rate_limit)

    for f in findings:
        crt.enrich_finding(f, scope_snap)

    return findings, {
        "pages_scanned": pages_scanned, "params_evaluated": params_evaluated,
        "tampers_sent": tampers_sent, "ai_iterations": ai_iterations,
        "gated_denials": gated_denials, "safety_skipped": safety_skipped,
        "duration_s": round(time.time() - host_start, 2), "errors": errors,
        "url_sources": url_sources, "ai_calls": ai_state["calls"],
    }


# =============================================================================
# Entry point
# =============================================================================

def run_stage(runner: Runner, live_scope_path: Path, run_dir: Path,
              cfg: dict, force: bool = False) -> Path:
    run_dir = Path(run_dir)
    result_path = run_dir / "bizlogic_result.json"
    bl_dir = run_dir / "bizlogic"
    bl_dir.mkdir(parents=True, exist_ok=True)

    global ALLOWED_HOSTS
    ALLOWED_HOSTS = _load_allowed_hosts(run_dir)
    if not ALLOWED_HOSTS:
        raise RuntimeError(f"full_scope.txt not found or empty at {run_dir}. Run stage 1 (scope) first.")

    scope_snap: Optional[dict] = None
    scope_path = run_dir / ARTIFACTS.get("scope_policy", "scope.json")
    if scope_path.exists():
        try:
            scope_snap = json.loads(scope_path.read_text(encoding="utf-8"))
        except Exception:
            scope_snap = None

    if not live_scope_path.exists():
        raise FileNotFoundError(f"live_scope.json not found at {live_scope_path} — run stage 2 first")

    bl_cfg = cfg.get("bizlogic", {}) or {}
    payloads_path = _resolve_payloads_path(
        bl_cfg.get("payloads_file", "payloads/business_logic_flow_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    cases, destructive_patterns = _load_strategies(payloads_path)
    if not cases:
        _write_json_atomic(result_path, {"error": "no enabled strategy cases"})
        return result_path

    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})
    if bl_cfg.get("inject_auth", True):
        base_headers.update(_build_auth_headers(cfg))

    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {"calls": 0, "max_calls": int(ai_cfg.get("max_calls_per_run", 200))}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    total_tampers = total_points = hosts_processed = 0
    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url: continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host: continue
        if host not in ALLOWED_HOSTS:
            runner.log_event("bizlogic", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"})
            continue

        out_path = bl_dir / f"{_safe_token(host)}_path_bizlogic_vulnerability.json"
        if out_path.exists() and not force:
            runner.log_event("bizlogic", host, "skip", reason="cached", path=str(out_path))
            continue

        try:
            host_findings, stats = _scan_host(
                runner, host, base_url, run_dir, cfg,
                cases, destructive_patterns, base_headers, scope_snap, force, ai_state)
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("bizlogic", host, "error", error=repr(e))
            continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])

        # Step 5: persist real findings grouped by CWE -> bizlogic/<CWE>.json
        findings_io.save_by_cwe(run_dir, "bizlogic", host_findings)

        hosts_processed += 1
        total_tampers += stats["tampers_sent"]
        total_points += stats["params_evaluated"]
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)

        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")
        processed.append({
            "host": host, "pages_scanned": stats["pages_scanned"],
            "params_evaluated": stats["params_evaluated"], "tampers_sent": stats["tampers_sent"],
            "ai_iterations": stats["ai_iterations"], "safety_skipped": stats["safety_skipped"],
            "findings_confirmed": confirmed, "findings_medium": medium,
            "findings_total": len(host_findings), "gated_denials": stats["gated_denials"],
            "duration_seconds": stats["duration_s"], "artifact": str(out_path),
        })
        runner.log_event("bizlogic", host, "complete",
                         pages=stats["pages_scanned"], params=stats["params_evaluated"],
                         tampers=stats["tampers_sent"], ai_iters=stats["ai_iterations"],
                         confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    _write_json_atomic(result_path, {
        "schema_version": "1.0", "stage": "bizlogic",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts), "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS), "duration_seconds": stage_duration,
        "totals": {
            "params_evaluated": total_points, "tampers_sent": total_tampers,
            "findings_total": len(all_findings), "findings_by_status": by_status,
            "ai_calls_used": ai_state["calls"], "ai_calls_budget": ai_state["max_calls"],
        },
        "payload_library": {"path": str(payloads_path), "strategies": len(cases)},
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "safety": {"allow_state_changing": bool(bl_cfg.get("allow_state_changing", False)),
                   "never_completes_payment": True},
        "hosts": processed, "errors": all_errors,
    })

    runner.log_event("bizlogic", "all", "complete",
                     hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"],
                     duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="bizlogic")

    return result_path
