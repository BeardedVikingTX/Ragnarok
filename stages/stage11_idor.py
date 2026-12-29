"""
Ragnarok — stages/stage11_idor.py
Valhalla Security Labs

Stage 11: Insecure Direct Object Reference audit.

Architecture: parallel to stages 8–10, with these IDOR-specific differences:

  - Not every param is tested. `should_test_idor_param` classifies params as
    ID-like (by name AND value) vs pagination/other, and skips non-ID params.
  - No fixed payload strings. `generate_id_mutations` builds mutation values
    based on the ID's format (numeric / uuid / hash / email / base64).
  - Verification is response-differential, not pattern-match. We compare
    baseline vs mutated responses on: HTTP status, body similarity, and PII.
  - CONFIRMED requires new PII appearing in the mutated response (email/phone/
    SSN/card absent from baseline) — the strongest proxy for "user A got user
    B's data" available to a single-session scanner.
  - Tiered: tier-0 mutations (adjacent/boundary) run on every ID-format param;
    tier-1 escalation (±10/±100/etc.) runs only when tier-0 produced a
    candidate signal (response differed from baseline but not confirmed).

Contract with upstream stages: identical to stages 8–10 —
  full_scope.txt is the hard scope gate; URL inventory aggregated from
  ffuf/katana/nuclei/nikto/zap; auth headers injected from cfg.auth.* when
  cfg.idor.inject_auth is true.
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
from payloads.idor_patterns import (
    classify_id_format,
    compare_pii,
    extract_pii,
    generate_id_mutations,
    response_similarity,
    should_test_idor_param,
)


# =============================================================================
# Constants
# =============================================================================

ALLOWED_HOSTS: set[str] = set()

# IDOR typically lands on URL query params. We probe form fields, but not
# headers (mutating auth headers breaks the session).
INJECTABLE_LOCATIONS = ("url_query", "form_body", "cookie")

_SET_COOKIE_RE = re.compile(r"(?:^|,\s*)([A-Za-z0-9_\-]+)=([^;,\r\n]*)")
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INPUT_RE = re.compile(r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)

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


def _body_snippet(body: bytes, length: int = 240) -> str:
    return (body.decode("utf-8", errors="replace")[:length].strip() if body else "")


# =============================================================================
# Scope gate — identical contract to stages 8–10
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
# HTTP layer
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


def _http_request(
    method: str, url: str, timeout: int, headers: dict,
    body: Optional[bytes] = None,
    max_body_bytes: int = 10 * 1024 * 1024,
    verify_tls: bool = True,
) -> dict:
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
            return {
                "ok": True, "status": resp.status, "body": raw,
                "headers": dict(resp.headers), "url": url,
                "final_url": resp.geturl(),
                "redirected": resp.geturl() != url,
                "truncated": truncated, "error": None,
                "duration": round(time.time() - t0, 3),
            }
    except urllib.error.HTTPError as e:
        raw = b""
        try: raw = e.read(max_body_bytes)
        except Exception: pass
        return {
            "ok": True, "status": e.code, "body": raw,
            "headers": dict(e.headers) if e.headers else {},
            "url": url, "final_url": getattr(e, "url", url),
            "redirected": False, "truncated": False, "error": None,
            "duration": round(time.time() - t0, 3),
        }
    except urllib.error.URLError as e:
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "url": url, "final_url": url,
            "redirected": False, "truncated": False,
            "error": str(e.reason), "duration": round(time.time() - t0, 3),
        }
    except Exception as e:
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "url": url, "final_url": url,
            "redirected": False, "truncated": False,
            "error": repr(e), "duration": round(time.time() - t0, 3),
        }


# =============================================================================
# URL inventory aggregation — identical contract to stages 8–10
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
        for im in _INPUT_RE.finditer(block): fields.append(im.group(1))
        for tm in _TEXTAREA_RE.finditer(block): fields.append(tm.group(1))
        forms.append({
            "action": action, "method": method, "fields": fields,
            "has_csrf": any("csrf" in f.lower() or "token" in f.lower() for f in fields),
        })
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
# ScanPoint — same contract as stages 8–10
# =============================================================================

@dataclass
class ScanPoint:
    url: str
    method: str
    location: str
    name: str
    original_value: str
    base_headers: dict = field(default_factory=dict)
    base_body: Optional[bytes] = None
    base_content_type: str = ""
    other_params: dict = field(default_factory=dict)
    header_name: str = ""

    def build(self, payload: str) -> tuple[str, str, Optional[bytes], dict]:
        if self.location == "url_query":
            params = dict(self.other_params); params[self.name] = payload
            p = urlparse(self.url)
            return self.method, urlunparse(
                (p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment)
            ), self.base_body, dict(self.base_headers)
        if self.location == "form_body":
            params = dict(self.other_params); params[self.name] = payload
            h = dict(self.base_headers)
            h["Content-Type"] = self.base_content_type or "application/x-www-form-urlencoded"
            return self.method, self.url, urlencode(params).encode(), h
        if self.location == "cookie":
            cookies = dict(self.other_params); cookies[self.name] = payload
            h = dict(self.base_headers)
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            return self.method, self.url, self.base_body, h
        if self.location == "header":
            h = dict(self.base_headers); h[self.header_name or self.name] = payload
            return self.method, self.url, self.base_body, h
        raise ValueError(f"unknown location: {self.location}")

    def clean_url(self) -> str:
        if self.location == "url_query":
            params = dict(self.other_params); params[self.name] = self.original_value
            p = urlparse(self.url)
            return urlunparse(
                (p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment)
            )
        return self.url

    def display_name(self) -> str:
        return {
            "url_query": f"?{self.name}",
            "form_body": f"POST:{self.name}",
            "cookie": f"Cookie:{self.name}",
            "header": f"Header:{self.header_name or self.name}",
        }.get(self.location, self.name)


def _discover_scan_points(url: str, html: str, resp_headers: dict, base_headers: dict) -> list[ScanPoint]:
    """Discover injectable surfaces. Only id-like params get tested by IDOR."""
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
            for field_name in form["fields"]:
                other = {k: v for k, v in full.items() if k != field_name}
                points.append(ScanPoint(url=action, method="GET", location="url_query",
                                        name=field_name, original_value="",
                                        base_headers=dict(base_headers), other_params=other))
        else:
            base_fields = {f: "" for f in form["fields"]}
            for field_name in form["fields"]:
                other = {k: v for k, v in base_fields.items() if k != field_name}
                points.append(ScanPoint(url=action, method="POST", location="form_body",
                                        name=field_name, original_value="",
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
# Payload library loading
# =============================================================================

def _load_payload_library(path: Path) -> tuple[list[dict], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    patterns = list((data.get("destructive_payload_filter") or {}).get("patterns") or [])
    cases = []
    for tc in data.get("test_cases") or []:
        if not isinstance(tc, dict) or not tc.get("enabled", True):
            continue
        cases.append(tc)
    return cases, patterns


# =============================================================================
# Response analysis — the IDOR-specific verification
# =============================================================================

def _analyze_idor_response(
    baseline: dict,
    test_response: dict,
    baseline_pii: dict,
    test_pii: dict,
    case: dict,
) -> dict:
    """
    Score a mutated-ID response against the baseline.

    Returns:
      {indicators, confidence, severity, fp_hit, raw_score,
       cwe, crt_category, evidence_snippet, pii_diff}
    """
    body_test = (test_response.get("body") or b"").decode("utf-8", errors="replace")
    body_base = (baseline.get("body") or b"").decode("utf-8", errors="replace")

    indicators: list[str] = []
    score = 0.0
    classification = case.get("classification") or {}

    base_status = baseline.get("status")
    test_status = test_response.get("status")

    # --- 1. Access-denied check (best case for the app) --------------------
    if test_status in (401, 403):
        # Auth is working — this mutation is NOT a finding
        return {
            "indicators": [f"access_denied:{test_status}"],
            "confidence": "none",
            "severity": None,
            "fp_hit": True,
            "raw_score": 0.0,
            "cwe": classification.get("cwe", "CWE-639"),
            "crt_category": classification.get("crt_category", "idor"),
            "evidence_snippet": body_test[:240],
            "pii_diff": {"different": False, "high_signal": False, "new_pii": {}, "summary": "n/a"},
        }

    # --- 2. Status delta ---------------------------------------------------
    if test_status != base_status:
        indicators.append(f"status_diff:{base_status}->{test_status}")
        if test_status == 200 and base_status in (200, 201):
            score += 0.1  # same-ish, weak signal
        elif test_status == 200 and base_status in (400, 404, 500):
            # Interesting! We started with a 4xx/5xx and got 200 — likely real data
            indicators.append("from_error_to_200")
            score += 0.3
        elif test_status in (400, 404, 500) and base_status == 200:
            # Mutation broke the app — weak signal
            indicators.append("from_200_to_error")
            score += 0.05
    else:
        indicators.append(f"same_status:{test_status}")

    # --- 3. PII differential -----------------------------------------------
    pii_diff = compare_pii(baseline_pii, test_pii)
    if pii_diff["different"]:
        indicators.append(f"pii_diff:{pii_diff['summary']}")
        score += 0.5
        if pii_diff["high_signal"]:
            indicators.append("pii_high_signal")
            score += 0.4
    else:
        indicators.append("no_pii_diff")

    # --- 4. Body similarity -------------------------------------------------
    if body_base and body_test:
        sim = response_similarity(body_base, body_test)
        if sim < 0.5:
            indicators.append(f"body_diverged:sim={sim:.2f}")
            score += 0.3
        elif sim >= 0.99:
            indicators.append(f"body_identical:sim={sim:.2f}")
            # Do not add — this means the param was ignored
        else:
            indicators.append(f"body_partial_diff:sim={sim:.2f}")
            score += 0.1

    # --- 5. Case-level FP patterns -----------------------------------------
    fp_patterns = (case.get("verification") or {}).get("false_positive_patterns") or []
    fp_hit = False
    for fp in fp_patterns:
        if fp and fp.lower() in body_test.lower() and fp.lower() not in body_base.lower():
            fp_hit = True
            indicators.append(f"fp_pattern:{fp[:40]}")
            score *= 0.3
            break

    # --- 6. Confidence ------------------------------------------------------
    if score >= 0.8 and not fp_hit:
        confidence = "high"
    elif score >= 0.4 and not fp_hit:
        confidence = "medium"
    elif score > 0:
        confidence = "low"
    else:
        confidence = "none"

    # --- 7. Severity --------------------------------------------------------
    severity = (case.get("verification") or {}).get("suggested_severity", "high")
    # IDOR severity depends on what leaked
    if confidence == "high" and pii_diff["high_signal"]:
        severity = "high"
    elif confidence in ("low", "none"):
        severity = "low" if confidence != "none" else None

    # --- 8. Evidence snippet ------------------------------------------------
    evidence = ""
    if pii_diff["new_pii"]:
        parts = []
        for k, v in pii_diff["new_pii"].items():
            parts.append(f"{k}={v[0]}")
        evidence = " | ".join(parts)[:240]
    if not evidence:
        evidence = body_test[:240]

    return {
        "indicators": indicators,
        "confidence": confidence,
        "severity": severity,
        "fp_hit": fp_hit,
        "raw_score": round(score, 3),
        "cwe": classification.get("cwe", "CWE-639"),
        "crt_category": classification.get("crt_category", "idor"),
        "evidence_snippet": evidence,
        "pii_diff": pii_diff,
    }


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
# AI enrichment (same pattern as stages 8–10)
# =============================================================================

def _ai_enabled(cfg: dict) -> tuple[bool, Optional[str]]:
    ai_cfg = cfg.get("ai", {}) or {}
    if ai_cfg.get("enabled") == "false": return False, None
    key = ai_cfg.get("api_key") or os.environ.get(ai_cfg.get("api_key_env", "ANTHROPIC_API_KEY"))
    if not key: return False, None
    try:
        if ledger.tier(cfg) == "disabled": return False, None
    except Exception: pass
    return True, key


def _ai_classify_finding(cfg: dict, runner: Runner, finding: dict, ai_state: dict) -> Optional[dict]:
    if ai_state["calls"] >= ai_state["max_calls"]: return None
    enabled, key = _ai_enabled(cfg)
    if not enabled: return None
    try:
        import anthropic
    except ImportError:
        return None

    ai_cfg = cfg.get("ai", {}) or {}
    model = ai_cfg.get("model", "claude-sonnet-5-6")
    max_tokens = min(int(ai_cfg.get("max_tokens_per_call", 4096)), 1024)

    prompt = (
        "You are reviewing a potential IDOR finding from an authorized bug bounty scan.\n\n"
        f"URL (baseline): {finding.get('url_clean')}\n"
        f"URL (mutated):  {finding.get('url')}\n"
        f"Parameter: {finding.get('injection_point')}\n"
        f"Original value: {finding.get('injection_point', {}).get('original_value')}\n"
        f"Mutated value:  {finding.get('payload', {}).get('raw')}\n"
        f"Case: {finding.get('payload', {}).get('case_id')}\n"
        f"Indicators: {finding.get('evidence', {}).get('indicators')}\n"
        f"Baseline PII: {finding.get('evidence', {}).get('baseline_pii')}\n"
        f"Test PII:     {finding.get('evidence', {}).get('test_pii')}\n"
        f"Test response snippet (240 chars):\n"
        f"{(finding.get('evidence', {}).get('injected', {}).get('body_snippet') or '')[:240]}\n\n"
        "Weigh the detection indicators above against the intended effect of the payload; only mark is_true_positive true if the evidence genuinely matches the expected exploit behavior for this vulnerability class.\n\n"
        "Return JSON ONLY:\n"
        '{"is_true_positive": true|false, "confidence": "high"|"medium"|"low", '
        '"cwe": "CWE-639", '
        '"crt_category": "idor|idor_pii_leak|idor_account_takeover", '
        '"suggested_severity": "low"|"medium"|"high"|"critical", '
        '"reasoning": "<=180 chars"}'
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
            except Exception: pass
        m = re.search(r"\{.*\}", text, re.DOTALL)
        return json.loads(m.group(0)) if m else None
    except Exception as e:
        runner.log_event("idor", "all", "ai_call_failed", error=str(e))
        return None


# =============================================================================
# Reward estimation — identical shape to stages 8–10
# =============================================================================

def _estimate_reward(scope_snap: Optional[dict], severity: Optional[str]) -> dict:
    if not scope_snap:
        return {"available": False, "reason": "no scope policy attached"}
    if not severity or severity == "informational":
        return {"available": False, "reason": "severity not financial"}
    rewards = scope_snap.get("rewards", {}) or {}
    table = rewards.get("table", []) or []
    if not table:
        return {"available": False, "reason": "no reward table in scope.json"}
    if not rewards.get("currency_amounts_found", False):
        return {"available": False, "currency": None, "notes": "Program offers reputation/swag, not cash"}
    amounts: list[int] = []
    for row in table:
        cell = row.get(severity)
        if isinstance(cell, dict) and cell.get("amount_usd") is not None:
            amounts.append(int(cell["amount_usd"]))
    if not amounts:
        return {"available": False, "reason": f"no {severity} reward listed"}
    return {"available": True, "currency": "USD", "severity": severity,
            "min": min(amounts), "max": max(amounts)}


# =============================================================================
# Finding assembly + artifact writer
# =============================================================================

def _build_finding(host, counter, sp, mutated_value, original_value, case,
                   baseline, injected, analysis, ai_result) -> dict:
    status = _categorize(analysis["confidence"], analysis["fp_hit"])
    if ai_result and not ai_result.get("is_true_positive", True):
        status = "FALSE"
        analysis["fp_hit"] = True
    if ai_result and status != "FALSE":
        for k_src, k_dst in (("suggested_severity", "severity"),
                              ("cwe", "cwe"), ("crt_category", "crt_category")):
            if ai_result.get(k_src):
                analysis[k_dst] = ai_result[k_src]
        analysis["ai_confidence"] = ai_result.get("confidence")

    return {
        "finding_id": f"VSL-IDOR-{_safe_token(host)}-{counter:04d}",
        "status": status,
        "url": injected.get("final_url") or injected.get("url"),
        "url_clean": sp.clean_url(),
        "method": sp.method,
        "injection_point": {
            "location": sp.location,
            "name": sp.name,
            "original_value": original_value,
            "display": sp.display_name(),
        },
        "payload": {
            "raw": mutated_value,
            "case_id": case.get("id"),
            "case_name": case.get("name"),
            "category": case.get("category"),
            "tier": case.get("tier", 1),
            "id_format": classify_id_format(str(original_value)),
            "description": (case.get("description") or "")[:240],
        },
        "evidence": {
            "baseline": {
                "status": baseline.get("status"),
                "length": len(baseline.get("body") or b""),
                "duration": baseline.get("duration"),
            },
            "injected": {
                "status": injected.get("status"),
                "length": len(injected.get("body") or b""),
                "duration": injected.get("duration"),
                "body_snippet": _body_snippet(injected.get("body") or b""),
            },
            "indicators": analysis["indicators"],
            "evidence_snippet": analysis["evidence_snippet"],
            "pii_diff": analysis.get("pii_diff", {}),
        },
        "classification": {
            "vulnerability": "Insecure Direct Object Reference",
            "cwe": analysis.get("cwe", "CWE-639"),
            "crt_category": analysis.get("crt_category", "idor"),
            "confidence": analysis["confidence"],
            "severity": analysis["severity"],
            "probability": _probability(analysis["raw_score"], status),
        },
        "estimated_reward": None,
        "ai_analysis": {"used": ai_result is not None,
                        "verdict": ai_result.get("reasoning") if ai_result else None},
        "timestamp": time.time(),
    }


def _write_host_artifact(path, host, base_url, stats, findings, url_sources):
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    _write_json_atomic(path, {
        "schema_version": "1.0",
        "stage": "idor",
        "host": host,
        "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "summary": {
            "pages_scanned": stats["pages_scanned"],
            "params_evaluated": stats["params_evaluated"],
            "id_params_tested": stats["id_params_tested"],
            "mutations_sent": stats["mutations_sent"],
            "findings_total": len(findings),
            "findings_by_status": by_status,
            "hosts_gated_denied": stats["gated_denials"],
            "duration_seconds": stats["duration_s"],
            "ai_calls_used": stats["ai_calls"],
        },
        "url_inventory_sources": {k: len(v) for k, v in url_sources.items()},
        "findings": findings,
        "errors": stats["errors"],
    })


# =============================================================================
# Telegram summary
# =============================================================================

def _format_telegram_summary(run_dir, findings, hosts_processed, duration_s) -> str:
    esc = notifier.escape_html
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    medium = [f for f in findings if f["status"] == "MEDIUM"]

    lines = [
        "⚔️ <b>RAGNAROK // IDOR STAGE COMPLETE</b> ⚔️",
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
            url_clean = esc(str(f.get("url_clean") or ""))[:120]
            mutated = esc(str(f.get("payload", {}).get("raw") or ""))[:60]
            orig = esc(str(f.get("injection_point", {}).get("original_value") or ""))[:40]
            param = esc(str(f.get("injection_point", {}).get("name") or ""))
            crt = esc(str(f.get("classification", {}).get("crt_category") or ""))
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            conf = esc(str(f.get("classification", {}).get("confidence") or ""))
            sev = esc(str(f.get("classification", {}).get("severity") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}"
                       if rew.get("available") else rew.get("reason", "n/a"))

            # PII delta summary
            pii_diff = (f.get("evidence", {}) or {}).get("pii_diff") or {}
            new_pii = pii_diff.get("new_pii") or {}
            pii_parts = []
            for k, v in new_pii.items():
                if v:
                    pii_parts.append(f"{k}={esc(str(v[0]))[:60]}")
            pii_line = " | ".join(pii_parts)[:200] if pii_parts else "no PII diff"

            lines.append(f"▶ <code>{url_clean}</code>")
            lines.append(f"   💉 <code>{param}: {orig} → {mutated}</code>")
            lines.append(f"   👤 <b>PII leaked:</b> {pii_line}")
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            lines.append(f"   🏷 {crt} • {cwe} • CRT: {crt_disp} • {conf}")
            lines.append(f"   💰 {esc(rew_str)}")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    emit("CONFIRMED", "🔴", confirmed)
    emit("MEDIUM", "🟡", medium)
    if not confirmed and not medium:
        lines.append(""); lines.append("✅ <i>No confirmed or medium-confidence findings.</i>")
    lines.append(""); lines.append("ᛋ <i>Stage 11 complete. Artifacts in idor/.</i>")
    return "\n".join(lines)


# =============================================================================
# Per-host scan — tiered mutation strategy
# =============================================================================

def _scan_host(
    runner, host, base_url, run_dir, cfg,
    tier0_cases, tier1_cases,
    base_headers, scope_snap, force, ai_state,
):
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    host_start = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    idor_cfg = cfg.get("idor", {}) or {}
    rate_base = float(idor_cfg.get("rate_limit_seconds", 1.0))
    profile_name = (cfg.get("profile") or {}).get("active", "balanced")
    multiplier = float((cfg.get("profile") or {}).get(profile_name, {}).get("rate_multiplier", 1.0)) or 1.0
    rate_limit = rate_base / multiplier if multiplier > 0 else rate_base
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", idor_cfg.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(idor_cfg.get("max_requests_per_host", 500))
    max_pages = int(idor_cfg.get("max_pages_per_host", 100))
    tier0_signal_threshold = float(idor_cfg.get("tier0_signal_threshold", 0.2))

    pages_scanned = 0
    params_evaluated = 0
    id_params_tested = 0
    mutations_sent = 0
    gated_denials = 0
    requests_made = 0
    findings: list[dict] = []
    finding_counter = 0

    if not urls and idor_cfg.get("require_url_inventory", True):
        return findings, {
            "pages_scanned": 0, "params_evaluated": 0, "id_params_tested": 0,
            "mutations_sent": 0, "gated_denials": 0, "duration_s": 0.0,
            "errors": [{"host": host, "error": "no URL inventory"}],
            "url_sources": url_sources, "ai_calls": 0,
        }

    for url in urls[:max_pages]:
        if requests_made >= max_requests:
            runner.log_event("idor", host, "cap", reason="max_requests_per_host")
            break

        if not _is_host_allowed(url):
            gated_denials += 1
            runner.log_event("idor", host, "denied", reason="host_not_in_scope", url=url)
            continue

        host_only = _host_from_url(url)
        safe, reason = runner.guard_host(host_only)
        if not safe:
            gated_denials += 1
            errors.append({"host": host_only, "error": f"guard_denied:{reason}"})
            continue

        resp = _http_request("GET", url, timeout=timeout, headers=base_headers,
                             max_body_bytes=max_body, verify_tls=verify_tls)
        requests_made += 1
        pages_scanned += 1
        if not resp.get("ok"): continue

        html = (resp.get("body") or b"").decode("utf-8", errors="replace")
        scan_points = _discover_scan_points(url, html, resp.get("headers") or {}, base_headers)
        if not scan_points: continue

        for sp in scan_points:
            if requests_made >= max_requests: break
            if sp.location == "header":
                continue  # never mutate headers — breaks auth
            if sp.location != "url_query" and sp.url and not _is_host_allowed(sp.url):
                gated_denials += 1
                continue

            params_evaluated += 1

            # --- 1. Should we test this param at all? ------------------------
            should_test, confidence_hint, reason = should_test_idor_param(
                sp.name, str(sp.original_value), sp.location
            )
            if not should_test:
                continue

            # --- 2. What's the ID format? ------------------------------------
            id_format = classify_id_format(str(sp.original_value))
            if id_format == "unknown":
                # High-confidence name but unknown value format — try defaults
                if confidence_hint == "high":
                    # Default numeric mutations for high-confidence names
                    id_format = "numeric_unknown"
                    tier0_mutations_override = ["1", "2", "0", "-1"]
                else:
                    continue
            else:
                tier0_mutations_override = None

            id_params_tested += 1
            runner.log_event("idor", host, "param_test",
                             url=url, param=sp.name, location=sp.location,
                             id_format=id_format, confidence=confidence_hint)

            # --- 3. Baseline request -----------------------------------------
            try:
                bm, bu, bb, bh = sp.build(str(sp.original_value))
            except Exception as e:
                errors.append({"host": host, "error": f"build_baseline: {e!r}"})
                continue
            baseline = _http_request(bm, bu, timeout=timeout, headers=bh, body=bb,
                                     max_body_bytes=max_body, verify_tls=verify_tls)
            requests_made += 1
            if not baseline.get("ok"): continue

            body_baseline = (baseline.get("body") or b"").decode("utf-8", errors="replace")
            pii_baseline = extract_pii(body_baseline)

            # --- 4. Tier 0: format-matched cheap mutations -------------------
            param_confirmed = False
            tier0_signal = False

            if tier0_mutations_override is not None:
                tier0_mutations = tier0_mutations_override
            else:
                tier0_mutations = generate_id_mutations(
                    str(sp.original_value), id_format, tier=0
                )

            for mutation in tier0_mutations:
                if requests_made >= max_requests or param_confirmed:
                    break
                try:
                    pm, pu, pb, ph = sp.build(mutation)
                except Exception:
                    continue
                resp_test = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                          max_body_bytes=max_body, verify_tls=verify_tls)
                requests_made += 1; mutations_sent += 1
                if not resp_test.get("ok"):
                    if rate_limit > 0: time.sleep(rate_limit)
                    continue

                body_test = (resp_test.get("body") or b"").decode("utf-8", errors="replace")
                pii_test = extract_pii(body_test)

                # Find a matching case for this tier 0
                matched_case = None
                for c in tier0_cases:
                    cfmt = (c.get("id_format") or "").split("|")
                    if id_format in cfmt or "numeric" in cfmt and id_format == "numeric_unknown":
                        matched_case = c
                        break
                if matched_case is None and tier0_cases:
                    matched_case = tier0_cases[0]

                analysis = _analyze_idor_response(
                    baseline, resp_test, pii_baseline, pii_test, matched_case or {}
                )
                status = _categorize(analysis["confidence"], analysis["fp_hit"])

                # Signal for tier 1?
                if analysis["raw_score"] >= tier0_signal_threshold and not analysis["fp_hit"]:
                    tier0_signal = True

                if status in ("CONFIRMED", "MEDIUM"):
                    ai_result = None
                    if status == "MEDIUM":
                        ai_result = _ai_classify_finding(cfg, runner, {
                            "url": resp_test.get("final_url") or resp_test.get("url"),
                            "url_clean": sp.clean_url(),
                            "method": pm,
                            "injection_point": {
                                "location": sp.location, "name": sp.name,
                                "original_value": sp.original_value,
                            },
                            "payload": {
                                "raw": mutation,
                                "case_id": (matched_case or {}).get("id"),
                                "case_name": (matched_case or {}).get("name"),
                            },
                            "evidence": {
                                "baseline_pii": pii_baseline,
                                "test_pii": pii_test,
                                "injected": {
                                    "status": resp_test.get("status"),
                                    "length": len(resp_test.get("body") or b""),
                                    "body_snippet": _body_snippet(resp_test.get("body") or b""),
                                },
                                "indicators": analysis["indicators"],
                            },
                        }, ai_state)

                    finding_counter += 1
                    findings.append(_build_finding(
                        host, finding_counter, sp, mutation, str(sp.original_value),
                        matched_case or {}, baseline, resp_test, analysis, ai_result,
                    ))
                    if status == "CONFIRMED":
                        param_confirmed = True
                        break

                if rate_limit > 0: time.sleep(rate_limit)

            # --- 5. Tier 1: escalation (only if tier0_signal, not yet confirmed) --
            if param_confirmed or not tier0_signal:
                continue

            if id_format == "numeric_unknown":
                tier1_mutations = ["10", "100", "1000", "999999999"]
            else:
                tier1_mutations = generate_id_mutations(
                    str(sp.original_value), id_format, tier=1
                )

            for mutation in tier1_mutations:
                if requests_made >= max_requests or param_confirmed:
                    break
                try:
                    pm, pu, pb, ph = sp.build(mutation)
                except Exception:
                    continue
                resp_test = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                          max_body_bytes=max_body, verify_tls=verify_tls)
                requests_made += 1; mutations_sent += 1
                if not resp_test.get("ok"):
                    if rate_limit > 0: time.sleep(rate_limit)
                    continue

                body_test = (resp_test.get("body") or b"").decode("utf-8", errors="replace")
                pii_test = extract_pii(body_test)

                matched_case = None
                for c in tier1_cases:
                    cfmt = (c.get("id_format") or "").split("|")
                    if id_format in cfmt or (id_format == "numeric_unknown" and "numeric" in cfmt):
                        matched_case = c
                        break
                if matched_case is None and tier1_cases:
                    matched_case = tier1_cases[0]

                analysis = _analyze_idor_response(
                    baseline, resp_test, pii_baseline, pii_test, matched_case or {}
                )
                status = _categorize(analysis["confidence"], analysis["fp_hit"])

                if status in ("CONFIRMED", "MEDIUM"):
                    ai_result = None
                    if status == "MEDIUM":
                        ai_result = _ai_classify_finding(cfg, runner, {
                            "url": resp_test.get("final_url") or resp_test.get("url"),
                            "url_clean": sp.clean_url(),
                            "method": pm,
                            "injection_point": {
                                "location": sp.location, "name": sp.name,
                                "original_value": sp.original_value,
                            },
                            "payload": {
                                "raw": mutation,
                                "case_id": (matched_case or {}).get("id"),
                                "case_name": (matched_case or {}).get("name"),
                            },
                            "evidence": {
                                "baseline_pii": pii_baseline,
                                "test_pii": pii_test,
                                "injected": {
                                    "status": resp_test.get("status"),
                                    "length": len(resp_test.get("body") or b""),
                                    "body_snippet": _body_snippet(resp_test.get("body") or b""),
                                },
                                "indicators": analysis["indicators"],
                            },
                        }, ai_state)

                    finding_counter += 1
                    findings.append(_build_finding(
                        host, finding_counter, sp, mutation, str(sp.original_value),
                        matched_case or {}, baseline, resp_test, analysis, ai_result,
                    ))
                    if status == "CONFIRMED":
                        param_confirmed = True
                        break

                if rate_limit > 0: time.sleep(rate_limit)

    # Attach reward estimates
    for f in findings:
        crt.enrich_finding(f, scope_snap)

    return findings, {
        "pages_scanned": pages_scanned,
        "params_evaluated": params_evaluated,
        "id_params_tested": id_params_tested,
        "mutations_sent": mutations_sent,
        "gated_denials": gated_denials,
        "duration_s": round(time.time() - host_start, 2),
        "errors": errors,
        "url_sources": url_sources,
        "ai_calls": ai_state["calls"],
    }


# =============================================================================
# Entry point
# =============================================================================

def run_stage(runner: Runner, live_scope_path: Path, run_dir: Path,
              cfg: dict, force: bool = False) -> Path:
    run_dir = Path(run_dir)
    result_path = run_dir / "idor_result.json"
    idor_dir = run_dir / "idor"
    idor_dir.mkdir(parents=True, exist_ok=True)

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

    idor_cfg = cfg.get("idor", {}) or {}
    payloads_path = _resolve_payloads_path(idor_cfg.get("payloads_file", "payloads/idor_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    all_cases, _destructive = _load_payload_library(payloads_path)
    if not all_cases:
        _write_json_atomic(result_path, {"error": "no enabled payload cases"})
        return result_path

    tier0_cases = [c for c in all_cases if c.get("tier", 1) == 0]
    tier1_cases = [c for c in all_cases if c.get("tier", 1) == 1]

    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})
    if idor_cfg.get("inject_auth", True):
        base_headers.update(_build_auth_headers(cfg))

    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {"calls": 0, "max_calls": int(ai_cfg.get("max_calls_per_run", 200))}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    total_mutations = 0
    total_id_params = 0
    hosts_processed = 0

    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url: continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host: continue

        if host not in ALLOWED_HOSTS:
            runner.log_event("idor", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"})
            continue

        out_path = idor_dir / f"{_safe_token(host)}_path_idor_vulnerability.json"
        if out_path.exists() and not force:
            runner.log_event("idor", host, "skip", reason="cached", path=str(out_path))
            continue

        try:
            host_findings, stats = _scan_host(
                runner, host, base_url, run_dir, cfg,
                tier0_cases, tier1_cases, base_headers,
                scope_snap, force, ai_state,
            )
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("idor", host, "error", error=repr(e))
            continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])

        # Step 5: persist real findings grouped by CWE -> idor/<CWE>.json
        findings_io.save_by_cwe(run_dir, "idor", host_findings)
        hosts_processed += 1
        total_mutations += stats["mutations_sent"]
        total_id_params += stats["id_params_tested"]
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)

        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")

        processed.append({
            "host": host,
            "pages_scanned": stats["pages_scanned"],
            "params_evaluated": stats["params_evaluated"],
            "id_params_tested": stats["id_params_tested"],
            "mutations_sent": stats["mutations_sent"],
            "findings_confirmed": confirmed,
            "findings_medium": medium,
            "findings_total": len(host_findings),
            "gated_denials": stats["gated_denials"],
            "duration_seconds": stats["duration_s"],
            "artifact": str(out_path),
        })
        runner.log_event("idor", host, "complete",
                         pages=stats["pages_scanned"],
                         id_params=stats["id_params_tested"],
                         mutations=stats["mutations_sent"],
                         confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    result = {
        "schema_version": "1.0",
        "stage": "idor",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts),
        "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS),
        "duration_seconds": stage_duration,
        "totals": {
            "id_params_tested": total_id_params,
            "mutations_sent": total_mutations,
            "findings_total": len(all_findings),
            "findings_by_status": by_status,
            "ai_calls_used": ai_state["calls"],
            "ai_calls_budget": ai_state["max_calls"],
        },
        "payload_library": {
            "path": str(payloads_path),
            "tier0_cases": len(tier0_cases),
            "tier1_cases": len(tier1_cases),
        },
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "hosts": processed,
        "errors": all_errors,
    }
    _write_json_atomic(result_path, result)

    runner.log_event("idor", "all", "complete",
                     hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"],
                     duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="idor")

    return result_path
