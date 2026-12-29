"""
Ragnarok — stages/stage09_ssrf.py
Valhalla Security Labs

Stage 9: Server-Side Request Forgery audit with tiered payload scanning.

Same architecture as stage 8 (SQLi):
  - full_scope.txt is the hard scope gate (loaded once, checked before every send)
  - URL inventory aggregated from ffuf/katana/nuclei/nikto/zap — no re-crawl
  - Injectable surfaces enumerated once per page: URL query, form fields,
    cookies, headers
  - Payload library is tiered: tier 0 probes run against every surface,
    tier 1 deep payloads run only when tier 0 detected a signal
  - MEDIUM findings may be enriched via Claude (budget-capped)
  - Findings categorized FALSE / MEDIUM / CONFIRMED, mapped to CWE-918 +
    HackerOne CRT categories + program reward estimate
  - Telegram dispatch when configured

Safety rails (SSRF-specific):
  - Host gate against full_scope.txt (same invariant as SQLi)
  - Redirects are NOT followed (urllib no-redirect opener)
  - Destructive payloads (gopher, dict, state-changing) disabled by default
  - OAST/callback payloads disabled unless ssrf.oast_domain is configured
  - Cloud-metadata payloads auto-inject required headers
    (Metadata-Flavor: Google, Metadata: true)
  - Every request response body is capped (cfg.http.max_body_bytes)
  - Rate limit scaled by profile.active.rate_multiplier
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
from payloads.ssrf_patterns import (
    match_cloud_metadata,
    match_connection_error,
    match_file_content,
    match_internal_service,
)


# =============================================================================
# Constants
# =============================================================================

ALLOWED_HOSTS: set[str] = set()

INJECTABLE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host")

_SET_COOKIE_RE = re.compile(r"(?:^|,\s*)([A-Za-z0-9_\-]+)=([^;,\r\n]*)")
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INPUT_RE = re.compile(r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_LINK_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# Auto-injected headers for cloud metadata payloads (matched by payload content)
_CLOUD_METADATA_HEADERS = {
    "gcp": {"Metadata-Flavor": "Google"},
    "azure": {"Metadata": "true"},
}

# Cloud metadata base URLs — used to detect payloads that need provider headers
_CLOUD_PAYLOAD_PREFIXES = {
    "gcp":   ("http://metadata.google.internal/", "http://169.254.169.254/computeMetadata/"),
    "azure": ("http://169.254.169.254/metadata/",),
}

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
# Scope gate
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
# URL inventory aggregation — identical contract to stage 8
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
# ScanPoint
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
            new_url = urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment))
            return self.method, new_url, self.base_body, dict(self.base_headers)
        if self.location == "form_body":
            params = dict(self.other_params); params[self.name] = payload
            body = urlencode(params).encode()
            h = dict(self.base_headers); h["Content-Type"] = self.base_content_type or "application/x-www-form-urlencoded"
            return self.method, self.url, body, h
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
            return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(params), p.fragment))
        return self.url

    def display_name(self) -> str:
        return {
            "url_query": f"?{self.name}",
            "form_body": f"POST:{self.name}",
            "cookie": f"Cookie:{self.name}",
            "header": f"Header:{self.header_name or self.name}",
        }.get(self.location, self.name)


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

    for hname in INJECTABLE_HEADERS:
        points.append(ScanPoint(url=url, method="GET", location="header",
                                name=hname, original_value=base_headers.get(hname, ""),
                                header_name=hname, base_headers=dict(base_headers)))
    return points


# =============================================================================
# Payload library + destructive filter + cloud header injection
# =============================================================================

def _load_payload_library(path: Path) -> tuple[list[dict], list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    patterns = list((data.get("destructive_payload_filter") or {}).get("patterns") or [])
    cases = []
    for tc in data.get("test_cases") or []:
        if not isinstance(tc, dict) or not tc.get("enabled", True) or not tc.get("input"):
            continue
        cases.append(tc)
    return cases, patterns


def _is_destructive(payload: str, patterns: list[str]) -> bool:
    p = payload.lower()
    return any(pat.lower() in p for pat in patterns)


def _cloud_headers_for_payload(payload: str) -> dict:
    """Return provider-specific headers to inject for cloud-metadata payloads."""
    for provider, prefixes in _CLOUD_PAYLOAD_PREFIXES.items():
        if any(payload.startswith(pref) for pref in prefixes):
            return dict(_CLOUD_METADATA_HEADERS.get(provider, {}))
    return {}


def _is_oast_payload(payload: str) -> bool:
    return "{{OAST_DOMAIN}}" in payload


def _substitute_oast(payload: str, oast_domain: Optional[str]) -> Optional[str]:
    """Return the payload with OAST_DOMAIN substituted, or None to skip."""
    if not _is_oast_payload(payload):
        return payload
    if not oast_domain:
        return None
    return payload.replace("{{OAST_DOMAIN}}", oast_domain)


# =============================================================================
# Response analysis
# =============================================================================

def _analyze_response(baseline: dict, payload_resp: dict, case: dict) -> dict:
    verification = case.get("verification") or {}
    classification = case.get("classification") or {}
    indicators: list[str] = []
    body_bytes = payload_resp.get("body") or b""
    body_text = body_bytes.decode("utf-8", errors="replace")

    baseline_bytes = baseline.get("body") or b""
    baseline_text_lower = baseline_bytes.decode("utf-8", errors="replace").lower()

    # --- Universal SSRF matchers --------------------------------------------
    cloud = match_cloud_metadata(body_bytes)
    if cloud:
        indicators.append(f"cloud_metadata:{cloud}")

    file_hit = match_file_content(body_bytes)
    if file_hit:
        indicators.append(f"file_content:{file_hit}")

    internal = match_internal_service(body_bytes)
    if internal:
        indicators.append(f"internal_service:{internal}")

    conn_err = match_connection_error(body_bytes)
    if conn_err:
        indicators.append(f"connection_error:{conn_err}")

    # --- Case-specific success indicators -----------------------------------
    for ind in verification.get("success_indicators") or []:
        if ind and ind.lower() in body_text.lower():
            if f"case_indicator:{ind}" not in indicators:
                indicators.append(f"case_indicator:{ind}")

    # --- Baseline-diff filter: drop indicators whose needle was in baseline --
    filtered: list[str] = []
    for ind in indicators:
        needle = ind.split(":", 1)[1] if ":" in ind else ind
        if needle and needle.lower() not in baseline_text_lower:
            filtered.append(ind)
    indicators = filtered

    # --- Status / length deltas ---------------------------------------------
    bs, ps = baseline.get("status"), payload_resp.get("status")
    if bs is not None and ps is not None and bs != ps:
        indicators.append(f"status_diff:{bs}->{ps}")
    blen = len(baseline_bytes)
    plen = len(body_bytes)
    if blen > 0 and abs(plen - blen) / blen > 0.20:
        indicators.append(f"length_diff:{blen}->{plen}")

    # --- Timing -------------------------------------------------------------
    timing_cfg = verification.get("timing")
    if timing_cfg and baseline.get("duration") is not None:
        delay_thresh = float(timing_cfg.get("threshold_seconds", 4.0))
        base_time = float(baseline.get("duration") or 0)
        pay_time = float(payload_resp.get("duration") or 0)
        if (pay_time - base_time) >= delay_thresh:
            indicators.append(f"time_delay:{base_time:.2f}s->{pay_time:.2f}s")

    # --- False-positive patterns --------------------------------------------
    fp_patterns = verification.get("false_positive_patterns") or []
    fp_hit = any(fp and fp.lower() in body_text.lower() for fp in fp_patterns)

    # --- Score --------------------------------------------------------------
    w = verification.get("confidence_weights") or {}
    score = 0.0
    if any(i.startswith("cloud_metadata:") for i in indicators):
        score += float(w.get("direct_content_match", 1.0))
    if any(i.startswith("file_content:") for i in indicators):
        score += float(w.get("direct_content_match", 1.0))
    if any(i.startswith("internal_service:") for i in indicators):
        score += float(w.get("internal_service_match", 1.0))
    if any(i.startswith("connection_error:") for i in indicators):
        score += float(w.get("error_signature_match", 0.6))
    if any(i.startswith("case_indicator:") for i in indicators):
        score += float(w.get("direct_content_match", 0.9))
    if any(i.startswith("status_diff:") for i in indicators):
        score += float(w.get("status_diff", 0.3))
    if any(i.startswith("length_diff:") for i in indicators):
        score += float(w.get("length_diff", 0.2))
    if any(i.startswith("time_delay:") for i in indicators):
        score += float(w.get("time_delay", 0.5))

    if fp_hit:
        score *= 0.5

    if score >= 0.8:
        confidence = "high"
    elif score >= 0.4:
        confidence = "medium"
    elif score > 0:
        confidence = "low"
    else:
        confidence = "none"

    severity = verification.get("suggested_severity", "high")
    if fp_hit or confidence in ("low", "none"):
        severity = "low" if confidence != "none" else None

    # Evidence window
    evidence = ""
    for ind in indicators:
        if ":" in ind:
            needle = ind.split(":", 1)[1]
            if needle:
                pos = body_text.lower().find(needle.lower())
                if pos != -1:
                    start = max(0, pos - 80)
                    evidence = body_text[start:start + 240].strip()
                    break
    if not evidence:
        evidence = body_text[:240].strip()

    return {
        "indicators": indicators,
        "raw_score": round(score, 3),
        "confidence": confidence,
        "severity": severity,
        "fp_hit": fp_hit,
        "cwe": classification.get("cwe", "CWE-918"),
        "crt_category": classification.get("crt_category", "ssrf"),
        "evidence_snippet": evidence,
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
# AI enrichment (identical pattern to stage 8)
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
        "You are reviewing a potential SSRF finding from an authorized bug bounty scan.\n\n"
        f"URL: {finding.get('url')}\n"
        f"Method: {finding.get('method')}\n"
        f"Injection point: {finding.get('injection_point')}\n"
        f"Payload: {finding.get('payload', {}).get('raw')}\n"
        f"Case: {finding.get('payload', {}).get('case_id')}\n"
        f"Indicators: {finding.get('evidence', {}).get('indicators')}\n"
        f"Response snippet (240 chars):\n"
        f"{(finding.get('evidence', {}).get('injected', {}).get('body_snippet') or '')[:240]}\n\n"
        "Weigh the detection indicators above against the intended effect of the payload; only mark is_true_positive true if the evidence genuinely matches the expected exploit behavior for this vulnerability class.\n\n"
        "Return JSON ONLY:\n"
        '{"is_true_positive": true|false, "confidence": "high"|"medium"|"low", '
        '"cwe": "CWE-918", '
        '"crt_category": "ssrf|ssrf_cloud_metadata|ssrf_internal_network", '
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
        runner.log_event("ssrf", "all", "ai_call_failed", error=str(e))
        return None


# =============================================================================
# Reward estimation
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

def _build_finding(host, counter, sp, payload, case, baseline, injected, analysis, ai_result) -> dict:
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
        "finding_id": f"VSL-SSRF-{_safe_token(host)}-{counter:04d}",
        "status": status,
        "url": injected.get("final_url") or injected.get("url"),
        "url_clean": sp.clean_url(),
        "method": sp.method,
        "injection_point": {
            "location": sp.location, "name": sp.name,
            "original_value": sp.original_value,
            "display": sp.display_name(),
        },
        "payload": {
            "raw": payload,
            "case_id": case.get("id"),
            "case_name": case.get("name"),
            "category": case.get("category"),
            "tier": case.get("tier", 1),
            "description": (case.get("description") or "")[:240],
        },
        "evidence": {
            "baseline": {"status": baseline.get("status"), "length": len(baseline.get("body") or b""),
                         "duration": baseline.get("duration"),
                         "body_snippet": _body_snippet(baseline.get("body") or b"")},
            "injected": {"status": injected.get("status"), "length": len(injected.get("body") or b""),
                         "duration": injected.get("duration"),
                         "body_snippet": _body_snippet(injected.get("body") or b"")},
            "indicators": analysis["indicators"],
            "evidence_snippet": analysis["evidence_snippet"],
        },
        "classification": {
            "vulnerability": "Server-Side Request Forgery",
            "cwe": analysis["cwe"],
            "crt_category": analysis["crt_category"],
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
        "stage": "ssrf",
        "host": host,
        "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "summary": {
            "pages_scanned": stats["pages_scanned"],
            "injection_points_tested": stats["points_tested"],
            "payloads_sent": stats["payloads_sent"],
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
        "⚔️ <b>RAGNAROK // SSRF STAGE COMPLETE</b> ⚔️",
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
            url = esc(str(f.get("url") or ""))[:120]
            pay = esc(str(f.get("payload", {}).get("raw") or ""))[:60]
            case = esc(str(f.get("payload", {}).get("case_id") or ""))
            crt = esc(str(f.get("classification", {}).get("crt_category") or ""))
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            conf = esc(str(f.get("classification", {}).get("confidence") or ""))
            sev = esc(str(f.get("classification", {}).get("severity") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}"
                       if rew.get("available") else rew.get("reason", "n/a"))
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   💉 <code>{pay}</code> <i>({case})</i>")
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            lines.append(f"   🏷 {crt} • {cwe} • CRT: {crt_disp} • {conf}")
            lines.append(f"   💰 {esc(rew_str)}")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    emit("CONFIRMED", "🔴", confirmed)
    emit("MEDIUM", "🟡", medium)
    if not confirmed and not medium:
        lines.append(""); lines.append("✅ <i>No confirmed or medium-confidence findings.</i>")
    lines.append(""); lines.append("ᛋ <i>Stage 09 complete. Artifacts in ssrf/.</i>")
    return "\n".join(lines)


# =============================================================================
# Per-host scan — tiered
# =============================================================================

def _scan_host(runner, host, base_url, run_dir, cfg, tier0_cases, tier1_cases,
               destructive_patterns, base_headers, scope_snap, force, ai_state):
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    host_start = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    ssrf_cfg = cfg.get("ssrf", {}) or {}
    rate_base = float(ssrf_cfg.get("rate_limit_seconds", 1.0))
    profile_name = (cfg.get("profile") or {}).get("active", "balanced")
    multiplier = float((cfg.get("profile") or {}).get(profile_name, {}).get("rate_multiplier", 1.0)) or 1.0
    rate_limit = rate_base / multiplier if multiplier > 0 else rate_base
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", ssrf_cfg.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(ssrf_cfg.get("max_requests_per_host", 300))
    allow_destructive = bool(ssrf_cfg.get("allow_destructive", False))
    max_pages = int(ssrf_cfg.get("max_pages_per_host", 50))
    signal_threshold = float(ssrf_cfg.get("tier0_signal_threshold", 0.3))
    oast_domain = ssrf_cfg.get("oast_domain") or None

    pages_scanned = 0
    points_tested = 0
    payloads_sent = 0
    gated_denials = 0
    requests_made = 0
    findings: list[dict] = []
    finding_counter = 0
    tested_sigs: set = set()  # (location, path, param) already fuzzed this host

    if not urls and ssrf_cfg.get("require_url_inventory", True):
        return findings, {
            "pages_scanned": 0, "points_tested": 0, "payloads_sent": 0,
            "gated_denials": 0, "duration_s": 0.0,
            "errors": [{"host": host, "error": "no URL inventory"}],
            "url_sources": url_sources, "ai_calls": 0,
        }

    for url in urls[:max_pages]:
        if requests_made >= max_requests:
            runner.log_event("ssrf", host, "cap", reason="max_requests_per_host")
            break

        if not _is_host_allowed(url):
            gated_denials += 1
            runner.log_event("ssrf", host, "denied", reason="host_not_in_scope", url=url)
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
            if sp.location != "url_query" and sp.url and not _is_host_allowed(sp.url):
                gated_denials += 1
                continue

            # Optimization: fuzz each (location, path, param) once per host —
            # the same param reappears on many crawled URLs; re-fuzzing it
            # wastes the request budget without finding anything new.
            _sig = (sp.location, urlparse(sp.url).path, sp.name)
            if _sig in tested_sigs:
                continue
            tested_sigs.add(_sig)

            points_tested += 1

            # Baseline: original value
            try:
                bm, bu, bb, bh = sp.build(sp.original_value)
            except Exception as e:
                errors.append({"host": host, "error": f"build_baseline: {e!r}"})
                continue
            baseline = _http_request(bm, bu, timeout=timeout, headers=bh, body=bb,
                                     max_body_bytes=max_body, verify_tls=verify_tls)
            requests_made += 1
            if not baseline.get("ok"): continue

            # --- Tier 0: cheap probes ----------------------------------------
            has_signal = False
            param_hit = False
            for case in tier0_cases:
                if param_hit or requests_made >= max_requests: break
                for payload in (case.get("input") or []):
                    if requests_made >= max_requests: break
                    payload_sub = _substitute_oast(payload, oast_domain)
                    if payload_sub is None: continue
                    if not allow_destructive and _is_destructive(payload_sub, destructive_patterns):
                        continue
                    try:
                        pm, pu, pb, ph = sp.build(payload_sub)
                    except Exception:
                        continue
                    # Auto-inject cloud provider headers for cloud-metadata payloads
                    ph.update(_cloud_headers_for_payload(payload_sub))
                    resp_p = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                           max_body_bytes=max_body, verify_tls=verify_tls)
                    requests_made += 1; payloads_sent += 1
                    if not resp_p.get("ok"): continue

                    analysis = _analyze_response(baseline, resp_p, case)
                    if analysis["raw_score"] >= signal_threshold:
                        has_signal = True
                    status = _categorize(analysis["confidence"], analysis["fp_hit"])
                    if status in ("CONFIRMED", "MEDIUM"):
                        ai_result = None
                        if status == "MEDIUM":
                            ai_result = _ai_classify_finding(cfg, runner, {
                                "url": resp_p.get("final_url") or resp_p.get("url"),
                                "method": pm,
                                "injection_point": {"location": sp.location, "name": sp.name},
                                "payload": {"raw": payload_sub, "case_id": case.get("id"),
                                            "case_name": case.get("name")},
                                "evidence": {
                                    "baseline": {"status": baseline.get("status"),
                                                 "length": len(baseline.get("body") or b"")},
                                    "injected": {"status": resp_p.get("status"),
                                                 "length": len(resp_p.get("body") or b""),
                                                 "body_snippet": _body_snippet(resp_p.get("body") or b"")},
                                    "indicators": analysis["indicators"],
                                },
                            }, ai_state)
                        finding_counter += 1
                        findings.append(_build_finding(host, finding_counter, sp, payload_sub,
                                                       case, baseline, resp_p, analysis, ai_result))
                        if status == "CONFIRMED":
                            param_hit = True
                            break
                    if rate_limit > 0: time.sleep(rate_limit)

            if param_hit or not has_signal:
                continue

            # --- Tier 1: deep library (only on signaled params) --------------
            for case in tier1_cases:
                if param_hit or requests_made >= max_requests: break
                for payload in (case.get("input") or []):
                    if requests_made >= max_requests: break
                    payload_sub = _substitute_oast(payload, oast_domain)
                    if payload_sub is None: continue
                    if not allow_destructive and _is_destructive(payload_sub, destructive_patterns):
                        continue
                    try:
                        pm, pu, pb, ph = sp.build(payload_sub)
                    except Exception:
                        continue
                    ph.update(_cloud_headers_for_payload(payload_sub))
                    resp_p = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                           max_body_bytes=max_body, verify_tls=verify_tls)
                    requests_made += 1; payloads_sent += 1
                    if not resp_p.get("ok"): continue

                    analysis = _analyze_response(baseline, resp_p, case)
                    status = _categorize(analysis["confidence"], analysis["fp_hit"])
                    if status in ("CONFIRMED", "MEDIUM"):
                        ai_result = None
                        if status == "MEDIUM":
                            ai_result = _ai_classify_finding(cfg, runner, {
                                "url": resp_p.get("final_url") or resp_p.get("url"),
                                "method": pm,
                                "injection_point": {"location": sp.location, "name": sp.name},
                                "payload": {"raw": payload_sub, "case_id": case.get("id"),
                                            "case_name": case.get("name")},
                                "evidence": {
                                    "baseline": {"status": baseline.get("status"),
                                                 "length": len(baseline.get("body") or b"")},
                                    "injected": {"status": resp_p.get("status"),
                                                 "length": len(resp_p.get("body") or b""),
                                                 "body_snippet": _body_snippet(resp_p.get("body") or b"")},
                                    "indicators": analysis["indicators"],
                                },
                            }, ai_state)
                        finding_counter += 1
                        findings.append(_build_finding(host, finding_counter, sp, payload_sub,
                                                       case, baseline, resp_p, analysis, ai_result))
                        if status == "CONFIRMED":
                            param_hit = True
                            break
                    if rate_limit > 0: time.sleep(rate_limit)

    for f in findings:
        crt.enrich_finding(f, scope_snap)

    return findings, {
        "pages_scanned": pages_scanned,
        "points_tested": points_tested,
        "payloads_sent": payloads_sent,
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
    result_path = run_dir / "ssrf_result.json"
    ssrf_dir = run_dir / "ssrf"
    ssrf_dir.mkdir(parents=True, exist_ok=True)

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

    ssrf_cfg = cfg.get("ssrf", {}) or {}
    payloads_path = _resolve_payloads_path(ssrf_cfg.get("payloads_file", "payloads/ssrf_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    all_cases, destructive_patterns = _load_payload_library(payloads_path)
    if not all_cases:
        _write_json_atomic(result_path, {"error": "no enabled payload cases"})
        return result_path

    tier0_cases = [c for c in all_cases if c.get("tier", 1) == 0]
    tier1_cases = [c for c in all_cases if c.get("tier", 1) == 1]

    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})
    if ssrf_cfg.get("inject_auth", True):
        base_headers.update(_build_auth_headers(cfg))

    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {"calls": 0, "max_calls": int(ai_cfg.get("max_calls_per_run", 200))}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    total_requests = 0
    total_payloads = 0
    hosts_processed = 0

    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url: continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host: continue

        if host not in ALLOWED_HOSTS:
            runner.log_event("ssrf", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"})
            continue

        out_path = ssrf_dir / f"{_safe_token(host)}_path_ssrf_vulnerability.json"
        if out_path.exists() and not force:
            runner.log_event("ssrf", host, "skip", reason="cached", path=str(out_path))
            continue

        try:
            host_findings, stats = _scan_host(
                runner, host, base_url, run_dir, cfg,
                tier0_cases, tier1_cases, destructive_patterns, base_headers,
                scope_snap, force, ai_state,
            )
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("ssrf", host, "error", error=repr(e))
            continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])

        # Step 5: persist real findings grouped by CWE -> ssrf/<CWE>.json
        findings_io.save_by_cwe(run_dir, "ssrf", host_findings)
        hosts_processed += 1
        total_requests += stats["points_tested"]
        total_payloads += stats["payloads_sent"]
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)

        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")

        processed.append({
            "host": host,
            "pages_scanned": stats["pages_scanned"],
            "points_tested": stats["points_tested"],
            "payloads_sent": stats["payloads_sent"],
            "findings_confirmed": confirmed,
            "findings_medium": medium,
            "findings_total": len(host_findings),
            "gated_denials": stats["gated_denials"],
            "duration_seconds": stats["duration_s"],
            "artifact": str(out_path),
        })
        runner.log_event("ssrf", host, "complete",
                         pages=stats["pages_scanned"], points=stats["points_tested"],
                         payloads=stats["payloads_sent"], confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    result = {
        "schema_version": "1.0",
        "stage": "ssrf",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts),
        "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS),
        "duration_seconds": stage_duration,
        "totals": {
            "injection_points_tested": total_requests,
            "payloads_sent": total_payloads,
            "findings_total": len(all_findings),
            "findings_by_status": by_status,
            "ai_calls_used": ai_state["calls"],
            "ai_calls_budget": ai_state["max_calls"],
        },
        "payload_library": {
            "path": str(payloads_path),
            "tier0_cases": len(tier0_cases),
            "tier1_cases": len(tier1_cases),
            "destructive_patterns": len(destructive_patterns),
        },
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "hosts": processed,
        "errors": all_errors,
    }
    _write_json_atomic(result_path, result)

    runner.log_event("ssrf", "all", "complete",
                     hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"],
                     duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="ssrf")

    return result_path
