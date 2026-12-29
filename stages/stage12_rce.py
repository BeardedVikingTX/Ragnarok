"""
Ragnarok — stages/stage12_rce.py
Valhalla Security Labs

Stage 12: Remote Code Execution audit with tiered payload scanning and
multi-signal verification.

Architecture: identical skeleton to stages 8-11 (SQLi, SSRF, XSS, IDOR).

  - full_scope.txt is the hard scope gate (checked before every send)
  - URL inventory aggregated from ffuf/katana/nuclei/nikto/zap — no re-crawl
  - Injectable surfaces enumerated once per page
  - Payload library tiered:
      * Tier 0: safe probes (sleep timing, echo nonce, SSTI math eval)
      * Tier 1: read-only info commands + engine-specific exploits — runs
                ONLY for families where tier 0 produced a signal
      * Tier 2: deserialization / reverse shell — disabled unless
                cfg.rce.allow_destructive is true
  - Verification strategies (each payload case selects its own):
      * timing:   wall-clock delay vs baseline (double-checked for jitter)
      * reflection: nonce in body AND full payload wrapper NOT in body
      * math_eval: expected output in test_body AND NOT in baseline
      * command_output: id/uname/etc pattern in test_body AND NOT baseline
      * command_error:  "not found" signature in test_body AND NOT baseline
      * ssti_error / el_error / deser_error: engine-specific exception in
        test_body AND NOT baseline
  - Per-family tier-0 confirmation tracking (once shell_time_based confirms,
    shell_reflection skips — but shell_info tier-1 still runs to get `id`)
  - Per-case confirmation tracking (once a case confirms, remaining payloads
    in that case skip)
  - MEDIUM findings may be enriched via Claude (budget-capped)
  - Findings categorized FALSE / MEDIUM / CONFIRMED, mapped to CWE + CRT
    + program reward estimate
  - Telegram dispatch when configured

Safety guarantees:
  - Host gate against full_scope.txt
  - Redirects NOT followed (no-redirect opener)
  - Body size capped (cfg.http.max_body_bytes)
  - Destructive payload filter — rm -rf, reverse shells, /dev/tcp, nc -e,
    etc. — enforced unless cfg.rce.allow_destructive is true
  - Timing requests use extended timeout (> delay + margin) so response
    actually completes
  - Log4Shell / OAST payloads require cfg.rce.allow_oast + oast_domain
  - Tier-2 (deserialization, reverse shell) requires cfg.rce.allow_destructive
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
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
from payloads.rce_patterns import (
    match_any_command_output,
    match_command_error,
    match_deserialization_error,
    match_java_el_error,
    match_shell_syntax_error,
    match_ssti_error,
)


# =============================================================================
# Constants
# =============================================================================

ALLOWED_HOSTS: set[str] = set()

# RCE often lives in headers (Log4Shell in User-Agent, Shellshock in Referer).
# Unlike IDOR, headers ARE a legitimate RCE test surface.
INJECTABLE_HEADERS = (
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Api-Version",
    "X-Forwarded-Host",
    "Cookie",
)

_SET_COOKIE_RE = re.compile(r"(?:^|,\s*)([A-Za-z0-9_\-]+)=([^;,\r\n]*)")
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INPUT_RE = re.compile(r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)

_NONCE_PREFIX = "VSLRCE"
_RAW_SCORE_CAP = 1.5

# Category → family mapping (used for tier-1 gating)
_CATEGORY_FAMILY = {
    "shell_time_based":   "shell",
    "shell_reflection":   "shell",
    "shell_info":         "shell",
    "waf_bypass":         "shell",
    "reverse_shell":      "shell",
    "ssti_generic":       "ssti",
    "ssti_exploit":       "ssti",
    "expression_language": "el",
    "log4shell":          "log4shell",
    "deserialization":    "deser",
}

# Command → type mapping (for reporting)
_CATEGORY_TYPE = {
    "shell_time_based":   "shell",
    "shell_reflection":   "shell",
    "shell_info":         "shell",
    "waf_bypass":         "shell",
    "reverse_shell":      "shell",
    "ssti_generic":       "ssti",
    "ssti_exploit":       "ssti",
    "expression_language": "el",
    "log4shell":          "jndi",
    "deserialization":    "deser",
}


# =============================================================================
# Utilities (identical shape to stages 8-11)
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


def _make_nonce() -> str:
    """Generate a fresh nonce for reflection probes."""
    return f"{_NONCE_PREFIX}{secrets.token_hex(6)}"


def _is_timeout_error(error_str: Any) -> bool:
    """True if an error string indicates a timeout."""
    if not error_str:
        return False
    s = str(error_str).lower()
    return "timed out" in s or "timeout" in s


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
# HTTP layer — no-redirect opener, body cap, timing preserved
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
# URL inventory aggregation (identical to stages 8-11)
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
# ScanPoint (identical to stages 8-11)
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
# Payload library loading — RCE-specific (OAST + tier-2 config gates)
# =============================================================================

def _load_payload_library(path: Path, cfg: dict) -> tuple[list[dict], list[str]]:
    """Load enabled payload cases with config-aware overrides.

    JSON `enabled: false` cases are skipped UNLESS the config explicitly
    allows them:
      - Log4Shell: requires cfg.rce.allow_oast + cfg.rce.oast_domain
      - Tier-2 (deserialization, reverse shell): requires allow_destructive

    Returns (cases, destructive_patterns).
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    patterns = list((data.get("destructive_payload_filter") or {}).get("patterns") or [])

    rce_cfg = cfg.get("rce", {}) or {}
    allow_destructive = bool(rce_cfg.get("allow_destructive", False))
    allow_oast = bool(rce_cfg.get("allow_oast", False))
    oast_domain = (rce_cfg.get("oast_domain") or "").strip()

    cases: list[dict] = []
    for tc in data.get("test_cases") or []:
        if not isinstance(tc, dict):
            continue
        if not tc.get("input"):
            continue

        enabled_in_json = tc.get("enabled", True)
        category = tc.get("category", "")
        tier = tc.get("tier", 1)

        if not enabled_in_json:
            # JSON says disabled — only load if config explicitly opts in
            if category == "log4shell" and allow_oast and oast_domain:
                pass  # falls through to include
            elif tier == 2 and allow_destructive:
                pass  # falls through to include
            else:
                continue  # skip
        else:
            # JSON says enabled — but check config-level gates
            if category == "log4shell" and not (allow_oast and oast_domain):
                continue  # can't test Log4Shell without OAST

        cases.append(tc)

    return cases, patterns


# =============================================================================
# Substitution helpers
# =============================================================================

def _substitute_timing_delay(payload: str, delay_seconds: int) -> str:
    """Replace sleep-5 style delays in a payload with a shorter duration."""
    replacements = [
        ("sleep 5",          f"sleep {delay_seconds}"),
        ("sleep${IFS}5",     f"sleep${{IFS}}{delay_seconds}"),
        ("sleep$IFS5",       f"sleep$IFS{delay_seconds}"),
        ("sleep%205",        f"sleep%20{delay_seconds}"),
        ("sleep%095",        f"sleep%09{delay_seconds}"),
        ("sleep%0A5",        f"sleep%0A{delay_seconds}"),
        ("sleep%0a5",        f"sleep%0a{delay_seconds}"),
        ("sleep%0B5",        f"sleep%0B{delay_seconds}"),
        ("sleep%0C5",        f"sleep%0C{delay_seconds}"),
        ("sleep%0D5",        f"sleep%0D{delay_seconds}"),
        ("sleep\\n",         f"sleep\\n"),  # no-op for `sleep 5\n`
        ("timeout /T 5",     f"timeout /T {delay_seconds}"),
        ("ping -n 5",        f"ping -n {delay_seconds}"),
    ]
    for old, new in replacements:
        payload = payload.replace(old, new)
    return payload


def _prepare_payload(
    payload_tmpl: str,
    nonce: str,
    oast_domain: Optional[str],
    timing_delay: Optional[int],
    is_timing_case: bool,
) -> Optional[str]:
    """Substitute nonce, OAST, and timing placeholders in one pass.

    Returns None if the payload needs an OAST domain that isn't configured.
    """
    payload = payload_tmpl.replace("{{NONCE}}", nonce)

    if "{{OAST_DOMAIN}}" in payload:
        if not oast_domain:
            return None
        payload = payload.replace("{{OAST_DOMAIN}}", oast_domain)

    if is_timing_case and timing_delay is not None:
        payload = _substitute_timing_delay(payload, timing_delay)

    return payload


def _is_destructive(payload: str, patterns: list[str]) -> bool:
    p = payload.lower()
    return any(pat.lower() in p for pat in patterns)


def _category_family(category: str) -> str:
    return _CATEGORY_FAMILY.get(category, category or "unknown")


def _infer_command_type(category: str) -> str:
    return _CATEGORY_TYPE.get(category, "unknown")


def _extract_command_for_report(payload: str) -> str:
    """Best-effort extraction of the "command" portion of a payload for reports."""
    shell_cmd_re = re.compile(
        r"(?:sleep|echo|id|uname|hostname|whoami|pwd|date|cat|ls|ver|ipconfig|systeminfo|ping|timeout)"
        r"\s+[^\s;|&`$#\n]+(?:\s+[^\s;|&`$#\n]+)?",
        re.IGNORECASE,
    )
    m = shell_cmd_re.search(payload)
    if m:
        return m.group(0).strip()[:80]
    for prefix, suffix in [("{{", "}}"), ("<%=", "%>"), ("${", "}"), ("#{", "}"), ("%{", "}")]:
        if payload.startswith(prefix) and payload.endswith(suffix):
            return payload[len(prefix):-len(suffix)].strip()[:80]
    return payload[:80]


def _extract_command_output_snippet(body_bytes: bytes, kind: str) -> str:
    """Extract the specific command output that matched, for reporting."""
    patterns = {
        "id_linux":     rb"uid=\d+\([^)]+\)[^\n]{0,80}",
        "uname_linux":  rb"Linux\s+\S+\s+\d+\.\d+\.\d+[^\n]{0,60}",
        "uname_darwin": rb"Darwin\s+\S+\s+\d+\.\d+\.\d+[^\n]{0,60}",
        "uname_bsd":    rb"(?:Free|Open)BSD\s+\S+\s+\d+\.\d+[^\n]{0,60}",
        "windows_ver":  rb"Microsoft Windows \[Version [^\]]+\]",
        "date_linux":   rb"^[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} [A-Z]{2,5} \d{4}$",
        "date_win":     rb"^[A-Z][a-z]{2}\s+\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+[AP]M$",
        "ifconfig_win": rb"Windows IP Configuration[\s\S]{0,200}",
        "ip_a_linux":   rb"inet \d+\.\d+\.\d+\.\d+/\d+",
        "env_path_linux": rb"PATH=/[A-Za-z0-9/:_-]+:",
        "ps_aux_linux": rb"USER\s+PID\s+%CPU[\s\S]{0,200}",
    }
    pat = patterns.get(kind)
    if not pat:
        return ""
    try:
        m = re.search(pat, body_bytes, re.MULTILINE)
        if m:
            return m.group(0).decode("utf-8", errors="replace").strip()[:200]
    except Exception:
        pass
    return ""


# =============================================================================
# Verification — the RCE-specific core
# =============================================================================

def _verify_timing(
    baseline: dict,
    injected: dict,
    timing_block: dict,
    actual_threshold: Optional[float] = None,
) -> dict:
    """Compare wall-clock delta between baseline and injected response.

    Returns {confidence, score, indicators}.
    """
    threshold = (
        actual_threshold if actual_threshold is not None
        else float(timing_block.get("threshold_seconds", 4.0))
    )
    baseline_duration = float(baseline.get("duration") or 0)
    injected_duration = float(injected.get("duration") or 0)

    # Timeout path: injected request didn't come back
    if not injected.get("ok"):
        if _is_timeout_error(injected.get("error")):
            # Fast baseline + timeout = likely sleep happened
            if baseline.get("ok") and baseline_duration < 3.0:
                return {
                    "confidence": "medium",
                    "score": 0.5,
                    "indicators": [f"timing_timeout:baseline={baseline_duration:.2f}s (payload hung)"],
                }
            return {
                "confidence": "none",
                "score": 0.0,
                "indicators": ["timeout_without_signal"],
            }
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": [f"request_error:{injected.get('error', 'unknown')[:60]}"],
        }

    delta = injected_duration - baseline_duration
    if delta >= threshold:
        return {
            "confidence": "high",
            "score": 1.0,
            "indicators": [
                f"timing_delay:{baseline_duration:.2f}s->{injected_duration:.2f}s (delta={delta:.2f}s, threshold={threshold:.1f}s)"
            ],
        }
    if delta >= threshold * 0.7:
        return {
            "confidence": "medium",
            "score": 0.5,
            "indicators": [f"partial_timing_delay:delta={delta:.2f}s (threshold={threshold:.1f}s)"],
        }
    return {
        "confidence": "none",
        "score": 0.0,
        "indicators": [f"no_timing_delay:delta={delta:.2f}s"],
    }


def _recheck_timing_stable(
    sp: "ScanPoint",
    payload: str,
    baseline: dict,
    case: dict,
    request_timeout: int,
    max_body: int,
    verify_tls: bool,
    actual_threshold: Optional[float],
) -> tuple[bool, int]:
    """Re-send a timing payload ONCE to confirm the delay is consistent and not
    a one-off network stall. A confirmed RCE here can be a Critical payout, so a
    single slow response must never be enough. Returns (stable, requests_sent).
    A repeated timeout counts as stable (the sleep is really hanging)."""
    try:
        pm, pu, pb, ph = sp.build(payload)
    except Exception:  # noqa: BLE001
        return False, 0
    resp2 = _http_request(pm, pu, timeout=request_timeout, headers=ph, body=pb,
                          max_body_bytes=max_body, verify_tls=verify_tls)
    timing_block = (case.get("verification") or {}).get("timing", {}) or {}
    if not resp2.get("ok"):
        return (_is_timeout_error(resp2.get("error")), 1)
    r = _verify_timing(baseline, resp2, timing_block, actual_threshold=actual_threshold)
    return (r["confidence"] == "high", 1)


def _verify_reflection(
    baseline: dict,
    injected: dict,
    sent_payload: str,
    nonce: str,
) -> dict:
    """Confirm echo-style reflection. Nonce present AND wrapper absent = exec."""
    if not nonce:
        return {"confidence": "none", "score": 0.0, "indicators": []}

    body_text = (injected.get("body") or b"").decode("utf-8", errors="replace")
    if nonce not in body_text:
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": ["no_nonce_reflected"],
        }

    # Nonce in body — but is the FULL payload wrapper present?
    if sent_payload in body_text:
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": ["input_reflection_only"],
        }

    # Nonce present, wrapper gone = shell executed the echo
    return {
        "confidence": "high",
        "score": 1.0,
        "indicators": [f"nonce_reflected_without_wrapper:{nonce}"],
    }


def _verify_math_eval(
    baseline: dict,
    injected: dict,
    sent_payload: str,
    expected_outputs: list[str],
) -> dict:
    """Confirm SSTI math evaluation. Expected output present AND payload absent."""
    if not expected_outputs:
        return {"confidence": "none", "score": 0.0, "indicators": []}

    body_text = (injected.get("body") or b"").decode("utf-8", errors="replace")
    baseline_text = (baseline.get("body") or b"").decode("utf-8", errors="replace")

    matched_output = None
    for out in expected_outputs:
        if out in body_text and out not in baseline_text:
            matched_output = out
            break

    if not matched_output:
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": [f"no_math_output_matched (expected: {expected_outputs})"],
        }

    # If the payload is ALSO in body, it might be coincidence (49 appears both as eval AND reflection, or 49 just happened to appear)
    if sent_payload in body_text:
        return {
            "confidence": "medium",
            "score": 0.4,
            "indicators": [
                f"math_eval_possible:{sent_payload}=>{matched_output}",
                "payload_also_present",
            ],
        }

    return {
        "confidence": "high",
        "score": 1.0,
        "indicators": [f"math_eval:{sent_payload}=>{matched_output}"],
    }


def _verify_command_output(baseline: dict, injected: dict) -> dict:
    """Confirm command output (id/uname/etc) in test_body but NOT baseline."""
    body_bytes = injected.get("body") or b""
    baseline_bytes = baseline.get("body") or b""

    hit = match_any_command_output(body_bytes)
    if not hit:
        return {"confidence": "none", "score": 0.0, "indicators": []}

    baseline_hit = match_any_command_output(baseline_bytes)
    if baseline_hit:
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": [f"command_output_in_baseline:{hit}"],
        }

    return {
        "confidence": "high",
        "score": 1.0,
        "indicators": [f"command_output:{hit}"],
    }


def _verify_command_error(baseline: dict, injected: dict) -> dict:
    """Confirm shell command error (shell ran but command missing)."""
    body_bytes = injected.get("body") or b""
    baseline_bytes = baseline.get("body") or b""

    hit = match_command_error(body_bytes)
    if not hit:
        return {"confidence": "none", "score": 0.0, "indicators": []}

    baseline_hit = match_command_error(baseline_bytes)
    if baseline_hit:
        return {
            "confidence": "none",
            "score": 0.0,
            "indicators": [f"command_error_in_baseline:{hit}"],
        }

    return {
        "confidence": "medium",
        "score": 0.5,
        "indicators": [f"command_error:{hit}"],
    }


def _verify_ssti_error(baseline: dict, injected: dict) -> dict:
    body_bytes = injected.get("body") or b""
    baseline_bytes = baseline.get("body") or b""
    hit = match_ssti_error(body_bytes)
    if not hit:
        return {"confidence": "none", "score": 0.0, "indicators": []}
    if match_ssti_error(baseline_bytes):
        return {"confidence": "none", "score": 0.0, "indicators": [f"ssti_error_in_baseline:{hit}"]}
    return {"confidence": "medium", "score": 0.5, "indicators": [f"ssti_error:{hit}"]}


def _verify_el_error(baseline: dict, injected: dict) -> dict:
    body_bytes = injected.get("body") or b""
    baseline_bytes = baseline.get("body") or b""
    hit = match_java_el_error(body_bytes)
    if not hit:
        return {"confidence": "none", "score": 0.0, "indicators": []}
    if match_java_el_error(baseline_bytes):
        return {"confidence": "none", "score": 0.0, "indicators": [f"el_error_in_baseline:{hit}"]}
    return {"confidence": "medium", "score": 0.5, "indicators": [f"el_error:{hit}"]}


def _verify_deser_error(baseline: dict, injected: dict) -> dict:
    body_bytes = injected.get("body") or b""
    baseline_bytes = baseline.get("body") or b""
    hit = match_deserialization_error(body_bytes)
    if not hit:
        return {"confidence": "none", "score": 0.0, "indicators": []}
    if match_deserialization_error(baseline_bytes):
        return {"confidence": "none", "score": 0.0, "indicators": [f"deser_error_in_baseline:{hit}"]}
    return {"confidence": "medium", "score": 0.5, "indicators": [f"deser_error:{hit}"]}


def _analyze_rce_response(
    baseline: dict,
    injected: dict,
    sent_payload: str,
    nonce: str,
    case: dict,
    actual_threshold: Optional[float] = None,
) -> dict:
    """Run every applicable verification strategy and pick the strongest signal.

    Returns the finding analysis dict (confidence, severity, indicators,
    evidence_snippet, detection_kind, ...).
    """
    verification = case.get("verification") or {}
    classification = case.get("classification") or {}
    body_text = (injected.get("body") or b"").decode("utf-8", errors="replace")

    indicators: list[str] = []
    best_score = 0.0
    best_confidence = "none"
    best_kind = None

    def _consider(result: dict, kind: str) -> None:
        nonlocal best_score, best_confidence, best_kind
        if result["score"] > best_score:
            best_score = result["score"]
            best_confidence = result["confidence"]
            best_kind = kind
        indicators.extend(result["indicators"])

    # 1. Timing — only for cases with a timing block
    if "timing" in verification:
        _consider(
            _verify_timing(baseline, injected, verification["timing"], actual_threshold=actual_threshold),
            "timing",
        )

    # 2. Reflection — only if a nonce was embedded in the payload
    if nonce and "{{NONCE}}" in str(case.get("input") or ""):
        _consider(_verify_reflection(baseline, injected, sent_payload, nonce), "reflection")

    # 3. Math eval — only if the case defines expected_outputs
    if case.get("expected_outputs"):
        # Sent payload is the lookup key (math cases don't substitute)
        expected = case["expected_outputs"].get(sent_payload, [])
        _consider(_verify_math_eval(baseline, injected, sent_payload, expected), "math_eval")

    # 4-8. Always-run pattern verifications
    _consider(_verify_command_output(baseline, injected), "command_output")
    _consider(_verify_command_error(baseline, injected), "command_error")
    _consider(_verify_ssti_error(baseline, injected), "ssti_error")
    _consider(_verify_el_error(baseline, injected), "el_error")
    _consider(_verify_deser_error(baseline, injected), "deser_error")

    # False-positive patterns (from case verification block)
    fp_patterns = verification.get("false_positive_patterns") or []
    fp_hit = any(fp and fp.lower() in body_text.lower() for fp in fp_patterns)
    if fp_hit and best_confidence != "none":
        best_score *= 0.3
        if best_confidence == "high":
            best_confidence = "medium"
        indicators.append("fp_pattern_matched")

    # Severity — use case-level, downgrade when confidence drops
    severity = verification.get("suggested_severity", "high")
    if best_confidence == "none":
        severity = None
    elif best_confidence == "low":
        severity = "low"

    # Evidence snippet — window around first matching indicator token
    evidence = ""
    if best_kind == "command_output":
        cmd_hit = match_any_command_output(injected.get("body") or b"")
        if cmd_hit:
            evidence = _extract_command_output_snippet(injected.get("body") or b"", cmd_hit)[:240]
    if not evidence and indicators:
        for ind in indicators:
            needle = ind.split(":", 1)[1] if ":" in ind else ind
            if needle and needle in body_text:
                pos = body_text.find(needle)
                start = max(0, pos - 60)
                evidence = body_text[start:start + 240].strip()
                break
    if not evidence:
        evidence = body_text[:240].strip()

    return {
        "indicators": indicators,
        "confidence": best_confidence,
        "severity": severity,
        "fp_hit": fp_hit,
        "raw_score": round(best_score, 3),
        "cwe": classification.get("cwe", "CWE-78"),
        "crt_category": classification.get("crt_category", "rce"),
        "evidence_snippet": evidence,
        "detection_kind": best_kind or "",
    }


# =============================================================================
# Categorization + probability
# =============================================================================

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
# AI enrichment (identical shape to stages 8-11)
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
        "You are reviewing a potential RCE finding from an authorized bug bounty scan.\n\n"
        f"URL: {finding.get('url')}\n"
        f"Method: {finding.get('method')}\n"
        f"Injection point: {finding.get('injection_point')}\n"
        f"Payload: {finding.get('payload', {}).get('raw')}\n"
        f"Case: {finding.get('payload', {}).get('case_id')} — {finding.get('payload', {}).get('case_name')}\n"
        f"Category: {finding.get('payload', {}).get('category')}\n"
        f"Indicators: {finding.get('evidence', {}).get('indicators')}\n"
        f"Baseline: {finding.get('evidence', {}).get('baseline')}\n"
        f"Injected: {finding.get('evidence', {}).get('injected')}\n"
        f"Response snippet (240 chars):\n"
        f"{(finding.get('evidence', {}).get('injected', {}).get('body_snippet') or '')[:240]}\n\n"
        "Weigh the detection indicators above against the intended effect of the payload; only mark is_true_positive true if the evidence genuinely matches the expected exploit behavior for this vulnerability class.\n\n"
        "Return JSON ONLY:\n"
        '{"is_true_positive": true|false, "confidence": "high"|"medium"|"low", '
        '"cwe": "CWE-78|CWE-1336|CWE-917|CWE-502", '
        '"crt_category": "rce_shell_injection|rce_ssti|rce_el|rce_log4shell|rce_deserialization", '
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
        runner.log_event("rce", "all", "ai_call_failed", error=str(e))
        return None


# =============================================================================
# Reward estimation (identical to stages 8-11)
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
# Finding assembly
# =============================================================================

def _build_finding(
    host: str,
    counter: int,
    sp: ScanPoint,
    payload: str,
    nonce: str,
    case: dict,
    baseline: dict,
    injected: dict,
    analysis: dict,
    ai_result: Optional[dict],
    detection_kind: str = "",
) -> dict:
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

    category = case.get("category", "")
    cmd_type = _infer_command_type(category)

    body_bytes = injected.get("body") or b""
    cmd_output_extracted = ""
    if detection_kind == "command_output":
        hit = match_any_command_output(body_bytes)
        if hit:
            cmd_output_extracted = _extract_command_output_snippet(body_bytes, hit)

    baseline_dur = float(baseline.get("duration") or 0)
    injected_dur = float(injected.get("duration") or 0)
    timing_delta = round(injected_dur - baseline_dur, 3) if (injected_dur and baseline_dur) else None

    return {
        "finding_id": f"VSL-RCE-{_safe_token(host)}-{counter:04d}",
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
            "nonce": nonce,
            "case_id": case.get("id"),
            "case_name": case.get("name"),
            "category": category,
            "tier": case.get("tier", 1),
            "command": _extract_command_for_report(payload),
            "command_type": cmd_type,
            "injection_context": sp.location,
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
            "evidence_snippet": analysis.get("evidence_snippet", ""),
            "command_output": cmd_output_extracted,
            "timing_delta": timing_delta,
            "callback_received": False,
            "detection_kind": detection_kind or analysis.get("detection_kind", ""),
        },
        "classification": {
            "vulnerability": "Remote Code Execution",
            "cwe": analysis.get("cwe", "CWE-78"),
            "crt_category": analysis.get("crt_category", "rce"),
            "confidence": analysis["confidence"],
            "severity": analysis["severity"],
            "probability": _probability(analysis["raw_score"], status),
            "command_type": cmd_type,
            "output_extracted": bool(cmd_output_extracted),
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
        "stage": "rce",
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
        "⚔️ <b>RAGNAROK // RCE STAGE COMPLETE</b> ⚔️",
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
            det = esc(str(f.get("evidence", {}).get("detection_kind") or ""))
            rew = f.get("estimated_reward") or {}
            rew_str = (f"${rew.get('min',0):,} – ${rew.get('max',0):,}"
                       if rew.get("available") else rew.get("reason", "n/a"))
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   💉 <code>{pay}</code> <i>({case})</i>")
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            lines.append(f"   🏷 {crt} • {cwe} • CRT: {crt_disp} • {conf} • det={det}")
            lines.append(f"   💰 {esc(rew_str)}")
            # Include command output if present
            cmd_output = f.get("evidence", {}).get("command_output") or ""
            if cmd_output:
                lines.append(f"   🖥 <code>{esc(cmd_output[:120])}</code>")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    emit("CONFIRMED", "🔴", confirmed)
    emit("MEDIUM", "🟡", medium)
    if not confirmed and not medium:
        lines.append(""); lines.append("✅ <i>No confirmed or medium-confidence findings.</i>")
    lines.append(""); lines.append("ᛋ <i>Stage 12 complete. Artifacts in rce/.</i>")
    return "\n".join(lines)


# =============================================================================
# Per-host scan — tiered
# =============================================================================

def _scan_host(
    runner: Runner,
    host: str,
    base_url: str,
    run_dir: Path,
    cfg: dict,
    tier0_cases: list[dict],
    tier1_cases: list[dict],
    destructive_patterns: list[str],
    base_headers: dict,
    scope_snap: Optional[dict],
    force: bool,
    ai_state: dict,
) -> tuple[list[dict], dict]:
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    host_start = time.time()
    errors: list[dict] = []
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    rce_cfg = cfg.get("rce", {}) or {}
    rate_base = float(rce_cfg.get("rate_limit_seconds", 1.0))
    profile_name = (cfg.get("profile") or {}).get("active", "balanced")
    multiplier = float((cfg.get("profile") or {}).get(profile_name, {}).get("rate_multiplier", 1.0)) or 1.0
    rate_limit = rate_base / multiplier if multiplier > 0 else rate_base
    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", rce_cfg.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(rce_cfg.get("max_requests_per_host", 500))
    max_pages = int(rce_cfg.get("max_pages_per_host", 50))
    allow_destructive = bool(rce_cfg.get("allow_destructive", False))
    timing_delay_override = rce_cfg.get("timing_delay_seconds")
    max_payloads_per_case = int(rce_cfg.get("tier0_max_payloads_per_case", 0))
    oast_domain = (rce_cfg.get("oast_domain") or "").strip() or None
    double_check = bool(rce_cfg.get("timing_double_check", True))

    pages_scanned = 0
    points_tested = 0
    payloads_sent = 0
    gated_denials = 0
    requests_made = 0
    findings: list[dict] = []
    finding_counter = 0
    tested_sigs: set = set()  # (location, path, param) already fuzzed this host

    if not urls and rce_cfg.get("require_url_inventory", True):
        return findings, {
            "pages_scanned": 0, "points_tested": 0, "payloads_sent": 0,
            "gated_denials": 0, "duration_s": 0.0,
            "errors": [{"host": host, "error": "no URL inventory"}],
            "url_sources": url_sources, "ai_calls": 0,
        }

    for url in urls[:max_pages]:
        if requests_made >= max_requests:
            runner.log_event("rce", host, "cap", reason="max_requests_per_host")
            break

        if not _is_host_allowed(url):
            gated_denials += 1
            runner.log_event("rce", host, "denied", reason="host_not_in_scope", url=url)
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
        if not resp.get("ok"):
            continue

        html = (resp.get("body") or b"").decode("utf-8", errors="replace")
        scan_points = _discover_scan_points(url, html, resp.get("headers") or {}, base_headers)
        if not scan_points:
            continue

        for sp in scan_points:
            if requests_made >= max_requests:
                break

            if sp.location != "url_query" and sp.url and not _is_host_allowed(sp.url):
                gated_denials += 1
                continue

            # Optimization: fuzz each (location, path, param) once per host.
            _sig = (sp.location, urlparse(sp.url).path, sp.name)
            if _sig in tested_sigs:
                continue
            tested_sigs.add(_sig)

            points_tested += 1

            # --- Baseline request ----------------------------------------
            try:
                bm, bu, bb, bh = sp.build(sp.original_value)
            except Exception as e:
                errors.append({"host": host, "error": f"build_baseline: {e!r}"})
                continue
            baseline = _http_request(bm, bu, timeout=timeout, headers=bh, body=bb,
                                     max_body_bytes=max_body, verify_tls=verify_tls)
            requests_made += 1
            if not baseline.get("ok"):
                continue

            # Per-param state
            tier0_family_state: dict[str, str] = {}  # family -> confirmed|medium|low
            tier0_case_confirmed: set[str] = set()

            # --- TIER 0 --------------------------------------------------
            for case in tier0_cases:
                if requests_made >= max_requests:
                    break
                case_id = case.get("id", "")
                category = case.get("category", "")
                family = _category_family(category)

                if case_id in tier0_case_confirmed:
                    continue

                payloads = list(case.get("input") or [])
                if max_payloads_per_case > 0:
                    payloads = payloads[:max_payloads_per_case]

                verification = case.get("verification", {})
                timing_block = verification.get("timing", {})
                is_timing_case = bool(timing_block)

                if is_timing_case:
                    base_delay = int(timing_block.get("delay_seconds", 5))
                    actual_delay = int(timing_delay_override) if timing_delay_override else base_delay
                    request_timeout = max(timeout, actual_delay + 10)
                    base_threshold = float(timing_block.get("threshold_seconds", 4.0))
                    actual_threshold = (
                        actual_delay * (base_threshold / base_delay)
                        if timing_delay_override and base_delay else base_threshold
                    )
                else:
                    request_timeout = timeout
                    actual_threshold = None

                for payload_tmpl in payloads:
                    if requests_made >= max_requests:
                        break

                    nonce = _make_nonce()
                    prepared = _prepare_payload(
                        payload_tmpl, nonce, oast_domain,
                        int(timing_delay_override) if timing_delay_override else None,
                        is_timing_case,
                    )
                    if prepared is None:
                        continue
                    payload = prepared

                    if not allow_destructive and _is_destructive(payload, destructive_patterns):
                        continue

                    try:
                        pm, pu, pb, ph = sp.build(payload)
                    except Exception:
                        continue
                    resp_p = _http_request(pm, pu, timeout=request_timeout, headers=ph, body=pb,
                                           max_body_bytes=max_body, verify_tls=verify_tls)
                    requests_made += 1
                    payloads_sent += 1

                    if not resp_p.get("ok"):
                        # Timeout-based timing signal
                        if is_timing_case and _is_timeout_error(resp_p.get("error")):
                            r = _verify_timing(baseline, resp_p, timing_block, actual_threshold=actual_threshold)
                            if r["confidence"] != "none":
                                cur = tier0_family_state.get(family, "none")
                                if r["confidence"] == "high":
                                    tier0_family_state[family] = "confirmed"
                                elif r["confidence"] == "medium" and cur in ("none", "low"):
                                    tier0_family_state[family] = "medium"
                        if rate_limit > 0:
                            time.sleep(rate_limit)
                        continue

                    analysis = _analyze_rce_response(
                        baseline, resp_p, payload, nonce, case, actual_threshold=actual_threshold,
                    )
                    # Jitter filter: a timing-based Critical must reproduce.
                    if (double_check and analysis.get("detection_kind") == "timing"
                            and analysis["confidence"] == "high"):
                        _stable, _extra = _recheck_timing_stable(
                            sp, payload, baseline, case, request_timeout, max_body, verify_tls, actual_threshold)
                        requests_made += _extra; payloads_sent += _extra
                        if _stable:
                            analysis["indicators"].append("timing_confirmed_stable_2x")
                        else:
                            analysis["confidence"] = "medium"
                            analysis["raw_score"] = min(analysis["raw_score"], 0.5)
                            analysis["severity"] = "medium"
                            analysis["indicators"].append("timing_jitter_unconfirmed_on_recheck")
                    status = _categorize(analysis["confidence"], analysis["fp_hit"])

                    # Update family state
                    cur = tier0_family_state.get(family, "none")
                    if analysis["confidence"] == "high":
                        tier0_family_state[family] = "confirmed"
                    elif analysis["confidence"] == "medium" and cur in ("none", "low"):
                        tier0_family_state[family] = "medium"
                    elif analysis["confidence"] == "low" and cur == "none":
                        tier0_family_state[family] = "low"

                    if status in ("CONFIRMED", "MEDIUM"):
                        ai_result = None
                        if status == "MEDIUM":
                            ai_result = _ai_classify_finding(cfg, runner, {
                                "url": resp_p.get("final_url") or resp_p.get("url"),
                                "method": pm,
                                "injection_point": {"location": sp.location, "name": sp.name},
                                "payload": {
                                    "raw": payload,
                                    "case_id": case.get("id"),
                                    "case_name": case.get("name"),
                                    "category": category,
                                },
                                "evidence": {
                                    "baseline": {
                                        "status": baseline.get("status"),
                                        "duration": baseline.get("duration"),
                                        "length": len(baseline.get("body") or b""),
                                    },
                                    "injected": {
                                        "status": resp_p.get("status"),
                                        "duration": resp_p.get("duration"),
                                        "length": len(resp_p.get("body") or b""),
                                        "body_snippet": _body_snippet(resp_p.get("body") or b""),
                                    },
                                    "indicators": analysis["indicators"],
                                },
                            }, ai_state)

                        finding_counter += 1
                        findings.append(_build_finding(
                            host, finding_counter, sp, payload, nonce, case,
                            baseline, resp_p, analysis, ai_result,
                            detection_kind=analysis.get("detection_kind", ""),
                        ))
                        if status == "CONFIRMED":
                            tier0_case_confirmed.add(case_id)
                            break

                    if rate_limit > 0:
                        time.sleep(rate_limit)

            # --- TIER 1 --------------------------------------------------
            # Runs only for families with a tier-0 signal (confirmed or medium)
            tier1_case_confirmed: set[str] = set()
            for case in tier1_cases:
                if requests_made >= max_requests:
                    break
                case_id = case.get("id", "")
                category = case.get("category", "")
                family = _category_family(category)

                if tier0_family_state.get(family, "none") in ("none",):
                    continue
                if case_id in tier1_case_confirmed:
                    continue

                payloads = list(case.get("input") or [])
                if max_payloads_per_case > 0:
                    payloads = payloads[:max_payloads_per_case]

                verification = case.get("verification", {})
                timing_block = verification.get("timing", {})
                is_timing_case = bool(timing_block)

                if is_timing_case:
                    base_delay = int(timing_block.get("delay_seconds", 5))
                    actual_delay = int(timing_delay_override) if timing_delay_override else base_delay
                    request_timeout = max(timeout, actual_delay + 10)
                    base_threshold = float(timing_block.get("threshold_seconds", 4.0))
                    actual_threshold = (
                        actual_delay * (base_threshold / base_delay)
                        if timing_delay_override and base_delay else base_threshold
                    )
                else:
                    request_timeout = timeout
                    actual_threshold = None

                for payload_tmpl in payloads:
                    if requests_made >= max_requests:
                        break
                    nonce = _make_nonce()
                    prepared = _prepare_payload(
                        payload_tmpl, nonce, oast_domain,
                        int(timing_delay_override) if timing_delay_override else None,
                        is_timing_case,
                    )
                    if prepared is None:
                        continue
                    payload = prepared

                    if not allow_destructive and _is_destructive(payload, destructive_patterns):
                        continue

                    try:
                        pm, pu, pb, ph = sp.build(payload)
                    except Exception:
                        continue
                    resp_p = _http_request(pm, pu, timeout=request_timeout, headers=ph, body=pb,
                                           max_body_bytes=max_body, verify_tls=verify_tls)
                    requests_made += 1
                    payloads_sent += 1
                    if not resp_p.get("ok"):
                        if rate_limit > 0:
                            time.sleep(rate_limit)
                        continue

                    analysis = _analyze_rce_response(
                        baseline, resp_p, payload, nonce, case, actual_threshold=actual_threshold,
                    )
                    # Jitter filter: a timing-based Critical must reproduce.
                    if (double_check and analysis.get("detection_kind") == "timing"
                            and analysis["confidence"] == "high"):
                        _stable, _extra = _recheck_timing_stable(
                            sp, payload, baseline, case, request_timeout, max_body, verify_tls, actual_threshold)
                        requests_made += _extra; payloads_sent += _extra
                        if _stable:
                            analysis["indicators"].append("timing_confirmed_stable_2x")
                        else:
                            analysis["confidence"] = "medium"
                            analysis["raw_score"] = min(analysis["raw_score"], 0.5)
                            analysis["severity"] = "medium"
                            analysis["indicators"].append("timing_jitter_unconfirmed_on_recheck")
                    status = _categorize(analysis["confidence"], analysis["fp_hit"])

                    if status in ("CONFIRMED", "MEDIUM"):
                        ai_result = None
                        if status == "MEDIUM":
                            ai_result = _ai_classify_finding(cfg, runner, {
                                "url": resp_p.get("final_url") or resp_p.get("url"),
                                "method": pm,
                                "injection_point": {"location": sp.location, "name": sp.name},
                                "payload": {
                                    "raw": payload,
                                    "case_id": case.get("id"),
                                    "case_name": case.get("name"),
                                    "category": category,
                                },
                                "evidence": {
                                    "baseline": {
                                        "status": baseline.get("status"),
                                        "duration": baseline.get("duration"),
                                        "length": len(baseline.get("body") or b""),
                                    },
                                    "injected": {
                                        "status": resp_p.get("status"),
                                        "duration": resp_p.get("duration"),
                                        "length": len(resp_p.get("body") or b""),
                                        "body_snippet": _body_snippet(resp_p.get("body") or b""),
                                    },
                                    "indicators": analysis["indicators"],
                                },
                            }, ai_state)

                        finding_counter += 1
                        findings.append(_build_finding(
                            host, finding_counter, sp, payload, nonce, case,
                            baseline, resp_p, analysis, ai_result,
                            detection_kind=analysis.get("detection_kind", ""),
                        ))
                        if status == "CONFIRMED":
                            tier1_case_confirmed.add(case_id)
                            break

                    if rate_limit > 0:
                        time.sleep(rate_limit)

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
    result_path = run_dir / "rce_result.json"
    rce_dir = run_dir / "rce"
    rce_dir.mkdir(parents=True, exist_ok=True)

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

    rce_cfg = cfg.get("rce", {}) or {}
    payloads_path = _resolve_payloads_path(rce_cfg.get("payloads_file", "payloads/rce_payloads.json"))
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    all_cases, destructive_patterns = _load_payload_library(payloads_path, cfg)
    if not all_cases:
        _write_json_atomic(result_path, {"error": "no enabled payload cases"})
        return result_path

    tier0_cases = [c for c in all_cases if c.get("tier", 1) == 0]
    tier1_cases = [c for c in all_cases if c.get("tier", 1) == 1]

    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})
    if rce_cfg.get("inject_auth", True):
        base_headers.update(_build_auth_headers(cfg))

    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {"calls": 0, "max_calls": int(ai_cfg.get("max_calls_per_run", 200))}

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    total_payloads = 0
    total_points = 0
    hosts_processed = 0

    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url: continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host: continue

        if host not in ALLOWED_HOSTS:
            runner.log_event("rce", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"})
            continue

        out_path = rce_dir / f"{_safe_token(host)}_path_rce_vulnerability.json"
        if out_path.exists() and not force:
            runner.log_event("rce", host, "skip", reason="cached", path=str(out_path))
            continue

        try:
            host_findings, stats = _scan_host(
                runner, host, base_url, run_dir, cfg,
                tier0_cases, tier1_cases, destructive_patterns, base_headers,
                scope_snap, force, ai_state,
            )
        except Exception as e:
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("rce", host, "error", error=repr(e))
            continue

        _write_host_artifact(out_path, host, base_url, stats, host_findings, stats["url_sources"])

        # Step 5: persist real findings grouped by CWE -> rce/<CWE>.json
        findings_io.save_by_cwe(run_dir, "rce", host_findings)
        hosts_processed += 1
        total_payloads += stats["payloads_sent"]
        total_points += stats["points_tested"]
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
        runner.log_event("rce", host, "complete",
                         pages=stats["pages_scanned"],
                         points=stats["points_tested"],
                         payloads=stats["payloads_sent"],
                         confirmed=confirmed, medium=medium)

    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    result = {
        "schema_version": "1.0",
        "stage": "rce",
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "hosts_in_live_scope": len(live_hosts),
        "hosts_processed": hosts_processed,
        "allowed_hosts_gated": len(ALLOWED_HOSTS),
        "duration_seconds": stage_duration,
        "totals": {
            "injection_points_tested": total_points,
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

    runner.log_event("rce", "all", "complete",
                     hosts=hosts_processed, findings=len(all_findings),
                     confirmed=by_status["CONFIRMED"], medium=by_status["MEDIUM"],
                     duration=stage_duration)

    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(run_dir, all_findings, hosts_processed, stage_duration)
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="rce")

    return result_path
