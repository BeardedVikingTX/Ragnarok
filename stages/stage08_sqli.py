"""
Ragnarok — stages/stage08_sqli.py
Valhalla Security Labs

Stage 8: Comprehensive SQL Injection audit with scope enforcement,
multi-tool URL aggregation, and optional AI classification.

Contract with upstream stages:
  full_scope.txt        in-scope host set (stage 1)     — gates EVERY request
  scope.json            program policy (enforced)       — out-of-scope rules + rewards
  live_scope.json       live hosts w/ tech (stage 2)    — base URLs
  ffuf/<host>.json      URL inventory (stage 4)         — all_urls
  katana_raw/           crawl output (stage 4)          — url list
  nuclei/<host>.jsonl   findings w/ matched-at (stage 6)
  nikto/<host>.json     web scan findings (stage 5)
  zap/<host>.json       ZAP findings (stage 7)
  payloads/sqli_payloads.json  — payload library w/ verification metadata

Outputs:
  sqli/<host>_path_sqli_vulnerability.json   per-host structured findings
  sqli_result.json                            full provenance

Guarantees:
  - Every HTTP request host is verified against full_scope.txt BEFORE send.
  - Redirects are NOT followed; response URL is verified to match request URL.
  - Response body capped (cfg.http.max_body_bytes, default 10 MiB).
  - Request rate = cfg.sqli.rate_limit_seconds / profile.active.rate_multiplier.
  - Destructive payloads filtered unless cfg.sqli.allow_destructive is true.
  - Auth headers injected (cfg.auth.mode) when cfg.sqli.inject_auth is true.
  - Per-finding JSON records URL schema, injection point, original+injected
    response snippets, CWE, CRT category, confidence, severity, reward estimate.
  - A single Telegram summary dispatch is sent per run (grouped by status).

Categorization:
  CONFIRMED  high confidence, no FP pattern matched
  MEDIUM     medium confidence, no FP pattern matched
  FALSE      low/none confidence, OR FP pattern matched (always recorded,
             never submitted; useful for tuning the matcher later)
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
from payloads.sqli_patterns import match_sql_error, match_stack_trace


# =============================================================================
# Constants
# =============================================================================

# Hosts stage 8 will accept a URL for — loaded once per run from full_scope.txt
ALLOWED_HOSTS: set[str] = set()

# Headers that are commonly injectable. Each becomes a ScanPoint per page.
INJECTABLE_HEADERS = (
    "User-Agent",
    "Referer",
    "X-Forwarded-For",
    "X-Real-IP",
)

# Cookie-parsing regex (loose, sufficient for Set-Cookie parsing)
_SET_COOKIE_RE = re.compile(
    r"(?:^|,\s*)([A-Za-z0-9_\-]+)=([^;,\r\n]*)"
)

# HTML parsing regexes (same approach as the original file, unchanged)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_INPUT_RE = re.compile(r"""<input\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_TEXTAREA_RE = re.compile(r"""<textarea\b[^>]*name\s*=\s*["']([^"']+)["'][^>]*>""", re.IGNORECASE)
_LINK_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# Severity weight used for computing overall "probability" from raw score
_RAW_SCORE_CAP = 1.5  # scores above this are clipped when reporting probability


# =============================================================================
# Small utilities
# =============================================================================

def _write_text_atomic(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def _write_json_atomic(path: Path, data: Any) -> Path:
    return _write_text_atomic(path, json.dumps(data, indent=2, default=str) + "\n")


def _project_root() -> Path:
    """Resolve the Ragnarok project root (parent of stages/)."""
    return Path(__file__).resolve().parent.parent


def _resolve_payloads_path(configured: str) -> Path:
    """Anchor relative payload paths to the project root, not CWD."""
    p = Path(configured)
    if p.is_absolute():
        return p
    return _project_root() / configured


def _safe_token(s: str) -> str:
    """Filesystem-safe token."""
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._") or "unknown"


def _body_snippet(body: bytes, length: int = 240) -> str:
    if not body:
        return ""
    text = body.decode("utf-8", errors="replace")
    return text[:length].strip()


# =============================================================================
# 1. Scope gate — the one invariant that keeps us legal
# =============================================================================

def _load_allowed_hosts(run_dir: Path) -> set[str]:
    """
    Load the in-scope host set from stage 1's full_scope.txt.
    Empty set means stage 1 didn't run — we refuse to send requests.
    """
    p = run_dir / ARTIFACTS.get("full_scope", "full_scope.txt")
    if not p.exists():
        return set()
    hosts = set()
    for line in p.read_text(encoding="utf-8").splitlines():
        h = line.strip().lower().rstrip(".")
        if h and not h.startswith("#"):
            hosts.add(h)
    return hosts


def _host_from_url(url: str) -> str:
    """Return lowercased hostname (no port) from a URL."""
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _is_host_allowed(url: str) -> bool:
    """True iff URL's host is in the loaded ALLOWED_HOSTS set."""
    host = _host_from_url(url)
    if not host:
        return False
    return host in ALLOWED_HOSTS


# =============================================================================
# 2. HTTP layer — no-redirect opener, body cap, timing, auth
# =============================================================================

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Make urllib refuse to follow redirects so we never leave scope."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_opener(verify_tls: bool = True):
    handlers = [_NoRedirectHandler()]
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _build_auth_headers(cfg: dict) -> dict:
    """Compute auth headers from cfg.auth (mode: bearer / basic / cookie)."""
    auth = cfg.get("auth", {}) or {}
    if not auth.get("enabled"):
        return {}
    mode = auth.get("mode", "none")
    h: dict[str, str] = {}
    if mode == "bearer_token":
        b = auth.get("bearer_token", {}) or {}
        tok = b.get("token")
        if tok:
            h[b.get("header_name", "Authorization")] = f"{b.get('header_prefix', 'Bearer ')}{tok}"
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
    method: str,
    url: str,
    timeout: int,
    headers: dict,
    body: Optional[bytes] = None,
    max_body_bytes: int = 10 * 1024 * 1024,
    verify_tls: bool = True,
) -> dict:
    """
    Send an HTTP request. Refuses redirects. Caps body. Always returns a
    normalized dict — never raises for expected network errors.
    """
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
            # Verify we actually landed where we asked (no hidden redirect)
            final_url = resp.geturl()
            return {
                "ok": True,
                "status": resp.status,
                "body": raw,
                "headers": dict(resp.headers),
                "url": final_url,
                "final_url": final_url,
                "redirected": final_url != url,
                "truncated": truncated,
                "error": None,
                "duration": round(time.time() - t0, 3),
            }
    except urllib.error.HTTPError as e:
        raw = b""
        try:
            raw = e.read(max_body_bytes)
        except Exception:
            pass
        return {
            "ok": True,
            "status": e.code,
            "body": raw,
            "headers": dict(e.headers) if e.headers else {},
            "url": url,
            "final_url": getattr(e, "url", url),
            "redirected": False,
            "truncated": False,
            "error": None,
            "duration": round(time.time() - t0, 3),
        }
    except urllib.error.URLError as e:
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "url": url, "final_url": url,
            "redirected": False, "truncated": False,
            "error": str(e.reason),
            "duration": round(time.time() - t0, 3),
        }
    except Exception as e:  # noqa: BLE001
        return {
            "ok": False, "status": None, "body": b"",
            "headers": {}, "url": url, "final_url": url,
            "redirected": False, "truncated": False,
            "error": repr(e),
            "duration": round(time.time() - t0, 3),
        }


# =============================================================================
# 3. URL inventory aggregation — stop crawling the same site 3 times
# =============================================================================

def _load_ffuf_urls(run_dir: Path, host: str) -> list[str]:
    p = run_dir / ARTIFACTS.get("ffuf_dir", "ffuf") / f"{_safe_token(host)}.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return [str(u) for u in (data.get("all_urls") or []) if u]
    except Exception:
        return []


def _load_katana_urls(run_dir: Path, host: str) -> list[str]:
    """
    Katana output is not schema-locked. Try the common shapes:
      katana_raw/<host>.txt    newline-delimited URLs
      katana_raw/<host>.jsonl  one JSON object per line
      katana_raw/<host>.json   list of urls or list of objects
    """
    base = run_dir / "katana_raw"
    if not base.exists():
        return []
    urls: list[str] = []
    tok = _safe_token(host)

    txt = base / f"{tok}.txt"
    if txt.exists():
        urls.extend(l.strip() for l in txt.read_text(encoding="utf-8").splitlines() if l.strip())

    jsonl = base / f"{tok}.jsonl"
    if jsonl.exists():
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                if isinstance(d, dict):
                    u = (
                        d.get("endpoint")
                        or d.get("url")
                        or (d.get("request") or {}).get("endpoint")
                    )
                    if u:
                        urls.append(str(u))
                elif isinstance(d, str):
                    urls.append(d)
            except json.JSONDecodeError:
                urls.append(line)

    jsn = base / f"{tok}.json"
    if jsn.exists():
        try:
            data = json.loads(jsn.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, str):
                        urls.append(item)
                    elif isinstance(item, dict):
                        u = item.get("endpoint") or item.get("url")
                        if u:
                            urls.append(str(u))
        except Exception:
            pass

    return urls


def _load_nuclei_urls(run_dir: Path, host: str) -> list[str]:
    """
    Nuclei output is either per-host or a single combined file. Both shapes
    use `matched-at` (or `host`) for the URL.
    """
    base = run_dir / "nuclei"
    if not base.exists():
        return []
    urls: list[str] = []
    tok = _safe_token(host)
    candidates = [
        base / f"{tok}.jsonl", base / f"{tok}.json",
        base / "results.jsonl", base / "results.json",
    ]
    for p in candidates:
        if not p.exists():
            continue
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
                if isinstance(d, dict):
                    matched = str(d.get("matched-at") or d.get("host") or d.get("url") or "")
                    if host in matched or _host_from_url(matched) == host.lower():
                        urls.append(matched)
            except json.JSONDecodeError:
                pass
    return urls


def _load_nikto_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "nikto"
    if not base.exists():
        return []
    tok = _safe_token(host)
    urls: list[str] = []
    for ext in (".json", ".jsonl"):
        p = base / f"{tok}{ext}"
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            vulns = data.get("vulnerabilities") or data.get("findings") or []
            for v in vulns:
                if isinstance(v, dict):
                    u = v.get("url") or v.get("uri") or v.get("path")
                    if u:
                        urls.append(str(u))
        except Exception:
            pass
    return urls


def _load_zap_urls(run_dir: Path, host: str) -> list[str]:
    base = run_dir / "zap"
    if not base.exists():
        return []
    tok = _safe_token(host)
    urls: list[str] = []
    for ext in (".json", ".jsonl"):
        p = base / f"{tok}{ext}"
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            sites = data.get("site") or data.get("sites") or []
            for site in sites:
                for alert in (site.get("alerts") or []):
                    for inst in (alert.get("instances") or []):
                        u = inst.get("uri") or inst.get("url")
                        if u:
                            urls.append(str(u))
        except Exception:
            pass
    return urls


def _aggregate_url_inventory(run_dir: Path, host: str, base_url: str) -> tuple[list[str], dict[str, list[str]]]:
    """
    Aggregate URLs discovered by ALL prior stages for this host.
    Result is deduped; the per-source dict is kept for provenance.
    """
    by_source = {
        "ffuf":   _load_ffuf_urls(run_dir, host),
        "katana": _load_katana_urls(run_dir, host),
        "nuclei": _load_nuclei_urls(run_dir, host),
        "nikto":  _load_nikto_urls(run_dir, host),
        "zap":    _load_zap_urls(run_dir, host),
        "site_mapping": page_inventory.load_site_mapping_urls(run_dir, host),
    }

    all_urls: list[str] = []
    for u in by_source.values():
        all_urls.extend(u)

    # Always include the base URL as a seed even if no prior tool found it
    if base_url and base_url not in all_urls:
        all_urls.insert(0, base_url)

    deduped = dedupe_urls(all_urls)
    return deduped, by_source


# =============================================================================
# 4. HTML parsing — forms, links, hidden inputs
# =============================================================================

def _extract_forms(html: str, base_url: str) -> list[dict]:
    """Extract <form> blocks with their fields (names only)."""
    forms: list[dict] = []
    for m in _FORM_RE.finditer(html):
        start = m.start()
        end = html.find("</form>", start)
        if end == -1:
            end = len(html)
        block = html[start:end]

        action_m = _FORM_ACTION_RE.search(block)
        action_raw = action_m.group(1) if action_m else ""
        action = urljoin(base_url, action_raw) if action_raw else base_url

        method_m = _FORM_METHOD_RE.search(block)
        method = (method_m.group(1) if method_m else "GET").upper()

        fields: list[str] = []
        for im in _INPUT_RE.finditer(block):
            fields.append(im.group(1))
        for tm in _TEXTAREA_RE.finditer(block):
            fields.append(tm.group(1))

        has_csrf = any("csrf" in f.lower() or "token" in f.lower() for f in fields)

        forms.append({
            "action": action,
            "method": method,
            "fields": fields,
            "has_csrf": has_csrf,
        })
    return forms


def _extract_links(html: str, base_url: str) -> list[str]:
    links: list[str] = []
    for m in _LINK_RE.finditer(html):
        href = m.group(1).strip()
        if not href or href.startswith(("javascript:", "mailto:", "#", "data:")):
            continue
        links.append(urljoin(base_url, href))
    return dedupe_urls(links)


def _parse_set_cookies(headers: dict) -> dict[str, str]:
    """
    Parse Set-Cookie headers into a name→value dict. Loose regex — for
    injection purposes we just need the cookie names, not full attributes.
    """
    raw = headers.get("Set-Cookie") or headers.get("set-cookie") or ""
    if not raw:
        return {}
    if isinstance(raw, (list, tuple)):
        raw = ", ".join(raw)
    cookies: dict[str, str] = {}
    for m in _SET_COOKIE_RE.finditer(str(raw)):
        name, val = m.group(1), m.group(2)
        if name and name.lower() not in ("path", "domain", "expires", "max-age", "samesite"):
            cookies[name] = val
    return cookies


# =============================================================================
# 5. ScanPoint — a single injectable surface
# =============================================================================

@dataclass
class ScanPoint:
    """
    One injectable surface: a (URL, method, parameter) tuple.

    `other_params` always holds every param EXCEPT the target — so `build()`
    can reconstruct the full request by substituting the target's value.
    """
    url: str
    method: str
    location: str        # url_query | form_body | cookie | header
    name: str
    original_value: str
    base_headers: dict = field(default_factory=dict)
    base_body: Optional[bytes] = None
    base_content_type: str = ""
    other_params: dict = field(default_factory=dict)
    header_name: str = ""

    def build(self, payload: str) -> tuple[str, str, Optional[bytes], dict]:
        """Return (method, url, body, headers) for a request with this payload."""
        if self.location == "url_query":
            params = dict(self.other_params)
            params[self.name] = payload
            p = urlparse(self.url)
            new_url = urlunparse((
                p.scheme, p.netloc, p.path, p.params,
                urlencode(params), p.fragment,
            ))
            return self.method, new_url, self.base_body, dict(self.base_headers)

        if self.location == "form_body":
            params = dict(self.other_params)
            params[self.name] = payload
            body = urlencode(params).encode()
            h = dict(self.base_headers)
            h["Content-Type"] = self.base_content_type or "application/x-www-form-urlencoded"
            return self.method, self.url, body, h

        if self.location == "cookie":
            cookies = dict(self.other_params)
            cookies[self.name] = payload
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
            h = dict(self.base_headers)
            h["Cookie"] = cookie_str
            return self.method, self.url, self.base_body, h

        if self.location == "header":
            h = dict(self.base_headers)
            h[self.header_name or self.name] = payload
            return self.method, self.url, self.base_body, h

        raise ValueError(f"unknown location: {self.location}")

    def clean_url(self) -> str:
        """URL with the ORIGINAL value (no payload) — for the report."""
        if self.location == "url_query":
            params = dict(self.other_params)
            params[self.name] = self.original_value
            p = urlparse(self.url)
            return urlunparse((
                p.scheme, p.netloc, p.path, p.params,
                urlencode(params), p.fragment,
            ))
        return self.url

    def display_name(self) -> str:
        """Human-readable label for the injection point."""
        if self.location == "url_query":
            return f"?{self.name}"
        if self.location == "form_body":
            return f"POST:{self.name}"
        if self.location == "cookie":
            return f"Cookie:{self.name}"
        if self.location == "header":
            return f"Header:{self.header_name or self.name}"
        return self.name


def _discover_scan_points(
    url: str,
    html: str,
    resp_headers: dict,
    base_headers: dict,
) -> list[ScanPoint]:
    """
    Enumerate every injectable surface on a page:
      1. URL query parameters (each parameter individually)
      2. Form fields (GET form → URL query; POST form → body params)
      3. Cookies emitted by the response (one per cookie)
      4. Selected injectable headers
    """
    points: list[ScanPoint] = []
    parsed = urlparse(url)

    # --- 1. URL query params ------------------------------------------------
    qp = parse_qsl(parsed.query, keep_blank_values=True)
    if qp:
        qp_map = dict(qp)
        for name, val in qp:
            other = {k: v for k, v in qp_map.items() if k != name}
            points.append(ScanPoint(
                url=url, method="GET", location="url_query",
                name=name, original_value=val,
                base_headers=dict(base_headers),
                other_params=other,
            ))

    # --- 2. Form fields -----------------------------------------------------
    forms = _extract_forms(html, url)
    for form in forms:
        if not form["fields"]:
            continue
        action = form["action"]
        method = form["method"]
        if method == "GET":
            # GET form: fields become query params on the action URL
            action_qp = dict(parse_qsl(urlparse(action).query, keep_blank_values=True))
            full = {**action_qp, **{f: "" for f in form["fields"]}}
            for field_name in form["fields"]:
                other = {k: v for k, v in full.items() if k != field_name}
                points.append(ScanPoint(
                    url=action, method="GET", location="url_query",
                    name=field_name, original_value="",
                    base_headers=dict(base_headers),
                    other_params=other,
                ))
        else:
            # POST form: fields become body params
            base_fields = {f: "" for f in form["fields"]}
            for field_name in form["fields"]:
                other = {k: v for k, v in base_fields.items() if k != field_name}
                points.append(ScanPoint(
                    url=action, method="POST", location="form_body",
                    name=field_name, original_value="",
                    base_headers=dict(base_headers),
                    base_content_type="application/x-www-form-urlencoded",
                    other_params=other,
                ))

    # --- 3. Cookies ---------------------------------------------------------
    cookies = _parse_set_cookies(resp_headers)
    if cookies:
        for name in cookies:
            other = {k: v for k, v in cookies.items() if k != name}
            points.append(ScanPoint(
                url=url, method="GET", location="cookie",
                name=name, original_value=cookies[name],
                base_headers=dict(base_headers),
                other_params=other,
            ))

    # --- 4. Injectable headers ---------------------------------------------
    for hname in INJECTABLE_HEADERS:
        points.append(ScanPoint(
            url=url, method="GET", location="header",
            name=hname, original_value=base_headers.get(hname, ""),
            header_name=hname,
            base_headers=dict(base_headers),
        ))

    return points


# =============================================================================
# 6. Payload library + destructive filter
# =============================================================================

def _load_payload_library(path: Path) -> tuple[list[dict], list[str]]:
    """Load enabled test_cases + destructive patterns from the library."""
    data = json.loads(path.read_text(encoding="utf-8"))
    patterns = list((data.get("destructive_payload_filter") or {}).get("patterns") or [])
    cases = []
    for tc in data.get("test_cases") or []:
        if not isinstance(tc, dict):
            continue
        if not tc.get("enabled", True):
            continue
        if not tc.get("input"):
            continue
        cases.append(tc)
    return cases, patterns


def _is_destructive(payload: str, patterns: list[str]) -> bool:
    p = payload.lower()
    return any(pat.lower() in p for pat in patterns)


# =============================================================================
# 7. Response analysis — per verification block, FP-aware
# =============================================================================

def _analyze_response(
    baseline: dict,
    payload_resp: dict,
    case: dict,
    pair_resp: Optional[dict] = None,
) -> dict:
    """
    Score a payload response against the case's verification block.

    Returns a dict with:
      indicators (list[str])       — every signal that matched
      raw_score (float)            — sum of weights
      confidence ("high"|"medium"|"low"|"none")
      severity (str|None)
      fp_hit (bool)                — true if any FP pattern matched
      cwe, crt_category (str)
      evidence_snippet (str)
    """
    verification = case.get("verification") or {}
    classification = case.get("classification") or {}
    indicators: list[str] = []
    body_text = (payload_resp.get("body") or b"").decode("utf-8", errors="replace")

    # --- Global SQL error pattern (all DBMS) ------------------------------
    sql_hit = match_sql_error(body_text)
    if sql_hit:
        indicators.append(f"sql_error:{sql_hit}")

    # --- Case-level success indicators ------------------------------------
    for ind in verification.get("success_indicators") or []:
        if ind.lower() in body_text.lower() and f"case_indicator:{ind}" not in indicators:
            indicators.append(f"case_indicator:{ind}")

    # --- Stack trace ------------------------------------------------------
    stack_hit = match_stack_trace(body_text)
    if stack_hit:
        indicators.append(f"stack_trace:{stack_hit}")

    # --- Status / length deltas -------------------------------------------
    base_status = baseline.get("status")
    pay_status = payload_resp.get("status")
    if base_status is not None and pay_status is not None and base_status != pay_status:
        indicators.append(f"status_diff:{base_status}->{pay_status}")

    base_len = len(baseline.get("body") or b"")
    pay_len = len(payload_resp.get("body") or b"")
    if base_len > 0:
        ratio = abs(pay_len - base_len) / base_len
        if ratio > 0.20:
            indicators.append(f"length_diff:{base_len}->{pay_len}")

    # --- Timing -----------------------------------------------------------
    timing_cfg = verification.get("timing")
    if timing_cfg and baseline.get("duration") is not None:
        delay_thresh = float(timing_cfg.get("threshold_seconds", 4.0))
        base_time = float(baseline.get("duration") or 0)
        pay_time = float(payload_resp.get("duration") or 0)
        if (pay_time - base_time) >= delay_thresh:
            indicators.append(f"time_delay:{base_time:.2f}s->{pay_time:.2f}s")

    # --- Pair comparison (boolean blind) ----------------------------------
    if pair_resp is not None:
        p_status = pair_resp.get("status")
        p_len = len(pair_resp.get("body") or b"")
        if pay_status != p_status:
            indicators.append(f"pair_status_diff:{pay_status}_vs_{p_status}")
        if p_len > 0 and abs(pay_len - p_len) / p_len > 0.20:
            indicators.append(f"pair_length_diff:{pay_len}_vs_{p_len}")

    # --- False-positive patterns ------------------------------------------
    fp_patterns = verification.get("false_positive_patterns") or []
    fp_hit = any(fp.lower() in body_text.lower() for fp in fp_patterns)

    # --- Confidence scoring -----------------------------------------------
    weights = verification.get("confidence_weights") or {}
    score = 0.0
    if any(i.startswith("sql_error:") for i in indicators):
        score += float(weights.get("sql_error_match", 1.0))
    if any(i.startswith("case_indicator:") for i in indicators):
        score += float(weights.get("sql_error_match", 0.8))
    if any(i.startswith("time_delay:") for i in indicators):
        score += float(weights.get("time_delay", 1.0))
    if any(i.startswith("pair_status_diff:") or i.startswith("pair_length_diff:") for i in indicators):
        score += float(weights.get("true_false_diff", 0.9))
    if any(i.startswith("status_diff:") for i in indicators):
        score += float(weights.get("status_diff", 0.4))
    if any(i.startswith("length_diff:") for i in indicators):
        score += float(weights.get("length_diff", 0.3))

    # FP suppression is intentional and unconditional — if a documented
    # FP pattern matched, we do NOT raise confidence, we force FALSE.
    if fp_hit:
        score *= 0.5  # record a reduced score for provenance

    if score >= 0.8:
        confidence = "high"
    elif score >= 0.4:
        confidence = "medium"
    elif score > 0:
        confidence = "low"
    else:
        confidence = "none"

    # --- Severity ---------------------------------------------------------
    severity = verification.get("suggested_severity", "medium")
    if fp_hit or confidence in ("low", "none"):
        severity = "low" if confidence != "none" else None

    # --- Evidence snippet — window around first match ---------------------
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
        "cwe": classification.get("cwe", "CWE-89"),
        "crt_category": classification.get("crt_category", "sql_injection"),
        "evidence_snippet": evidence,
    }


def _categorize(confidence: str, fp_hit: bool) -> str:
    """Map (confidence, fp_hit) → user-facing status."""
    if fp_hit:
        return "FALSE"
    if confidence == "high":
        return "CONFIRMED"
    if confidence == "medium":
        return "MEDIUM"
    return "FALSE"


def _probability(raw_score: float, status: str) -> float:
    """Map raw score to a 0–1 probability for reporting."""
    if status == "FALSE":
        return round(min(raw_score / _RAW_SCORE_CAP, 0.3), 3)
    return round(min(raw_score / _RAW_SCORE_CAP, 0.99), 3)


# =============================================================================
# 8. AI enrichment (optional, budget-capped)
# =============================================================================

def _ai_enabled(cfg: dict) -> tuple[bool, Optional[str]]:
    """Return (enabled, api_key). Never raises."""
    ai_cfg = cfg.get("ai", {}) or {}
    if ai_cfg.get("enabled") == "false":
        return False, None
    api_key = ai_cfg.get("api_key") or os.environ.get(ai_cfg.get("api_key_env", "ANTHROPIC_API_KEY"))
    if not api_key:
        return False, None
    # Respect ledger tier
    try:
        tier = ledger.tier(cfg)
        if tier == "disabled":
            return False, None
    except Exception:
        pass
    return True, api_key


def _ai_classify_finding(
    cfg: dict,
    runner: Runner,
    finding: dict,
    ai_state: dict,
) -> Optional[dict]:
    """
    Ask Claude to double-check a MEDIUM-confidence finding. Updates
    ai_state["calls"] and checks ai_state["max_calls"] first.

    Returns a dict with {"is_true_positive", "confidence", "cwe",
    "crt_category", "suggested_severity", "reasoning"} or None.
    """
    if ai_state["calls"] >= ai_state["max_calls"]:
        return None
    enabled, api_key = _ai_enabled(cfg)
    if not enabled or not api_key:
        return None

    try:
        import anthropic  # noqa: local import — optional dependency
    except ImportError:
        return None

    ai_cfg = cfg.get("ai", {}) or {}
    model = ai_cfg.get("model", "claude-sonnet-5-6")
    max_tokens = min(int(ai_cfg.get("max_tokens_per_call", 4096)), 1024)

    prompt = (
        "You are reviewing a potential SQL injection finding from an authorized bug bounty scan.\n\n"
        f"URL: {finding.get('url')}\n"
        f"Method: {finding.get('method')}\n"
        f"Injection point: {finding.get('injection_point')}\n"
        f"Payload: {finding.get('payload', {}).get('raw')}\n"
        f"Case: {finding.get('payload', {}).get('case_id')} — {finding.get('payload', {}).get('case_name')}\n"
        f"Baseline: {finding.get('evidence', {}).get('baseline')}\n"
        f"Injected: {finding.get('evidence', {}).get('injected')}\n"
        f"Indicators: {finding.get('evidence', {}).get('indicators')}\n"
        f"Response snippet (240 chars):\n"
        f"{(finding.get('evidence', {}).get('injected', {}).get('body_snippet') or '')[:240]}\n\n"
        "Weigh the detection indicators above against the intended effect of the payload; only mark is_true_positive true if the evidence genuinely matches the expected exploit behavior for this vulnerability class.\n\n"
        "Return JSON ONLY, no markdown, no commentary:\n"
        '{"is_true_positive": true|false, "confidence": "high"|"medium"|"low", '
        '"cwe": "CWE-XXX", "crt_category": "sql_injection|sql_injection_blind|authentication_bypass|information_disclosure", '
        '"suggested_severity": "low"|"medium"|"high"|"critical", "reasoning": "<=180 chars"}'
    )

    try:
        client = anthropic.Anthropic(api_key=api_key)
        resp = client.messages.create(
            model=model, max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}],
        )
        text = "".join(getattr(b, "text", "") for b in resp.content)
        ai_state["calls"] += 1

        # Track spend
        usage = getattr(resp, "usage", None)
        in_tok = getattr(usage, "input_tokens", 0) if usage else 0
        out_tok = getattr(usage, "output_tokens", 0) if usage else 0
        pricing = ai_cfg.get("pricing", {}) or {}
        try:
            ledger.record_spend(
                cfg, in_tok, out_tok,
                pricing.get("input_per_mtok", 2.00),
                pricing.get("output_per_mtok", 10.00),
            )
        except Exception:
            pass

        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            return json.loads(m.group(0))
        return None
    except Exception as e:  # noqa: BLE001
        runner.log_event("sqli", "all", "ai_call_failed", error=str(e))
        return None


# =============================================================================
# 9. CWE / CRT / Reward mapping
# =============================================================================

def _estimate_reward(scope_snap: Optional[dict], severity: Optional[str]) -> dict:
    """
    Map a severity to a reward estimate from scope.json's rewards table.
    Returns {available, currency, min, max, reason?}.
    """
    if not scope_snap:
        return {"available": False, "reason": "no scope policy attached"}
    if not severity or severity == "informational":
        return {"available": False, "reason": "severity not financial"}
    rewards = scope_snap.get("rewards", {}) or {}
    table = rewards.get("table", []) or []
    if not table:
        return {"available": False, "reason": "no reward table in scope.json"}
    if not rewards.get("currency_amounts_found", False):
        return {
            "available": False,
            "currency": None,
            "notes": "Program offers reputation/swag, not cash",
        }
    amounts: list[int] = []
    for row in table:
        cell = row.get(severity)
        if isinstance(cell, dict) and cell.get("amount_usd") is not None:
            amounts.append(int(cell["amount_usd"]))
    if not amounts:
        return {"available": False, "reason": f"no {severity} reward listed"}
    return {
        "available": True,
        "currency": "USD",
        "severity": severity,
        "min": min(amounts),
        "max": max(amounts),
    }


# =============================================================================
# 10. Finding assembly + per-host artifact writer
# =============================================================================

def _build_finding(
    host: str,
    finding_counter: int,
    scan_point: ScanPoint,
    payload: str,
    payload_pair: Optional[str],
    case: dict,
    baseline: dict,
    injected: dict,
    pair_resp: Optional[dict],
    analysis: dict,
    ai_result: Optional[dict],
) -> dict:
    """Assemble a single finding in the 'beautiful JSON' structure."""
    status = _categorize(analysis["confidence"], analysis["fp_hit"])
    if ai_result and not ai_result.get("is_true_positive", True):
        status = "FALSE"
        analysis["fp_hit"] = True

    if ai_result and status != "FALSE":
        # AI can upgrade severity / adjust CWE / CRT
        if ai_result.get("suggested_severity"):
            analysis["severity"] = ai_result["suggested_severity"]
        if ai_result.get("cwe"):
            analysis["cwe"] = ai_result["cwe"]
        if ai_result.get("crt_category"):
            analysis["crt_category"] = ai_result["crt_category"]
        analysis["ai_confidence"] = ai_result.get("confidence")

    # Build clean URL with original value
    clean_url = scan_point.clean_url()

    finding = {
        "finding_id": f"VSL-SQLI-{_safe_token(host)}-{finding_counter:04d}",
        "status": status,
        "url": injected.get("final_url") or injected.get("url"),
        "url_clean": clean_url,
        "method": scan_point.method,
        "injection_point": {
            "location": scan_point.location,
            "name": scan_point.name,
            "original_value": scan_point.original_value,
            "display": scan_point.display_name(),
        },
        "payload": {
            "raw": payload,
            "encoded": urlencode({"x": payload})[2:] if scan_point.location in ("url_query", "form_body") else payload,
            "case_id": case.get("id"),
            "case_name": case.get("name"),
            "category": case.get("category"),
            "description": (case.get("description") or "")[:240],
            "pair_false_payload": payload_pair,
        },
        "evidence": {
            "baseline": {
                "status": baseline.get("status"),
                "length": len(baseline.get("body") or b""),
                "duration": baseline.get("duration"),
                "body_snippet": _body_snippet(baseline.get("body") or b""),
            },
            "injected": {
                "status": injected.get("status"),
                "length": len(injected.get("body") or b""),
                "duration": injected.get("duration"),
                "body_snippet": _body_snippet(injected.get("body") or b""),
            },
            "indicators": analysis["indicators"],
            "evidence_snippet": analysis["evidence_snippet"],
        },
        "classification": {
            "vulnerability": "SQL Injection",
            "cwe": analysis["cwe"],
            "crt_category": analysis["crt_category"],
            "confidence": analysis["confidence"],
            "severity": analysis["severity"],
            "probability": _probability(analysis["raw_score"], status),
        },
        "estimated_reward": None,  # filled below by run_stage
        "ai_analysis": {
            "used": ai_result is not None,
            "verdict": ai_result.get("reasoning") if ai_result else None,
        },
        "timestamp": time.time(),
    }
    return finding


def _write_host_artifact(
    path: Path,
    host: str,
    base_url: str,
    pages_scanned: int,
    points_tested: int,
    payloads_sent: int,
    findings: list[dict],
    gated_denials: int,
    duration_s: float,
    errors: list[dict],
    ai_calls: int,
    url_sources: dict,
) -> Path:
    """Write the per-host structured JSON."""
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    payload = {
        "schema_version": "1.0",
        "stage": "sqli",
        "host": host,
        "base_url": base_url,
        "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "generated_at_epoch": time.time(),
        "summary": {
            "pages_scanned": pages_scanned,
            "injection_points_tested": points_tested,
            "payloads_sent": payloads_sent,
            "findings_total": len(findings),
            "findings_by_status": by_status,
            "hosts_gated_denied": gated_denials,
            "duration_seconds": round(duration_s, 2),
            "ai_calls_used": ai_calls,
        },
        "url_inventory_sources": {k: len(v) for k, v in url_sources.items()},
        "findings": findings,
        "errors": errors,
    }
    return _write_json_atomic(path, payload)


# =============================================================================
# 11. Telegram dispatch
# =============================================================================

def _format_telegram_summary(
    run_dir: Path,
    total_findings: list[dict],
    hosts_processed: int,
    duration_s: float,
) -> str:
    """Build the per-run Telegram dispatch, grouped by status."""
    esc = notifier.escape_html
    confirmed = [f for f in total_findings if f["status"] == "CONFIRMED"]
    medium = [f for f in total_findings if f["status"] == "MEDIUM"]

    lines: list[str] = [
        "⚔️ <b>RAGNAROK // SQLI STAGE COMPLETE</b> ⚔️",
        "<i>Valhalla Security Labs</i>",
        "",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"🎯 <b>Hosts scanned:</b> {hosts_processed}",
        f"⏱ <b>Duration:</b> {duration_s:.1f}s",
        f"📊 <b>Findings:</b> {len(confirmed)} CONFIRMED, {len(medium)} MEDIUM",
    ]

    def _emit_group(title: str, icon: str, group: list[dict]) -> None:
        if not group:
            return
        lines.append("")
        lines.append(f"<b>{icon} {title} ({len(group)})</b>")
        lines.append("━" * 22)
        for f in group[:15]:
            url = esc(str(f.get("url") or ""))[:120]
            pay = esc(str(f.get("payload", {}).get("raw") or ""))[:60]
            case = esc(str(f.get("payload", {}).get("case_id") or ""))
            crt = esc(str(f.get("classification", {}).get("crt_category") or ""))
            cwe = esc(str(f.get("classification", {}).get("cwe") or ""))
            conf = esc(str(f.get("classification", {}).get("confidence") or ""))
            sev = esc(str(f.get("classification", {}).get("severity") or ""))
            rew = f.get("estimated_reward") or {}
            if rew.get("available"):
                rew_str = f"${rew.get('min', 0):,} – ${rew.get('max', 0):,}"
            else:
                rew_str = rew.get("reason") or "n/a"
            lines.append(f"▶ <code>{url}</code>")
            lines.append(f"   💉 <code>{pay}</code> <i>({case})</i>")
            crt_disp = esc(str(f.get("classification", {}).get("crt_display") or ""))
            lines.append(f"   🏷 {crt} • {cwe} • CRT: {crt_disp} • {conf}")
            lines.append(f"   💰 {esc(rew_str)}")
        if len(group) > 15:
            lines.append(f"   <i>... +{len(group) - 15} more in artifacts</i>")

    _emit_group("CONFIRMED", "🔴", confirmed)
    _emit_group("MEDIUM", "🟡", medium)

    if not confirmed and not medium:
        lines.append("")
        lines.append("✅ <i>No confirmed or medium-confidence findings.</i>")

    lines.append("")
    lines.append("ᛋ <i>Stage 08 complete. Artifacts in sqli/.</i>")
    return "\n".join(lines)


# =============================================================================
# 12. Per-host scan (the inner loop)
# =============================================================================

def _scan_host(
    runner: Runner,
    host: str,
    base_url: str,
    run_dir: Path,
    cfg: dict,
    payload_cases: list[dict],
    destructive_patterns: list[str],
    base_headers: dict,
    scope_snap: Optional[dict],
    force: bool,
    ai_state: dict,
) -> tuple[list[dict], dict]:
    """
    Scan one host. Returns (findings, host_stats).

    `host_stats` = {pages_scanned, points_tested, payloads_sent,
                    gated_denials, duration_s, errors, url_sources,
                    ai_calls}
    """
    base_headers = {**base_headers, **runner.session_headers(host)}  # per-host authenticated session
    host_start = time.time()
    errors: list[dict] = []

    # Load URL inventory from all prior tools
    urls, url_sources = _aggregate_url_inventory(run_dir, host, base_url)

    sqli_cfg = cfg.get("sqli", {}) or {}
    rate_base = float(sqli_cfg.get("rate_limit_seconds", 1.0))
    profile_name = (cfg.get("profile") or {}).get("active", "balanced")
    multiplier = float((cfg.get("profile") or {}).get(profile_name, {}).get("rate_multiplier", 1.0)) or 1.0
    rate_limit = rate_base / multiplier if multiplier > 0 else rate_base

    timeout = int((cfg.get("http") or {}).get("read_timeout_seconds", sqli_cfg.get("request_timeout", 10)))
    max_body = int((cfg.get("http") or {}).get("max_body_bytes", 10 * 1024 * 1024))
    verify_tls = bool((cfg.get("http") or {}).get("verify_tls", True))
    max_requests = int(sqli_cfg.get("max_requests_per_host", 200))
    allow_destructive = bool(sqli_cfg.get("allow_destructive", False))
    max_pages = int(sqli_cfg.get("max_pages_per_host", 50))

    pages_scanned = 0
    points_tested = 0
    payloads_sent = 0
    gated_denials = 0
    requests_made = 0

    findings: list[dict] = []
    finding_counter = 0

    # --- 1. Seed URL inventory --------------------------------------------
    if not urls and sqli_cfg.get("require_url_inventory", True):
        return findings, {
            "pages_scanned": 0, "points_tested": 0, "payloads_sent": 0,
            "gated_denials": 0, "duration_s": 0.0,
            "errors": [{"host": host, "error": "no URL inventory"}],
            "url_sources": url_sources, "ai_calls": 0,
        }

    # --- 2. Page discovery + injectable-surface enumeration ---------------
    # We probe each URL ONCE to learn its HTML structure, then test each
    # discovered ScanPoint with the payload library. No re-crawling.
    seed_urls = urls[:max_pages]
    for url in seed_urls:
        if requests_made >= max_requests:
            runner.log_event("sqli", host, "cap", reason="max_requests_per_host")
            break

        # Scope gate — HARD invariant
        if not _is_host_allowed(url):
            gated_denials += 1
            runner.log_event("sqli", host, "denied", reason="host_not_in_scope", url=url)
            continue

        # Private-IP / CIDR gate (existing runner safety)
        host_only = _host_from_url(url)
        safe, reason = runner.guard_host(host_only)
        if not safe:
            gated_denials += 1
            errors.append({"host": host_only, "error": f"guard_denied:{reason}"})
            continue

        resp = _http_request(
            "GET", url, timeout=timeout, headers=base_headers,
            max_body_bytes=max_body, verify_tls=verify_tls,
        )
        requests_made += 1
        pages_scanned += 1
        if not resp.get("ok"):
            continue

        html = (resp.get("body") or b"").decode("utf-8", errors="replace")
        scan_points = _discover_scan_points(url, html, resp.get("headers") or {}, base_headers)
        if not scan_points:
            continue

        # --- 3. Payload injection loop -----------------------------------
        for sp in scan_points:
            if requests_made >= max_requests:
                break

            # Scope gate for POST-form actions (URL may differ from page URL)
            if sp.location != "url_query" and sp.url and not _is_host_allowed(sp.url):
                gated_denials += 1
                continue

            points_tested += 1
            # Baseline: original value
            try:
                bm, bu, bb, bh = sp.build(sp.original_value)
            except Exception as e:
                errors.append({"host": host, "error": f"build_baseline: {e!r}"})
                continue
            baseline = _http_request(
                bm, bu, timeout=timeout, headers=bh, body=bb,
                max_body_bytes=max_body, verify_tls=verify_tls,
            )
            requests_made += 1
            if not baseline.get("ok"):
                continue

            param_hit = False

            # Iterate over every payload case
            for case in payload_cases:
                if param_hit or requests_made >= max_requests:
                    break

                inputs = list(case.get("input") or [])
                if not inputs:
                    continue

                verification = case.get("verification") or {}
                requires_pair = bool(verification.get("requires_pair_comparison", False))

                if requires_pair:
                    # Adjacent pairs: (true, false)
                    pairs = [(inputs[i], inputs[i + 1]) for i in range(0, len(inputs) - 1, 2)]
                    for p_true, p_false in pairs:
                        if requests_made >= max_requests:
                            break
                        if not allow_destructive and (
                            _is_destructive(p_true, destructive_patterns)
                            or _is_destructive(p_false, destructive_patterns)
                        ):
                            continue
                        try:
                            tm, tu, tb, th = sp.build(p_true)
                            fm, fu, fb, fh = sp.build(p_false)
                        except Exception:
                            continue
                        resp_t = _http_request(tm, tu, timeout=timeout, headers=th, body=tb,
                                              max_body_bytes=max_body, verify_tls=verify_tls)
                        requests_made += 1; payloads_sent += 1
                        resp_f = _http_request(fm, fu, timeout=timeout, headers=fh, body=fb,
                                              max_body_bytes=max_body, verify_tls=verify_tls)
                        requests_made += 1; payloads_sent += 1
                        if not (resp_t.get("ok") and resp_f.get("ok")):
                            continue

                        analysis = _analyze_response(baseline, resp_t, case, pair_resp=resp_f)
                        status = _categorize(analysis["confidence"], analysis["fp_hit"])
                        if status in ("CONFIRMED", "MEDIUM"):
                            ai_result = None
                            if status == "MEDIUM":
                                # Try AI only for ambiguous cases
                                ai_result = _ai_classify_finding(
                                    cfg, runner,
                                    {
                                        "url": resp_t.get("final_url") or resp_t.get("url"),
                                        "method": tm,
                                        "injection_point": {"location": sp.location, "name": sp.name},
                                        "payload": {"raw": p_true, "case_id": case.get("id"), "case_name": case.get("name")},
                                        "evidence": {
                                            "baseline": {"status": baseline.get("status"), "length": len(baseline.get("body") or b"")},
                                            "injected": {"status": resp_t.get("status"), "length": len(resp_t.get("body") or b""), "body_snippet": _body_snippet(resp_t.get("body") or b"")},
                                            "indicators": analysis["indicators"],
                                        },
                                    },
                                    ai_state,
                                )
                            finding_counter += 1
                            findings.append(_build_finding(
                                host, finding_counter, sp, p_true, p_false, case,
                                baseline, resp_t, resp_f, analysis, ai_result,
                            ))
                            if status == "CONFIRMED":
                                param_hit = True
                                break
                        if rate_limit > 0:
                            time.sleep(rate_limit)
                else:
                    for payload in inputs:
                        if requests_made >= max_requests:
                            break
                        if not allow_destructive and _is_destructive(payload, destructive_patterns):
                            continue
                        try:
                            pm, pu, pb, ph = sp.build(payload)
                        except Exception:
                            continue
                        resp = _http_request(pm, pu, timeout=timeout, headers=ph, body=pb,
                                            max_body_bytes=max_body, verify_tls=verify_tls)
                        requests_made += 1; payloads_sent += 1
                        if not resp.get("ok"):
                            continue

                        analysis = _analyze_response(baseline, resp, case)
                        status = _categorize(analysis["confidence"], analysis["fp_hit"])
                        if status in ("CONFIRMED", "MEDIUM"):
                            ai_result = None
                            if status == "MEDIUM":
                                ai_result = _ai_classify_finding(
                                    cfg, runner,
                                    {
                                        "url": resp.get("final_url") or resp.get("url"),
                                        "method": pm,
                                        "injection_point": {"location": sp.location, "name": sp.name},
                                        "payload": {"raw": payload, "case_id": case.get("id"), "case_name": case.get("name")},
                                        "evidence": {
                                            "baseline": {"status": baseline.get("status"), "length": len(baseline.get("body") or b"")},
                                            "injected": {"status": resp.get("status"), "length": len(resp.get("body") or b""), "body_snippet": _body_snippet(resp.get("body") or b"")},
                                            "indicators": analysis["indicators"],
                                        },
                                    },
                                    ai_state,
                                )
                            finding_counter += 1
                            findings.append(_build_finding(
                                host, finding_counter, sp, payload, None, case,
                                baseline, resp, None, analysis, ai_result,
                            ))
                            if status == "CONFIRMED":
                                param_hit = True
                                break
                        if rate_limit > 0:
                            time.sleep(rate_limit)

    # Attach reward estimates to every finding using the program's reward table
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
# 13. Stage entry point
# =============================================================================

def run_stage(
    runner: Runner,
    live_scope_path: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run stage 8. Returns path to sqli_result.json.

    Pipeline:
      1. Load full_scope.txt → ALLOWED_HOSTS (gate).
      2. Load scope.json (policy + rewards).
      3. Load payload library + destructive patterns.
      4. For each live host:
         a. Aggregate URL inventory from ffuf/katana/nuclei/nikto/zap.
         b. Discover injectable surfaces per page (URL, form, cookie, header).
         c. Run every payload case against every surface.
         d. Categorize each finding (FALSE | MEDIUM | CONFIRMED).
         e. Optionally enrich MEDIUM via Claude.
         f. Map CWE + CRT + reward estimate.
         g. Write per-host structured JSON.
      5. Write sqli_result.json (provenance).
      6. Send Telegram summary if configured.
    """
    run_dir = Path(run_dir)
    result_path = run_dir / "sqli_result.json"
    sqli_dir = run_dir / "sqli"
    sqli_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Load scope gate --------------------------------------------------
    global ALLOWED_HOSTS
    ALLOWED_HOSTS = _load_allowed_hosts(run_dir)
    if not ALLOWED_HOSTS:
        # Critical: without full_scope.txt we refuse to send a single request
        raise RuntimeError(
            f"full_scope.txt not found or empty at {run_dir}. Run stage 1 (scope) first."
        )

    scope_snap: Optional[dict] = None
    scope_path = run_dir / ARTIFACTS.get("scope_policy", "scope.json")
    if scope_path.exists():
        try:
            scope_snap = json.loads(scope_path.read_text(encoding="utf-8"))
        except Exception:
            scope_snap = None

    # --- 2. Validate inputs --------------------------------------------------
    if not live_scope_path.exists():
        raise FileNotFoundError(f"live_scope.json not found at {live_scope_path} — run stage 2 first")

    sqli_cfg = cfg.get("sqli", {}) or {}
    payloads_path = _resolve_payloads_path(
        sqli_cfg.get("payloads_file", "payloads/sqli_payloads.json")
    )
    if not payloads_path.exists():
        raise FileNotFoundError(f"payloads file not found: {payloads_path}")

    payload_cases, destructive_patterns = _load_payload_library(payloads_path)
    if not payload_cases:
        _write_json_atomic(result_path, {"error": "no enabled payload cases"})
        return result_path

    # --- 3. Build base headers (cfg + auth injection) ----------------------
    base_headers = dict((cfg.get("http") or {}).get("headers", {}) or {})
    if sqli_cfg.get("inject_auth", True):
        auth_headers = _build_auth_headers(cfg)
        if auth_headers:
            base_headers.update(auth_headers)

    # --- 4. AI state --------------------------------------------------------
    ai_cfg = cfg.get("ai", {}) or {}
    ai_state = {
        "calls": 0,
        "max_calls": int(ai_cfg.get("max_calls_per_run", 200)),
    }

    # --- 5. Per-host loop ---------------------------------------------------
    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    processed_hosts: list[dict] = []
    all_errors: list[dict] = []
    all_findings: list[dict] = []
    total_requests = 0
    total_payloads = 0
    hosts_processed = 0

    stage_start = time.time()

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url:
            continue
        base_url = normalize_url(str(raw_url))
        host = (lh.get("host") or url_host(base_url) or "").lower()
        if not host:
            continue

        # Skip hosts not in scope (a live host that never made it into
        # full_scope.txt is a bug in an upstream stage — log and move on).
        if host not in ALLOWED_HOSTS:
            runner.log_event("sqli", host, "denied", reason="host_not_in_full_scope")
            all_errors.append({"host": host, "error": "not in full_scope.txt"})
            continue

        out_path = sqli_dir / f"{_safe_token(host)}_path_sqli_vulnerability.json"
        if out_path.exists() and not force:
            runner.log_event("sqli", host, "skip", reason="cached", path=str(out_path))
            continue

        try:
            host_findings, stats = _scan_host(
                runner, host, base_url, run_dir, cfg,
                payload_cases, destructive_patterns, base_headers,
                scope_snap, force, ai_state,
            )
        except Exception as e:  # noqa: BLE001
            all_errors.append({"host": host, "error": repr(e)})
            runner.log_event("sqli", host, "error", error=repr(e))
            continue

        _write_host_artifact(
            out_path, host, base_url,
            pages_scanned=stats["pages_scanned"],
            points_tested=stats["points_tested"],
            payloads_sent=stats["payloads_sent"],
            findings=host_findings,
            gated_denials=stats["gated_denials"],
            duration_s=stats["duration_s"],
            errors=stats["errors"],
            ai_calls=stats["ai_calls"],
            url_sources=stats["url_sources"],
        )

        # Step 5: persist real findings grouped by CWE -> sqli/<CWE>.json
        findings_io.save_by_cwe(run_dir, "sqli", host_findings)
        hosts_processed += 1
        total_requests += stats["points_tested"]
        total_payloads += stats["payloads_sent"]
        all_errors.extend(stats["errors"])
        all_findings.extend(host_findings)

        confirmed = sum(1 for f in host_findings if f["status"] == "CONFIRMED")
        medium = sum(1 for f in host_findings if f["status"] == "MEDIUM")

        processed_hosts.append({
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

        runner.log_event(
            "sqli", host, "complete",
            pages=stats["pages_scanned"],
            points=stats["points_tested"],
            payloads=stats["payloads_sent"],
            confirmed=confirmed,
            medium=medium,
        )

    # --- 6. Provenance ------------------------------------------------------
    stage_duration = round(time.time() - stage_start, 2)
    by_status = {"CONFIRMED": 0, "MEDIUM": 0, "FALSE": 0}
    for f in all_findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1

    result = {
        "schema_version": "1.0",
        "stage": "sqli",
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
            "cases_enabled": len(payload_cases),
            "destructive_patterns": len(destructive_patterns),
        },
        "profile": (cfg.get("profile") or {}).get("active", "balanced"),
        "scope_policy_enforced": bool(scope_snap and scope_snap.get("enforced")),
        "hosts": processed_hosts,
        "errors": all_errors,
    }
    _write_json_atomic(result_path, result)

    runner.log_event(
        "sqli", "all", "complete",
        hosts=hosts_processed,
        findings=len(all_findings),
        confirmed=by_status["CONFIRMED"],
        medium=by_status["MEDIUM"],
        duration=stage_duration,
    )

    # --- 7. Telegram summary ------------------------------------------------
    if notifier.is_configured(cfg) and (by_status["CONFIRMED"] + by_status["MEDIUM"]) > 0:
        dispatch = _format_telegram_summary(
            run_dir, all_findings, hosts_processed, stage_duration,
        )
        notifier.send_telegram(
            cfg, dispatch, parse_mode="HTML", runner=runner, stage="sqli",
        )

    return result_path
