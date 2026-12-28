"""
Ragnarök — lib/webcheck.py
Valhalla Security Labs

A dependency-free, READ-ONLY fail-safe probe used when a heavy scanner
(nikto / nuclei / zap) is missing, errors out, or returns nothing. It never
exploits, never fuzzes parameters, and never submits a form — it issues a small
number of bounded GET/OPTIONS requests to the host already in scope and reports
what a careful manual reviewer would notice on a first pass:

  • missing security headers        (low)
  • server / framework banner leak  (info)
  • cookies without HttpOnly/Secure (low)
  • dangerous HTTP methods enabled  (TRACE → medium, PUT/DELETE → high) via OPTIONS
  • exposed sensitive files          (high — only when the body actually matches
                                      that file type, so no blind 200-page FPs)

Every finding is a neutral dict the calling stage maps onto its own schema:
  {severity, category, title, url, method, evidence, confirmation_status, source}

Scope is the caller's job — pass only in-scope URLs. This module stays on the
host of `base_url` and the curated same-host paths below; it follows no links.
"""

from __future__ import annotations

import re
import ssl
import urllib.error
import urllib.request
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

SOURCE = "ragnarok_builtin_webcheck"

_MAX_BODY = 65536

# Security headers we expect; absence is a (low) hardening finding.
_SEC_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security (HSTS)",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options (anti-clickjacking)",
    "referrer-policy": "Referrer-Policy",
}

_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")

# Curated, high-signal sensitive paths. Each needs a body marker to confirm, so
# a catch-all 200 page never produces a false "exposed file" finding.
_SENSITIVE_PATHS: tuple[tuple[str, Optional[re.Pattern[str]], str, str], ...] = (
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion", re.I), "high", "exposed_git_config"),
    ("/.git/HEAD", re.compile(r"^ref:\s*refs/", re.I | re.M), "high", "exposed_git_head"),
    ("/.env", re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M), "high", "exposed_env_file"),
    ("/server-status", re.compile(r"Apache Server Status", re.I), "medium", "exposed_server_status"),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I), "high", "exposed_phpinfo"),
    ("/.htpasswd", re.compile(r"^[^:\s]+:\$?[A-Za-z0-9./$]+", re.M), "high", "exposed_htpasswd"),
    ("/wp-config.php.bak", re.compile(r"DB_NAME|define\(\s*['\"]DB_", re.I), "high", "exposed_wp_config_backup"),
    ("/robots.txt", None, "info", "robots_txt"),            # informational; no marker
    ("/sitemap.xml", None, "info", "sitemap_xml"),          # informational; no marker
)


def tool_available(cfg: dict, name: str) -> bool:
    """True if the configured tool path for `name` resolves to an executable."""
    import shutil
    path = ((cfg or {}).get("tools", {}) or {}).get(name, name)
    if not path:
        return False
    # Absolute/relative path given → check directly; else search PATH.
    if "/" in str(path):
        import os
        return os.path.isfile(path) and os.access(path, os.X_OK)
    return shutil.which(str(path)) is not None


def _request_headers(cfg: dict) -> dict[str, str]:
    headers = dict(((cfg or {}).get("http", {}) or {}).get("headers", {}) or {})
    headers.setdefault("User-Agent", "Ragnarok/1.0 (+bug-bounty; built-in failsafe)")
    headers.setdefault("Accept", "*/*")
    return headers


def _fetch(
    url: str, headers: dict[str, str], timeout: int, verify_tls: bool, method: str = "GET"
) -> tuple[Optional[int], dict[str, str], str, Optional[str]]:
    """One bounded request. Returns (status, resp_headers_lower, body_snippet, error)."""
    req = urllib.request.Request(url, headers=headers, method=method)
    ctx = None
    if url.lower().startswith("https://") and not verify_tls:
        ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            rh = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(_MAX_BODY)
            return int(status), rh, raw.decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as e:
        rh = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
        try:
            body = e.read(_MAX_BODY).decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            body = ""
        return int(e.code), rh, body, None
    except Exception as e:  # noqa: BLE001
        return None, {}, "", repr(e)


def _finding(severity: str, category: str, title: str, url: str,
             evidence: str = "", method: str = "GET",
             confirmation_status: str = "confirmed") -> dict[str, Any]:
    return {
        "severity": severity,
        "category": category,
        "title": title,
        "url": url,
        "method": method,
        "evidence": evidence,
        "confirmation_status": confirmation_status,
        "source": SOURCE,
    }


def probe(
    base_url: str,
    cfg: dict,
    *,
    extra_urls: Optional[list[str]] = None,
    max_paths: int = 12,
    timeout: int = 10,
    verify_tls: Optional[bool] = None,
) -> list[dict[str, Any]]:
    """
    Run the read-only fail-safe sweep against one in-scope host. Returns a list
    of neutral finding dicts (possibly empty). Never raises — any transport
    error simply yields fewer findings.
    """
    wc = (cfg or {}).get("webcheck", {}) or {}
    if str(wc.get("enabled", True)).strip().lower() == "false":
        return []
    http_cfg = (cfg or {}).get("http", {}) or {}
    if verify_tls is None:
        verify_tls = bool(http_cfg.get("verify_tls", True))
    headers = _request_headers(cfg)
    max_paths = int(wc.get("max_paths", max_paths))

    findings: list[dict[str, Any]] = []
    root = base_url.rstrip("/") + "/"

    # --- 1. Root fetch: headers, banner, cookies, security headers ----------
    status, rh, _body, err = _fetch(root, headers, timeout, verify_tls)
    if err is None and status is not None:
        for key, label in _SEC_HEADERS.items():
            if key not in rh:
                findings.append(_finding(
                    "low", "missing_security_header",
                    f"Missing security header: {label}", root,
                    evidence=f"HTTP {status} response did not set {label}.",
                ))
        for bh in _BANNER_HEADERS:
            if bh in rh and rh[bh].strip():
                findings.append(_finding(
                    "info", "banner_disclosure",
                    f"Server banner disclosed via {bh}", root,
                    evidence=f"{bh}: {rh[bh][:120]}",
                ))
        setck = rh.get("set-cookie", "")
        if setck:
            low = setck.lower()
            if "httponly" not in low:
                findings.append(_finding("low", "cookie_flag",
                    "Cookie set without HttpOnly flag", root,
                    evidence=f"Set-Cookie: {setck[:120]}"))
            if root.lower().startswith("https://") and "secure" not in low:
                findings.append(_finding("low", "cookie_flag",
                    "Cookie set without Secure flag over HTTPS", root,
                    evidence=f"Set-Cookie: {setck[:120]}"))

    # --- 2. Dangerous HTTP methods via a single read-only OPTIONS -----------
    o_status, o_rh, _ob, o_err = _fetch(root, headers, timeout, verify_tls, method="OPTIONS")
    if o_err is None and o_status is not None:
        allow = (o_rh.get("allow") or o_rh.get("access-control-allow-methods") or "").upper()
        if "TRACE" in allow:
            findings.append(_finding("medium", "http_trace_xst",
                "HTTP TRACE method enabled (potential XST)", root,
                evidence=f"Allow: {allow[:120]}", method="OPTIONS"))
        for risky in ("PUT", "DELETE"):
            if risky in allow:
                findings.append(_finding("high", "dangerous_http_method",
                    f"HTTP {risky} method advertised as allowed", root,
                    evidence=f"Allow: {allow[:120]}", method="OPTIONS",
                    confirmation_status="needs_manual_review"))

    # --- 3. Curated sensitive-path probes (content-validated) ---------------
    checked = 0
    for path, marker, severity, category in _SENSITIVE_PATHS:
        if checked >= max_paths:
            break
        checked += 1
        url = urljoin(root, path.lstrip("/"))
        s, _h, body, e = _fetch(url, headers, timeout, verify_tls)
        if e is not None or s is None or s != 200:
            continue
        if marker is None:
            # informational resource (robots/sitemap) — note it, low confidence
            if body.strip():
                findings.append(_finding("info", category,
                    f"{path} is reachable", url,
                    evidence=f"HTTP 200, {len(body)} bytes."))
            continue
        if marker.search(body):
            findings.append(_finding(severity, category,
                f"Exposed sensitive file: {path}", url,
                evidence=f"HTTP 200 and body matched expected {path} content."))

    return findings
