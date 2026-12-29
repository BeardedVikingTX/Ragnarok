"""
Ragnarok — stages/stage04_ffuf.py
Valhalla Security Labs

Stage 4: URL inventory, content discovery (ffuf), crawling (katana),
built-in HTML/CSS/JS spidering & per-page archiving, and per-domain
Telegram notifications.

Input :  live_scope.json            (from Stage 2 — array of LiveHost)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  ffuf/<domain>.json         (FfufResult — contract for Stages 5-7)
         ffuf/<domain>/<page>.txt   (per-page headers + links + body for every non-404)
         ffuf_result.json           (stage provenance / audit trail)

Execution order (strictly sequential, domain-by-domain):
  For each live, in-scope domain:
    1. ffuf directory & file discovery (profile-scaled rate, -fc 404, BBP headers)
    2. katana crawl (when enabled, with BBP headers)
    3. Built-in same-scope HTML/CSS/JS spider that inspects headers, nav, footer,
       page links, stylesheets, and scripts — saving every non-404 page to
       runs/<target>/<timestamp>/ffuf/<domain>/<page>.txt
    4. Write ffuf/<domain>.json (Stage 5-7 contract)
    5. Send a Viking/Hacker Telegram dispatch with pages indexed & telemetry,
       then advance to the next domain.

Safety:
  - Every host and every discovered/crawled URL is checked against scope.json
    (out_of_scope_hosts / in_scope_hosts) and Runner.guard_host() (deny_cidrs).
  - The built-in spider is strictly locked to the current host + in-scope policy
    and bounded by ffuf.crawl.depth and ffuf.crawl.max_urls_per_host.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urldefrag, urljoin, urlparse

from lib import ai
from lib import identity as botid
from lib import notifier
from lib.normalize import (
    dedupe_urls,
    normalize_domain,
    normalize_url,
    url_host,
)
from lib.runner import Runner
from lib.schema import ARTIFACTS, FfufHit, FfufResult, KatanaUrl, ScopeSnapshot, ffuf_path, scope_policy_path


# Max response body bytes persisted per <page>.txt snapshot (prevents huge binaries)
_MAX_PAGE_BODY_BYTES = 512 * 1024

_TEXT_CONTENT_MARKERS = (
    "text/",
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/xhtml",
    "image/svg+xml",
)

_CSS_URL_RE = re.compile(r"""url\(\s*['"]?([^)'"\s]+)['"]?\s*\)|@import\s+['"]([^'"]+)['"]""", re.IGNORECASE)
_JS_PATH_RE = re.compile(
    r"""['"]((?:/[A-Za-z0-9._\-/~]+(?:\?[A-Za-z0-9._\-=&%]+)?)|(?:https?://[A-Za-z0-9.\-:/_~?=&%]+))['"]"""
)


# -----------------------------------------------------------------------------
# Atomic file & safe naming helpers
# -----------------------------------------------------------------------------

def _safe_token(text: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]+", "_", (text or "").strip().lower()).strip("._")
    return cleaned or fallback


def _page_filename(url: str) -> str:
    """
    Map a URL path (+ optional query) to a clean, collision-free <page>.txt
    filename inside ffuf/<domain>/.
    Examples:
      https://example.com/                -> index.txt
      https://example.com/login           -> login.txt
      https://example.com/assets/app.js   -> assets__app.js.txt
      https://example.com/search?q=1      -> search_q_a1b2c3d4.txt
    """
    parsed = urlparse(url)
    path = (parsed.path or "/").strip("/")
    if not path:
        base = "index"
    else:
        parts = [re.sub(r"[^a-zA-Z0-9._\-]+", "_", seg) for seg in path.split("/") if seg and seg not in {".", ".."}]
        base = "__".join(parts) if parts else "index"

    if parsed.query:
        qhash = hashlib.sha256(parsed.query.encode("utf-8", errors="replace")).hexdigest()[:8]
        base = f"{base}_q_{qhash}"

    if len(base) > 120:
        phash = hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()[:8]
        base = f"{base[:108]}_{phash}"

    return f"{base}.txt"


def _write_text_atomic(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def _write_json_atomic(path: Path, data: Any) -> Path:
    return _write_text_atomic(path, json.dumps(data, indent=2) + "\n")


# -----------------------------------------------------------------------------
# Scope policy helpers
# -----------------------------------------------------------------------------

def _load_scope_snapshot(run_dir: Path) -> Optional[ScopeSnapshot]:
    p = scope_policy_path(run_dir)
    if not p.exists():
        return None
    try:
        return ScopeSnapshot.model_validate_json(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _rule_base(rule: str) -> str:
    r = (rule or "").strip().lower().rstrip(".")
    if r.startswith("*."):
        r = r[2:]
    return normalize_domain(r)


def _host_matches_any(host: str, rules: list[str]) -> bool:
    h = normalize_domain(host)
    if not h:
        return False
    for rule in rules:
        b = _rule_base(rule)
        if b and (h == b or h.endswith("." + b)):
            return True
    return False


def _is_host_allowed(host: str, scope_snap: Optional[ScopeSnapshot]) -> tuple[bool, str]:
    if not scope_snap:
        return True, "ok"
    oos = scope_snap.out_of_scope_hosts or []
    if oos and _host_matches_any(host, oos):
        return False, "explicitly_out_of_scope"
    if scope_snap.enforced and scope_snap.in_scope_hosts:
        if not _host_matches_any(host, scope_snap.in_scope_hosts):
            return False, "not_in_scope_hosts"
    return True, "ok"


# -----------------------------------------------------------------------------
# External tool command builders & parsers (ffuf + katana)
# -----------------------------------------------------------------------------

def _header_args(cfg: dict) -> list[str]:
    headers = (cfg.get("http", {}) or {}).get("headers", {}) or {}
    args: list[str] = []
    for k, v in headers.items():
        if k and v:
            args.extend(["-H", f"{k}: {v}"])
    return args


def _profile_rate_multiplier(cfg: dict) -> float:
    prof = cfg.get("profile", {}) or {}
    active = prof.get("active", "balanced")
    return float((prof.get(active) or {}).get("rate_multiplier", 1.0))


def _ffuf_cmd(
    base_url: str,
    wordlist: Path,
    out_json: Path,
    cfg: dict,
    match_codes: str,
) -> list[str]:
    ffuf_cfg = cfg.get("ffuf", {}) or {}
    rate_cfg = cfg.get("rate", {}) or {}
    mult = _profile_rate_multiplier(cfg)
    threads = max(1, int(round(int(rate_cfg.get("ffuf_threads", 40)) * mult)))
    rate_limit = max(1, int(round(int(rate_cfg.get("ffuf_rate_limit", 100)) * mult)))

    cmd = [
        cfg["tools"]["ffuf"],
        "-u", f"{base_url.rstrip('/')}/FUZZ",
        "-w", str(wordlist),
        "-of", "json",
        "-o", str(out_json),
        "-mc", match_codes,
        "-t", str(threads),
        "-rate", str(rate_limit),
        "-ic",
    ]

    if ffuf_cfg.get("auto_calibrate", True):
        cmd.append("-ac")

    if ffuf_cfg.get("recursion", True):
        cmd.extend([
            "-recursion",
            "-recursion-depth", str(ffuf_cfg.get("recursion_depth", 2)),
        ])

    fs = ffuf_cfg.get("filter_size", 0)
    if fs:
        cmd.extend(["-fs", str(fs)])

    fc = ffuf_cfg.get("filter_codes", "404")
    if fc:
        cmd.extend(["-fc", str(fc)])

    if ffuf_cfg.get("inject_bbp_header", True):
        cmd.extend(_header_args(cfg))

    return cmd


def _katana_cmd(url: str, out_jsonl: Path, cfg: dict) -> list[str]:
    ffuf_cfg = cfg.get("ffuf", {}) or {}
    kat_cfg = ffuf_cfg.get("crawl", {}) or {}
    crawl_depth = kat_cfg.get("depth", 3)

    cmd = [
        cfg["tools"]["katana"],
        "-u", url,
        "-jsonl",
        "-o", str(out_jsonl),
        "-d", str(crawl_depth),
        "-silent",
        "-nc",
    ]

    for flag in kat_cfg.get("flags", []) or []:
        cmd.append(str(flag))

    if ffuf_cfg.get("inject_bbp_header", True):
        cmd.extend(_header_args(cfg))

    return cmd


def _parse_ffuf_json(json_path: Path) -> list[FfufHit]:
    if not json_path.exists():
        return []
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return []

    hits: list[FfufHit] = []
    for r in data.get("results") or []:
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        if not url:
            continue
        try:
            status = int(r.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status == 404:
            continue
        hits.append(
            FfufHit(
                url=normalize_url(str(url)),
                status=status,
                length=r.get("length"),
                words=r.get("words"),
                lines=r.get("lines"),
                content_type=r.get("content-type") or r.get("content_type"),
                redirect_location=r.get("redirectlocation") or r.get("redirect_location"),
                duration=r.get("duration"),
                resultfile=r.get("resultfile"),
            )
        )
    return hits


def _parse_katana_jsonl(jsonl_path: Path) -> list[KatanaUrl]:
    if not jsonl_path.exists():
        return []

    urls: list[KatanaUrl] = []
    for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        req = rec.get("request") or {}
        endpoint = req.get("endpoint") or req.get("url")
        if not endpoint:
            continue
        resp = rec.get("response") or {}
        status = resp.get("status_code")
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None
        if status == 404:
            continue
        urls.append(
            KatanaUrl(
                url=normalize_url(str(endpoint)),
                method=str(req.get("method", "GET")),
                status=status,
                source=rec.get("source"),
                depth=rec.get("depth"),
            )
        )
    return urls


def _extract_parameters(urls: list[str]) -> list[str]:
    params: set[str] = set()
    for u in urls:
        try:
            q = urlparse(u).query
            if q:
                for k in parse_qs(q, keep_blank_values=True).keys():
                    if k:
                        params.add(k)
        except ValueError:
            continue
    return sorted(params)


# -----------------------------------------------------------------------------
# Built-in same-scope HTML / CSS / JS Spider & Per-Page Archiver
# -----------------------------------------------------------------------------

class _PageLinkExtractor(HTMLParser):
    """Extracts links, nav/header/footer paths, CSS, JS, and form actions."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.stylesheets: list[str] = []
        self.forms: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}
        t = tag.lower()
        if t in ("a", "area"):
            href = attr_map.get("href")
            if href:
                self.links.append(href)
        elif t == "link":
            href = attr_map.get("href")
            if href:
                self.links.append(href)
                rel = attr_map.get("rel", "").lower()
                if "stylesheet" in rel or href.lower().endswith(".css"):
                    self.stylesheets.append(href)
        elif t == "script":
            src = attr_map.get("src")
            if src:
                self.scripts.append(src)
                self.links.append(src)
        elif t == "form":
            action = attr_map.get("action")
            if action:
                self.forms.append(action)
                self.links.append(action)
        elif t in ("iframe", "frame", "embed", "source"):
            src = attr_map.get("src")
            if src:
                self.links.append(src)


def _extract_links_from_body(url: str, content_type: str, body: str) -> dict[str, list[str]]:
    """Extract normalized candidate URLs from HTML, CSS, or JS content."""
    ct = (content_type or "").lower()
    found_links: list[str] = []
    scripts: list[str] = []
    stylesheets: list[str] = []
    forms: list[str] = []

    if "html" in ct or url.lower().endswith((".html", ".htm", ".php", ".asp", ".aspx", ".jsp", "/")):
        parser = _PageLinkExtractor()
        try:
            parser.feed(body)
        except Exception:
            pass
        found_links.extend(parser.links)
        scripts.extend(parser.scripts)
        stylesheets.extend(parser.stylesheets)
        forms.extend(parser.forms)

    if "css" in ct or url.lower().endswith(".css") or "<style" in body.lower():
        for m in _CSS_URL_RE.finditer(body):
            ref = m.group(1) or m.group(2)
            if ref:
                found_links.append(ref)

    if "javascript" in ct or url.lower().endswith(".js"):
        for m in _JS_PATH_RE.finditer(body):
            ref = m.group(1)
            if ref and len(ref) <= 200 and not ref.startswith("//"):
                found_links.append(ref)

    def _resolve_list(items: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in items:
            raw = raw.strip()
            if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                continue
            joined, _frag = urldefrag(urljoin(url, raw))
            parsed = urlparse(joined)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                continue
            if joined not in seen:
                seen.add(joined)
                out.append(joined)
        return out

    return {
        "links": _resolve_list(found_links),
        "scripts": _resolve_list(scripts),
        "stylesheets": _resolve_list(stylesheets),
        "forms": _resolve_list(forms),
    }


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _page_title(body: str) -> str:
    m = _TITLE_RE.search(body or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200]


class _FormParser(HTMLParser):
    """Captures each <form> with its action/method and input/select/textarea
    fields (name + type), plus any submit button text — enough to classify the
    form and know which fields a registration/login would require."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._cur: Optional[dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "").strip() for k, v in attrs if k}
        t = tag.lower()
        if t == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": (a.get("method", "get") or "get").lower(),
                "fields": [],
                "submit_texts": [],
            }
        elif t in ("input", "select", "textarea") and self._cur is not None:
            itype = (a.get("type", "text") if t == "input" else t).lower()
            name = a.get("name") or a.get("id") or ""
            if itype in ("submit", "button", "image"):
                val = a.get("value") or a.get("aria-label") or ""
                if val:
                    self._cur["submit_texts"].append(val)
            self._cur["fields"].append({
                "name": name,
                "type": itype,
                "required": "required" in a,
                "autocomplete": a.get("autocomplete", ""),
            })
        elif t == "button" and self._cur is not None:
            val = a.get("value") or ""
            if val:
                self._cur["submit_texts"].append(val)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None

    def close(self) -> None:  # flush an unterminated trailing form
        if self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None
        super().close()


_REG_WORDS = ("register", "signup", "sign up", "sign-up", "create account",
              "create an account", "join", "new account", "get started", "enroll")
_LOGIN_WORDS = ("login", "log in", "log-in", "signin", "sign in", "sign-in", "authenticate")
_CONFIRM_WORDS = ("confirm", "retype", "repeat", "verify password", "password again")
_NAME_FIELDS = ("fname", "firstname", "first_name", "lname", "lastname", "last_name",
                "fullname", "full_name", "name")
_SEARCH_WORDS = ("search", "query", "q")
_CONTACT_WORDS = ("contact", "message", "subject", "comment", "feedback", "inquiry")


def _classify_form(form: dict[str, Any], page_url: str) -> str:
    fields = form.get("fields", []) or []
    ftypes = [str(f.get("type", "")).lower() for f in fields]
    fnames = [str(f.get("name", "")).lower() for f in fields]
    autos = [str(f.get("autocomplete", "")).lower() for f in fields]
    blob = " ".join([
        form.get("action", "") or "", page_url or "",
        " ".join(fnames), " ".join(form.get("submit_texts", []) or []),
        " ".join(autos),
    ]).lower()

    pw_count = ftypes.count("password") + sum(1 for a in autos if "password" in a)
    has_pw = pw_count > 0
    has_email = "email" in ftypes or any("email" in n for n in fnames) or any("email" in a for a in autos)
    has_name = any(any(nf in n for nf in _NAME_FIELDS) for n in fnames)

    reg_hit = (
        pw_count >= 2
        or any(w in blob for w in _REG_WORDS)
        or any(w in blob for w in _CONFIRM_WORDS)
        or (has_pw and has_email and has_name)
    )
    login_hit = any(w in blob for w in _LOGIN_WORDS)

    if has_pw:
        if reg_hit and not (login_hit and pw_count == 1):
            return "registration"
        if login_hit:
            return "login"
        return "login" if pw_count == 1 else "registration"

    # No password field.
    if "search" in ftypes or any(n in _SEARCH_WORDS for n in fnames) or "search" in blob:
        return "search"
    if any(w in blob for w in _CONTACT_WORDS):
        return "contact"
    if has_email and ("subscribe" in blob or "newsletter" in blob or "signup" in blob):
        return "subscribe"
    return "other"


def _extract_forms(body: str, page_url: str) -> list[dict[str, Any]]:
    parser = _FormParser()
    try:
        parser.feed(body)
        parser.close()
    except Exception:  # noqa: BLE001
        pass
    out: list[dict[str, Any]] = []
    for f in parser.forms:
        ftype = _classify_form(f, page_url)
        out.append({
            "type": ftype,
            "action": urljoin(page_url, f.get("action", "")) if f.get("action") else page_url,
            "method": f.get("method", "get"),
            "fields": [
                {"name": fd.get("name", ""), "type": fd.get("type", ""),
                 "required": bool(fd.get("required"))}
                for fd in f.get("fields", []) or [] if fd.get("name") or fd.get("type") not in ("submit", "button")
            ],
            "submit_texts": f.get("submit_texts", []) or [],
        })
    return out


def _fetch_page(
    url: str,
    headers: dict[str, str],
    timeout: int,
    verify_tls: bool,
) -> tuple[Optional[int], str, dict[str, str], str, Optional[str]]:
    """
    Fetch one URL via stdlib urllib.request.
    Returns (status_code, final_url, resp_headers, body_text, error_or_None).
    """
    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = None
    if url.lower().startswith("https://") and not verify_tls:
        ctx = ssl._create_unverified_context()

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            final_url = resp.geturl() or url
            resp_headers = {k: v for k, v in resp.headers.items()}
            ct = resp_headers.get("Content-Type", "")
            raw = resp.read(_MAX_PAGE_BODY_BYTES)
            if any(m in ct.lower() for m in _TEXT_CONTENT_MARKERS) or not ct:
                body = raw.decode("utf-8", errors="replace")
            else:
                body = f"[binary content omitted: {ct}, {len(raw)} bytes read]"
            return int(status), final_url, resp_headers, body, None
    except urllib.error.HTTPError as e:
        status = int(e.code)
        final_url = getattr(e, "url", None) or url
        resp_headers = {k: v for k, v in (e.headers.items() if e.headers else [])}
        try:
            raw = e.read(_MAX_PAGE_BODY_BYTES)
            body = raw.decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return status, final_url, resp_headers, body, None
    except Exception as e:  # noqa: BLE001
        return None, url, {}, "", repr(e)


def _format_page_archive(
    *,
    url: str,
    final_url: str,
    status: int,
    depth: int,
    source: str,
    resp_headers: dict[str, str],
    extracted: dict[str, list[str]],
    body: str,
) -> str:
    lines = [
        f"URL: {url}",
        f"FINAL_URL: {final_url}",
        f"STATUS: {status}",
        f"DEPTH: {depth}",
        f"DISCOVERED_FROM: {source}",
        f"CAPTURED_ISO: {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        "",
        "=== RESPONSE HEADERS ===",
    ]
    for k, v in resp_headers.items():
        lines.append(f"{k}: {v}")
    lines.extend([
        "",
        f"=== EXTRACTED ASSETS (links={len(extracted['links'])}, js={len(extracted['scripts'])}, css={len(extracted['stylesheets'])}, forms={len(extracted['forms'])}) ===",
    ])
    for item in extracted["links"][:100]:
        lines.append(f"  {item}")
    lines.extend([
        "",
        "=== BODY ===",
        body,
        "",
    ])
    return "\n".join(lines)


def _crawl_and_archive_host(
    *,
    host: str,
    base_url: str,
    seed_urls: list[str],
    domain_dir: Path,
    cfg: dict,
    scope_snap: Optional[ScopeSnapshot],
    runner: Runner,
) -> dict[str, Any]:
    """
    Polite, scope-locked BFS spider for a single host.
    Visits seed_urls (starting with base_url + ffuf/katana URLs), extracts
    links/CSS/JS/forms up to crawl.depth and crawl.max_urls_per_host, and
    saves every non-404 page to <domain_dir>/<page>.txt.
    """
    ffuf_cfg = cfg.get("ffuf", {}) or {}
    crawl_cfg = ffuf_cfg.get("crawl", {}) or {}
    http_cfg = cfg.get("http", {}) or {}

    max_depth = int(crawl_cfg.get("depth", 3))
    max_urls = int(crawl_cfg.get("max_urls_per_host", 500))
    # Hard wall-clock budget per host. Without this, a big CDN-fronted SPA that
    # rate-limits every fetch toward the per-request timeout can keep the crawler
    # busy for ~max_urls * timeout seconds (e.g. 500 * 10s ≈ 90 min/host). 0 = off.
    max_seconds = float(crawl_cfg.get("max_seconds_per_host", 150) or 0)
    deadline = (time.monotonic() + max_seconds) if max_seconds > 0 else None
    budget_hit = False
    timeout = int(http_cfg.get("connect_timeout_seconds", 10))
    verify_tls = bool(http_cfg.get("verify_tls", True))
    allow_self_signed = set(http_cfg.get("verify_tls_allow_self_signed_hosts", []) or [])
    if host in allow_self_signed:
        verify_tls = False

    # Use the SAME header set httpx/ffuf/nuclei use via the runner: configured
    # static headers (Accept / Accept-Language + the active BBP research header)
    # PLUS a rotation-aware real browser User-Agent. The old code hardcoded
    # "Ragnarok/1.0", which Cloudflare/Fastly/Akamai instantly 403-challenge —
    # that is why CDN-fronted hosts were indexing 0 pages while httpx saw 200s.
    headers = runner.request_headers(host)

    # Polite pacing scaled inversely by profile rate_multiplier
    mult = _profile_rate_multiplier(cfg)
    delay_s = max(0.0, 0.05 / max(mult, 0.25)) if mult < 2.0 else 0.0

    target_host_norm = normalize_domain(host)
    queue: deque[tuple[str, int, str]] = deque()
    queued: set[str] = set()

    def _enqueue(u: str, depth: int, src: str) -> None:
        clean, _ = urldefrag(u.strip())
        if not clean or clean in queued:
            return
        queued.add(clean)
        queue.append((clean, depth, src))

    _enqueue(base_url, 0, "seed:base")
    for u in seed_urls:
        _enqueue(u, 0, "seed:discovery")

    indexed_urls: list[KatanaUrl] = []
    page_files: list[str] = []
    js_assets: set[str] = set()
    css_assets: set[str] = set()
    forms_found: set[str] = set()
    oos_links_skipped: set[str] = set()
    not_found_count = 0
    fetch_errors = 0
    site_map: list[dict[str, Any]] = []
    login_pages: list[str] = []
    registration_pages: list[str] = []

    while queue and len(indexed_urls) + not_found_count + fetch_errors < max_urls:
        if deadline is not None and time.monotonic() >= deadline:
            budget_hit = True
            runner.log_event(
                "ffuf", host, "crawl_budget_exhausted",
                reason=f"max_seconds_per_host={int(max_seconds)}s reached",
                indexed=len(indexed_urls), queued_remaining=len(queue),
            )
            break
        url, depth, src = queue.popleft()
        u_host = normalize_domain(url_host(url))

        # Strictly stay on this host + obey scope.json
        if u_host != target_host_norm:
            oos_links_skipped.add(url)
            continue
        ok_scope, _ = _is_host_allowed(u_host, scope_snap)
        if not ok_scope:
            oos_links_skipped.add(url)
            continue

        status, final_url, resp_headers, body, err = _fetch_page(
            url, headers=headers, timeout=timeout, verify_tls=verify_tls
        )
        if err is not None or status is None:
            fetch_errors += 1
            continue

        # Session preflight: on the base page, if we have a session for this host
        # but the response looks logged-out, WARN (never abort) so the researcher
        # re-captures instead of scanning the whole host unauthenticated.
        if src == "seed:base" and runner.has_session(host):
            auth_cfg = (cfg.get("auth", {}) or {}).get("sessions", {}) or {}
            if auth_cfg.get("preflight", True) and runner.session.looks_logged_out(status, final_url, body):
                runner.log_event("ffuf", host, "session_logged_out",
                                 reason="base page looks logged-out despite a configured session",
                                 hint="re-capture this host's session (Burp/browser) into auth/sessions.yaml",
                                 status=status)

        # Ensure redirect didn't bounce off-host or out-of-scope
        final_host = normalize_domain(url_host(final_url))
        if final_host != target_host_norm or not _is_host_allowed(final_host, scope_snap)[0]:
            oos_links_skipped.add(final_url)
            continue

        if status == 404:
            not_found_count += 1
            continue

        ct = resp_headers.get("Content-Type", "")
        extracted = _extract_links_from_body(final_url, ct, body)

        for s in extracted["scripts"]:
            js_assets.add(s)
        for c in extracted["stylesheets"]:
            css_assets.add(c)
        for f in extracted["forms"]:
            forms_found.add(f)

        # Classify forms + record this page in the site map (recon only)
        is_html = ("html" in ct.lower()) or (not ct)
        page_forms = _extract_forms(body, final_url) if is_html else []
        for pf in page_forms:
            if pf["type"] == "login":
                login_pages.append(final_url)
            elif pf["type"] == "registration":
                registration_pages.append(final_url)
        site_map.append({
            "url": normalize_url(final_url),
            "status": status,
            "title": _page_title(body) if is_html else "",
            "content_type": ct,
            "depth": depth,
            "discovered_from": src,
            "forms": page_forms,
            "js": extracted["scripts"],
            "css": extracted["stylesheets"],
            "ai_summary": None,
        })

        # Save per-page archive: runs/<target>/<timestamp>/ffuf/<domain>/<page>.txt
        page_path = domain_dir / _page_filename(final_url)
        archive_text = _format_page_archive(
            url=url,
            final_url=final_url,
            status=status,
            depth=depth,
            source=src,
            resp_headers=resp_headers,
            extracted=extracted,
            body=body,
        )
        _write_text_atomic(page_path, archive_text)
        page_files.append(str(page_path))

        indexed_urls.append(
            KatanaUrl(
                url=normalize_url(final_url),
                method="GET",
                status=status,
                source=src,
                depth=depth,
            )
        )

        # Follow same-host links (including CSS & JS files) up to max_depth
        if depth < max_depth:
            for link in extracted["links"]:
                lh = normalize_domain(url_host(link))
                if lh == target_host_norm and _is_host_allowed(lh, scope_snap)[0]:
                    _enqueue(link, depth + 1, final_url)
                else:
                    oos_links_skipped.add(link)

        if delay_s > 0:
            time.sleep(delay_s)

    return {
        "indexed_urls": indexed_urls,
        "page_files": page_files,
        "js_assets": sorted(js_assets),
        "css_assets": sorted(css_assets),
        "forms_found": sorted(forms_found),
        "oos_links_skipped": sorted(oos_links_skipped),
        "not_found_skipped": not_found_count,
        "fetch_errors": fetch_errors,
        "site_map": site_map,
        "login_pages": sorted(set(login_pages)),
        "registration_pages": sorted(set(registration_pages)),
    }


# -----------------------------------------------------------------------------
# AI page briefs, site-map persistence, and the (gated) auto-register record
# -----------------------------------------------------------------------------

def _summarize_site_map(
    cfg: dict,
    runner: Runner,
    *,
    program_name: str,
    host: str,
    site_map: list[dict[str, Any]],
    run_dir: Path,
) -> int:
    """Attach a one-line AI brief to the most interesting pages (auth/forms
    first), capped by crawler.ai_summary.max_pages_per_host. Ledger-gated and
    fail-open: any error or a budget stop simply ends summarization."""
    cr = cfg.get("crawler", {}) or {}
    ai_cfg = cr.get("ai_summary", {}) or {}
    if not (str(ai_cfg.get("enabled", True)).strip().lower() != "false" and ai.triage_enabled(cfg)):
        return 0

    only_forms = bool(ai_cfg.get("only_pages_with_forms", True))
    cap = int(ai_cfg.get("max_pages_per_host", 12))

    def _rank(rec: dict[str, Any]) -> int:
        types = [f.get("type") for f in rec.get("forms", []) or []]
        if "registration" in types:
            return 0
        if "login" in types:
            return 1
        if rec.get("forms"):
            return 2
        return 3

    summarized = 0
    attempts = 0
    for rec in sorted(site_map, key=_rank):
        if attempts >= cap:
            break
        if only_forms and not rec.get("forms"):
            continue
        attempts += 1
        path = urlparse(rec["url"]).path or "/"
        asset = _safe_token(f"{url_host(rec['url'])}{path}") or "page"
        facts = {
            "url": rec["url"],
            "title": rec.get("title"),
            "status": rec.get("status"),
            "forms": [
                {"type": f.get("type"), "fields": [x.get("name") for x in f.get("fields", []) or []]}
                for f in rec.get("forms", []) or []
            ],
            "js_count": len(rec.get("js", []) or []),
            "css_count": len(rec.get("css", []) or []),
        }
        try:
            res = ai.triage_asset(
                cfg, runner,
                program_name=program_name, stage="crawler", tool="page",
                asset=f"{_safe_token(host)}_{asset}", facts=facts, run_dir=run_dir,
            )
        except Exception:  # noqa: BLE001
            res = None
        if res is None:          # disabled mid-run or budget exhausted — stop spending
            break
        if res.get("one_line"):
            rec["ai_summary"] = res["one_line"]
            summarized += 1
    return summarized


def _auto_register_status(cfg: dict, registration_detected: bool) -> dict[str, Any]:
    """Resolve the double-gated account-creation posture. NEVER submits a form
    here — this records intent only. Actual submission ships behind both gates."""
    reg = (cfg.get("crawler", {}) or {}).get("auto_register", {}) or {}
    enabled = bool(reg.get("enabled", False))
    confirmed = bool(reg.get("confirm_program_allows", False))
    if not registration_detected:
        return {"enabled": enabled, "status": "no_registration_form_found", "account": None}
    if not enabled:
        return {
            "enabled": False, "status": "disabled", "account": None,
            "note": ("Registration form detected. Enable crawler.auto_register.enabled "
                     "AND confirm_program_allows ONLY if the program permits automated "
                     "account creation — otherwise register manually."),
        }
    if not confirmed:
        return {
            "enabled": True, "status": "blocked_second_gate", "account": None,
            "note": "auto_register.enabled is on but confirm_program_allows is false — refusing to submit.",
        }
    return {
        "enabled": True, "status": "armed_not_implemented", "account": None,
        "note": "Form-submission engine ships in the next release; no account was created.",
    }


def _write_site_mapping(
    run_dir: Path,
    cfg: dict,
    *,
    program_name: str,
    host: str,
    base_url: str,
    spider_res: dict[str, Any],
    ai_count: int,
    identity_public: dict[str, Any],
) -> Path:
    cr = cfg.get("crawler", {}) or {}
    sm_cfg = cr.get("site_mapping", {}) or {}
    sm_dir = run_dir / str(sm_cfg.get("dir", "site_mapping"))
    sm_dir.mkdir(parents=True, exist_ok=True)

    site_map = spider_res["site_map"]
    login_urls = spider_res["login_pages"]
    reg_urls = spider_res["registration_pages"]
    forms_total = sum(len(r.get("forms", []) or []) for r in site_map)

    doc = {
        "program": program_name,
        "host": host,
        "base_url": base_url,
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "summary": {
            "pages": len(site_map),
            "forms": forms_total,
            "login_pages": len(login_urls),
            "registration_pages": len(reg_urls),
            "js_assets": len(spider_res["js_assets"]),
            "css_assets": len(spider_res["css_assets"]),
            "ai_summarized": ai_count,
        },
        "auth": {
            "login_detected": bool(login_urls),
            "registration_detected": bool(reg_urls),
            "login_urls": login_urls,
            "registration_urls": reg_urls,
            "auto_register": _auto_register_status(cfg, bool(reg_urls)),
        },
        # Non-secret persona a manual (or opt-in) registration would fill. The
        # email password is never included here.
        "identity_would_use": identity_public,
        "pages": site_map,
    }
    path = sm_dir / f"{_safe_token(host)}_results.json"
    _write_json_atomic(path, doc)
    return path


# -----------------------------------------------------------------------------
# Per-Domain Telegram Dispatch
# -----------------------------------------------------------------------------

def format_ffuf_domain_telegram(
    *,
    program_name: str,
    host: str,
    base_url: str,
    pages_indexed: int,
    ffuf_hits: int,
    katana_urls: int,
    total_urls: int,
    js_count: int,
    css_count: int,
    params_count: int,
    oos_skipped: int,
    duration_s: float,
    index: int,
    total: int,
    login_pages: int = 0,
    registration_pages: int = 0,
    ai_summarized: int = 0,
    auto_register_status: str = "disabled",
) -> str:
    esc = notifier.escape_html
    lines = [
        f"⚔️ <b>RAGNAROK // CRAWLER &amp; SPIDER [{index}/{total}]</b>",
        f"🎯 <b>Target:</b> <code>{esc(program_name)}</code>",
        f"🌐 <b>Domain:</b> <code>{esc(host)}</code>  <i>({duration_s:.1f}s)</i>",
        f"🔗 <b>Base:</b> <code>{esc(base_url)}</code>",
        "",
        "<b>ᚠ SITE MAP TELEMETRY</b>",
        f"  📄 <b>Pages Indexed &amp; Archived:</b> <b>{pages_indexed}</b>  <i>(site_mapping/{esc(_safe_token(host))}_results.json)</i>",
        f"  🔍 <b>Total Unique URLs:</b> <b>{total_urls}</b> <i>(ffuf: {ffuf_hits} • katana: {katana_urls})</i>",
        f"  🧩 <b>Assets Mapped:</b> <b>{js_count}</b> JS • <b>{css_count}</b> CSS • <b>{params_count}</b> query params",
        f"  🛡️ <b>Out-of-Scope Links Blocked:</b> <b>{oos_skipped}</b>",
        "",
        "<b>ᚾ AUTH SURFACE</b>",
        f"  🔑 <b>Login pages:</b> <b>{login_pages}</b>  •  📝 <b>Registration pages:</b> <b>{registration_pages}</b>",
        f"  🤖 <b>Auto-register:</b> <code>{esc(auto_register_status)}</code>",
    ]
    if ai_summarized:
        lines.append(f"  🧠 <b>AI page briefs:</b> <b>{ai_summarized}</b>")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    live_scope_path: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run Stage 4. Returns path to ffuf_result.json (provenance).

    For each live in-scope host sequentially:
      1. ffuf directory & file discovery
      2. katana crawl (if enabled)
      3. built-in HTML/CSS/JS spider archiving every non-404 page to
         <run_dir>/ffuf/<domain>/<page>.txt
      4. writes <run_dir>/ffuf/<domain>.json (Stage 5-7 contract)
      5. sends per-domain Telegram notification
    """
    t_stage_start = time.time()
    run_dir = Path(run_dir)
    live_scope_path = Path(live_scope_path)
    result_path = run_dir / "ffuf_result.json"

    ffuf_dir = run_dir / ARTIFACTS["ffuf_dir"]
    ffuf_dir.mkdir(parents=True, exist_ok=True)
    katana_dir = run_dir / "katana_raw"
    katana_dir.mkdir(parents=True, exist_ok=True)
    ffuf_raw_dir = run_dir / "ffuf_raw"
    ffuf_raw_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Read Stage 2 live_scope.json (fallback to httpx/output.json) ----
    if not live_scope_path.exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} — "
            f"run Stage 2 (httpx) first"
        )

    live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
    if not live_hosts:
        httpx_out = run_dir / "httpx" / "output.json"
        if httpx_out.exists():
            try:
                live_hosts = json.loads(httpx_out.read_text(encoding="utf-8")).get("live_hosts", [])
            except (OSError, json.JSONDecodeError):
                live_hosts = []

    if not live_hosts:
        _write_json_atomic(result_path, {"hosts": 0, "reason": "empty live_scope"})
        runner.log_event("ffuf", "all", "complete", hosts=0, reason="empty live_scope")
        return result_path

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )

    # --- 2. Config ----------------------------------------------------------
    ffuf_cfg = cfg.get("ffuf", {}) or {}
    wordlists = (cfg.get("paths", {}) or {}).get("wordlists", {}) or {}
    dirs_wl = Path(wordlists.get("ffuf_dirs", "")) if wordlists.get("ffuf_dirs") else Path()
    files_wl = Path(wordlists.get("ffuf_files", "")) if wordlists.get("ffuf_files") else Path()
    match_codes = str(ffuf_cfg.get("match_codes", "200,204,301,302,307,308,401,403"))
    timeout_ffuf = int((cfg.get("timeouts", {}) or {}).get("ffuf", 1800))
    timeout_katana = int((cfg.get("timeouts", {}) or {}).get("katana", 900))
    crawl_enabled = bool((ffuf_cfg.get("crawl", {}) or {}).get("enabled", True))
    fail_fast_timeout = bool(ffuf_cfg.get("fail_fast_on_repeat_timeout", True))
    tg_enabled = notifier.is_configured(cfg)

    # Pre-filter & deduplicate live hosts by hostname
    eligible_hosts: list[tuple[str, str]] = []  # (host, base_url)
    seen_hosts: set[str] = set()
    blocked: list[dict[str, str]] = []

    for lh in live_hosts:
        raw_url = lh.get("url")
        if not raw_url:
            continue
        base_url = normalize_url(str(raw_url))
        host = normalize_domain(str(lh.get("host") or url_host(base_url) or ""))
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)

        ok_scope, scope_reason = _is_host_allowed(host, scope_snap)
        if not ok_scope:
            blocked.append({"host": host, "reason": scope_reason})
            runner.log_event("ffuf", host, "denied", reason=scope_reason)
            continue

        safe, guard_reason = runner.guard_host(host)
        if not safe:
            blocked.append({"host": host, "reason": guard_reason})
            runner.log_event("ffuf", host, "denied", reason=guard_reason)
            continue

        eligible_hosts.append((host, base_url))

    # --- 3. Sequential per-host discovery + spider + archive + notify ------
    processed: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    # Non-secret persona a manual/opt-in registration would fill (password stripped).
    identity_public = botid.public_identity(botid.resolve_identity(cfg, cfg))

    for idx, (host, base_url) in enumerate(eligible_hosts, start=1):
        t_host = time.time()
        safe_host = _safe_token(host)
        out_path = ffuf_path(run_dir, host)
        domain_archive_dir = ffuf_dir / safe_host

        # Idempotent skip per host
        if out_path.exists() and not force:
            runner.log_event("ffuf", host, "skip", reason="cached")
            continue

        all_hits: list[FfufHit] = []
        katana_crawled: list[KatanaUrl] = []
        host_errors: list[str] = []
        consecutive_timeouts = 0

        # --- 3a. ffuf directory fuzzing (Pass A) ---------------------------
        if dirs_wl and dirs_wl.is_file():
            dir_raw = ffuf_raw_dir / f"{safe_host}_dirs.json"
            cmd = _ffuf_cmd(base_url, dirs_wl, dir_raw, cfg, match_codes)
            res = runner.run("ffuf", host, cmd, timeout=timeout_ffuf)
            if res.timed_out:
                consecutive_timeouts += 1
            if res.ok or dir_raw.exists():
                all_hits.extend(_parse_ffuf_json(dir_raw))
            else:
                host_errors.append(f"ffuf dirs: {res.error}")
        elif wordlists.get("ffuf_dirs"):
            host_errors.append(f"wordlist missing: {dirs_wl}")

        # --- 3b. ffuf file fuzzing (Pass B) --------------------------------
        if (
            files_wl
            and files_wl.is_file()
            and (len(all_hits) < 50 or force)
            and not (fail_fast_timeout and consecutive_timeouts >= 1)
        ):
            file_raw = ffuf_raw_dir / f"{safe_host}_files.json"
            cmd = _ffuf_cmd(base_url, files_wl, file_raw, cfg, match_codes)
            res = runner.run("ffuf", host, cmd, timeout=timeout_ffuf)
            if res.timed_out:
                consecutive_timeouts += 1
            if res.ok or file_raw.exists():
                all_hits.extend(_parse_ffuf_json(file_raw))
            else:
                host_errors.append(f"ffuf files: {res.error}")

        # --- 3c. katana crawl ----------------------------------------------
        if crawl_enabled and not (fail_fast_timeout and consecutive_timeouts >= 2):
            kat_raw = katana_dir / f"{safe_host}.jsonl"
            cmd = _katana_cmd(base_url, kat_raw, cfg)
            res = runner.run("ffuf", host, cmd, timeout=timeout_katana)
            if res.ok or kat_raw.exists():
                katana_crawled.extend(_parse_katana_jsonl(kat_raw))
            else:
                host_errors.append(f"katana: {res.error}")

        # Filter ffuf/katana URLs strictly to in-scope hosts
        in_scope_hits = [
            h for h in all_hits
            if _is_host_allowed(url_host(h.url), scope_snap)[0]
        ]
        in_scope_katana = [
            k for k in katana_crawled
            if _is_host_allowed(url_host(k.url), scope_snap)[0]
        ]

        # --- 3d. Built-in HTML/CSS/JS Spider & Per-Page Archiver -----------
        seed_urls = dedupe_urls([h.url for h in in_scope_hits] + [k.url for k in in_scope_katana])
        domain_archive_dir.mkdir(parents=True, exist_ok=True)
        spider_res = _crawl_and_archive_host(
            host=host,
            base_url=base_url,
            seed_urls=seed_urls,
            domain_dir=domain_archive_dir,
            cfg=cfg,
            scope_snap=scope_snap,
            runner=runner,
        )

        # --- 3e. Merge & dedupe for Stage 5-7 contract ---------------------
        all_crawled = [*in_scope_katana, *spider_res["indexed_urls"]]
        all_urls = dedupe_urls(
            [h.url for h in in_scope_hits] + [c.url for c in all_crawled]
        )
        params = _extract_parameters(all_urls)
        host_dur = round(time.time() - t_host, 2)

        ffuf_res = FfufResult(
            host=host,
            base_url=base_url,
            hits=in_scope_hits,
            crawled_urls=all_crawled,
            parameters=params,
            all_urls=all_urls,
            pages_indexed=len(spider_res["page_files"]),
            page_archive_dir=str(domain_archive_dir),
            page_files=spider_res["page_files"],
            js_assets=spider_res["js_assets"],
            css_assets=spider_res["css_assets"],
            forms_found=spider_res["forms_found"],
            out_of_scope_links_skipped=len(spider_res["oos_links_skipped"]),
            not_found_skipped=spider_res["not_found_skipped"],
        )
        _write_json_atomic(out_path, ffuf_res.model_dump())

        pages_indexed = len(spider_res["page_files"])

        # --- 3e-bis. AI page briefs + scope-locked site-map persistence ----
        ai_count = _summarize_site_map(
            cfg, runner,
            program_name=program_name, host=host,
            site_map=spider_res["site_map"], run_dir=run_dir,
        )
        site_map_path = _write_site_mapping(
            run_dir, cfg,
            program_name=program_name, host=host, base_url=base_url,
            spider_res=spider_res, ai_count=ai_count, identity_public=identity_public,
        )
        auto_reg = _auto_register_status(cfg, bool(spider_res["registration_pages"]))
        n_login = len(spider_res["login_pages"])
        n_reg = len(spider_res["registration_pages"])

        processed.append({
            "host": host,
            "base_url": base_url,
            "ffuf_hits": len(in_scope_hits),
            "katana_urls": len(in_scope_katana),
            "pages_indexed": pages_indexed,
            "all_urls": len(all_urls),
            "js_assets": len(spider_res["js_assets"]),
            "css_assets": len(spider_res["css_assets"]),
            "parameters": len(params),
            "oos_links_skipped": len(spider_res["oos_links_skipped"]),
            "login_pages": n_login,
            "registration_pages": n_reg,
            "ai_summarized": ai_count,
            "auto_register": auto_reg["status"],
            "site_map_file": str(site_map_path),
            "page_archive_dir": str(domain_archive_dir),
            "duration_seconds": host_dur,
            "errors": host_errors,
        })
        runner.log_event(
            "ffuf", host, "complete",
            ffuf_hits=len(in_scope_hits),
            katana=len(in_scope_katana),
            pages_indexed=pages_indexed,
            all_urls=len(all_urls),
            params=len(params),
            login_pages=n_login,
            registration_pages=n_reg,
            ai_summarized=ai_count,
            auto_register=auto_reg["status"],
            oos_skipped=len(spider_res["oos_links_skipped"]),
            duration=host_dur,
        )

        # --- 3f. Per-domain Telegram dispatch ------------------------------
        if tg_enabled:
            msg = format_ffuf_domain_telegram(
                program_name=program_name,
                host=host,
                base_url=base_url,
                pages_indexed=pages_indexed,
                ffuf_hits=len(in_scope_hits),
                katana_urls=len(in_scope_katana),
                total_urls=len(all_urls),
                js_count=len(spider_res["js_assets"]),
                css_count=len(spider_res["css_assets"]),
                params_count=len(params),
                oos_skipped=len(spider_res["oos_links_skipped"]),
                duration_s=host_dur,
                index=idx,
                total=len(eligible_hosts),
                login_pages=n_login,
                registration_pages=n_reg,
                ai_summarized=ai_count,
                auto_register_status=auto_reg["status"],
            )
            notifier.send_telegram(cfg, msg, parse_mode="HTML", runner=runner, stage="ffuf")

    # --- 4. Write stage provenance -----------------------------------------
    duration_s = round(time.time() - t_stage_start, 2)
    _write_json_atomic(
        result_path,
        {
            "program_name": program_name,
            "hosts_in_scope": len(eligible_hosts),
            "hosts_processed": len(processed),
            "blocked": blocked,
            "errors": errors,
            "hosts": processed,
            "duration_seconds": duration_s,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    runner.log_event(
        "ffuf", "all", "complete",
        hosts=len(processed),
        blocked=len(blocked),
        errors=len(errors),
        duration=duration_s,
    )

    return result_path
