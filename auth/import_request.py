#!/usr/bin/env python3
"""
Ragnarok — auth/import_request.py
Valhalla Security Labs

Paste one or more raw authenticated HTTP requests (Burp: right-click → Copy, or
the Request tab; or browser devtools → Copy as HTTP) into auth/request.txt, then
run this. It auto-detects the host and the auth-relevant headers (Cookie,
Authorization, CSRF, API keys) and writes/updates auth/sessions.yaml — keyed by
host, merging without clobbering sessions for other hosts.

Usage:
    python3 auth/import_request.py                  # auth/request.txt -> auth/sessions.yaml
    python3 auth/import_request.py path/to/req.txt  # custom input file
    python3 auth/import_request.py --stdin          # read the request from stdin
    python3 auth/import_request.py --dry-run        # show what it WOULD write, save nothing

Paste the authenticated REQUEST (not the response). Multiple requests in one file
are fine — separate them by a blank line; each new "METHOD /path HTTP/x" starts a
new one. HTTP/2 pseudo-headers (:authority / :method / :path) are understood.

SECURITY: the output holds live credentials. This script chmod 600's it and never
prints full secret values (only redacted previews).
"""

from __future__ import annotations

import os
import re
import stat
import sys
from typing import Optional

try:
    import yaml  # PyYAML — a core Ragnarok dependency
except Exception:  # noqa: BLE001
    print("[✗] PyYAML is required (pip install pyyaml). Aborting.", file=sys.stderr)
    sys.exit(2)

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_IN = os.path.join(HERE, "request.txt")
DEFAULT_OUT = os.path.join(HERE, "sessions.yaml")

# Headers we treat as "session"/auth material. Exact names + substring patterns.
_AUTH_EXACT = {"cookie", "authorization", "authentication"}
_AUTH_SUBSTR = ("csrf", "xsrf", "api-key", "apikey", "access-token",
                "auth-token", "session-token", "x-session", "x-auth", "x-token")

_REQ_LINE = re.compile(r"^[A-Z]+[ \t]+\S+[ \t]+HTTP/\d", re.IGNORECASE)

# Canonical casing so HTTP/2's lowercased names (cookie) match a stage's "Cookie"
# and never double up (both "cookie" and "Cookie" sent).
_CANON = {
    "cookie": "Cookie", "authorization": "Authorization", "authentication": "Authentication",
    "x-csrf-token": "X-CSRF-Token", "x-xsrf-token": "X-XSRF-Token", "csrf-token": "CSRF-Token",
    "x-csrf": "X-CSRF", "x-api-key": "X-API-Key", "x-auth-token": "X-Auth-Token",
    "x-access-token": "X-Access-Token", "x-session-token": "X-Session-Token",
}
_UPPER_SEG = {"csrf", "xsrf", "api", "id", "ip", "url", "jwt", "sso"}


def _canon(name: str) -> str:
    low = name.strip().lower()
    if low in _CANON:
        return _CANON[low]
    return "-".join(p.upper() if p in _UPPER_SEG else p.capitalize() for p in low.split("-"))


def _is_auth_header(name: str) -> bool:
    n = name.strip().lower()
    if n in _AUTH_EXACT:
        return True
    return any(p in n for p in _AUTH_SUBSTR)


def _strip_port(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    # keep IPv6 brackets intact; strip :port otherwise
    if h.startswith("[") and "]" in h:
        return h.split("]")[0] + "]"
    return h.split(":")[0] if ":" in h else h


def _split_requests(text: str) -> list[list[str]]:
    """Split a blob into request blocks. A block begins at a request line
    (METHOD path HTTP/x) or an HTTP/2 ':method:' pseudo-header."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocks: list[list[str]] = []
    cur: list[str] = []
    started = False
    for ln in lines:
        is_start = bool(_REQ_LINE.match(ln)) or ln.strip().lower().startswith(":method:")
        if is_start:
            if cur:
                blocks.append(cur)
            cur = [ln]
            started = True
            continue
        if not started:
            continue  # ignore any preamble before the first request line
        # a blank line ends the header section of this request
        if ln.strip() == "" and cur:
            blocks.append(cur)
            cur = []
            started = False
            continue
        cur.append(ln)
    if cur:
        blocks.append(cur)
    return [b for b in blocks if b]


def _parse_block(block: list[str]) -> Optional[tuple[str, dict[str, str]]]:
    """Return (host, auth_headers) for one request block, or None."""
    host = ""
    authority = ""
    headers: dict[str, str] = {}
    first = block[0].strip()

    # classic request line with maybe an absolute URL
    m = re.match(r"^[A-Z]+[ \t]+(\S+)[ \t]+HTTP/", first, re.IGNORECASE)
    if m:
        target = m.group(1)
        if target.lower().startswith("http://") or target.lower().startswith("https://"):
            mm = re.match(r"https?://([^/]+)", target, re.IGNORECASE)
            if mm:
                authority = mm.group(1)

    for raw in block[1:]:
        line = raw.strip()
        if not line or ":" not in line:
            continue
        # HTTP/2 pseudo-headers start with a leading colon (":authority: host").
        # Drop that colon BEFORE splitting, or partition would lose the name.
        pseudo = line.startswith(":")
        if pseudo:
            line = line[1:]
        name, _, value = line.partition(":")
        name = name.strip()
        value = value.strip()
        low = name.lower()
        if pseudo:
            if low == "authority":
                authority = value
            continue  # ignore :method / :path / :scheme
        if low == "host" and not authority:
            authority = value
            continue
        if _is_auth_header(name):
            headers[_canon(name)] = value  # canonical casing; last occurrence wins

    host = _strip_port(authority)
    if not host:
        return None
    return host, headers


def _redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 10:
        return v[:2] + "…"
    return f"{v[:6]}…{v[-2:]}  ({len(v)} chars)"


def main() -> int:
    args = [a for a in sys.argv[1:]]
    dry_run = "--dry-run" in args
    use_stdin = "--stdin" in args
    args = [a for a in args if not a.startswith("--")]
    in_path = args[0] if args else DEFAULT_IN
    out_path = DEFAULT_OUT

    if use_stdin:
        text = sys.stdin.read()
        src = "stdin"
    else:
        if not os.path.isfile(in_path):
            print(f"[✗] No request file at {in_path}.", file=sys.stderr)
            print(f"    Paste your authenticated request(s) into {in_path} and re-run,", file=sys.stderr)
            print(f"    or pipe one in:  pbpaste | python3 auth/import_request.py --stdin", file=sys.stderr)
            return 1
        text = open(in_path, "r", encoding="utf-8", errors="replace").read()
        src = in_path

    blocks = _split_requests(text)
    if not blocks:
        print(f"[✗] No HTTP request found in {src}. Expected a line like 'GET /path HTTP/2'.", file=sys.stderr)
        return 1

    parsed: dict[str, dict[str, str]] = {}
    for b in blocks:
        res = _parse_block(b)
        if not res:
            continue
        host, hdrs = res
        if not hdrs:
            print(f"[!] {host}: no Cookie/Authorization/CSRF headers found in that request — skipped.")
            continue
        # merge if the same host appears in multiple pasted requests
        parsed.setdefault(host, {}).update(hdrs)

    if not parsed:
        print("[✗] Found request(s) but no auth headers (Cookie / Authorization / CSRF). Nothing to write.", file=sys.stderr)
        return 1

    # Merge into existing sessions.yaml (preserve other hosts)
    existing: dict = {}
    if os.path.isfile(out_path):
        try:
            loaded = yaml.safe_load(open(out_path, "r", encoding="utf-8").read())
            if isinstance(loaded, dict):
                existing = loaded
        except Exception:  # noqa: BLE001
            existing = {}

    merged = dict(existing)
    for host, hdrs in parsed.items():
        prev = merged.get(host)
        # normalise any prior plain-string (cookie-only) form to a dict
        if isinstance(prev, str):
            prev = {"Cookie": prev}
        if not isinstance(prev, dict):
            prev = {}
        prev.update(hdrs)
        merged[host] = prev

    # Report (redacted)
    print(f"[✓] Parsed {len(blocks)} request block(s) from {src}\n")
    for host, hdrs in parsed.items():
        print(f"  ⚔ {host}")
        for k, v in hdrs.items():
            print(f"      {k}: {_redact(v)}")
    print()

    if dry_run:
        print("[dry-run] Would write the above into", out_path, "(not saved).")
        return 0

    yaml_text = yaml.safe_dump(merged, default_flow_style=False, sort_keys=True, allow_unicode=True, width=10_000)
    # write then lock down perms
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("# Ragnarok per-host sessions — generated by auth/import_request.py\n")
        f.write("# Live credentials. Do not commit. (gitignored)\n")
        f.write(yaml_text)
    try:
        os.chmod(out_path, stat.S_IRUSR | stat.S_IWUSR)  # 600
    except OSError:
        pass

    print(f"[✓] Wrote {out_path}  (chmod 600, {len(merged)} host(s) total)")
    print("    Enable it in config.yaml:  auth.sessions.enabled: true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
