"""
Ragnarök — stages/stage02_httpx.py
Valhalla Security Labs

Stage 2: Live host discovery — TRUE per-domain probing. Each in-scope host is
probed individually (httpx one host at a time), enriched with OS / WAF / TLS /
IP-geolocation, triaged by the cheap AI model, and written to its own
beautifully structured per-domain artifact. A single per-stage Telegram summary
is sent at the end.

Input :  full_scope.txt             (from Stage 1 — one host per line)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  httpx/<domain>.json        (rich per-domain report: status, server, OS,
                                      WAF, tech, TLS, IPs, geo, AI triage)
         live_scope.json            (LiveHost[] — the contract for Stages 3-12)
         httpx/output.json          (aggregate live-host report + eval score)
         httpx/dud_output.json       (unreachable / non-live hosts + CNAMEs)
         httpx/ip_addresses.json     (IP -> domains, services, ASN, CDN, geo)
         live_scope_result.json      (stage provenance / audit trail)
         intel/<domain>.json         (AI memory bank, via lib/ai)

Resilience (fail-safe chain, per host):
  1. httpx-toolkit (full telemetry)  →  2. curl -sSIL fallback (liveness/status/
     server/redirect) when httpx is missing or errors.
  Transient failures are retried by the runner; scope + deny_cidr rails apply to
  every probe and every post-redirect final host.

Safety:
  - Hosts matching scope.json's out_of_scope_hosts (or outside in_scope_hosts
    when enforced) are dropped BEFORE probing.
  - Hosts resolving into safety.deny_cidrs are blocked via Runner.guard_host().
  - Off-scope 3xx redirects are flagged and never promoted to live_scope.json.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from lib import ai, enrich, notifier
from lib.normalize import is_ip, normalize_domain, normalize_url, url_host
from lib.runner import Runner
from lib.schema import ARTIFACTS, LiveHost, ScopeSnapshot, scope_policy_path


_EXTRA_TELEMETRY_FLAGS = (
    "-status-code", "-title", "-tech-detect", "-web-server", "-cdn", "-cname",
    "-ip", "-asn", "-tls-grab", "-favicon", "-content-length", "-content-type",
    "-location", "-response-time", "-jarm", "-follow-redirects", "-probe",
)

_OS_HINTS = (
    (re.compile(r"\bubuntu\b", re.I), "Linux (Ubuntu)"),
    (re.compile(r"\bdebian\b", re.I), "Linux (Debian)"),
    (re.compile(r"\bcentos\b|\brhel\b|\bred\s*hat\b|\bfedora\b|\balmalinux\b|\brocky\b", re.I), "Linux (RHEL/CentOS)"),
    (re.compile(r"\balpine\b", re.I), "Linux (Alpine)"),
    (re.compile(r"\blinux\b|\bunix\b", re.I), "Linux/Unix"),
    (re.compile(r"\bwindows\b|\bwin32\b|\bwin64\b|\biis\b|\basp\.net\b", re.I), "Windows"),
    (re.compile(r"\bfreebsd\b|\bopenbsd\b", re.I), "BSD"),
)

# WAF / CDN / firewall fingerprints inferred from CDN name, tech, and Server header.
_WAF_HINTS = (
    (re.compile(r"cloudflare", re.I), "Cloudflare"),
    (re.compile(r"akamai", re.I), "Akamai"),
    (re.compile(r"sucuri", re.I), "Sucuri"),
    (re.compile(r"incapsula|imperva", re.I), "Imperva/Incapsula"),
    (re.compile(r"fastly", re.I), "Fastly"),
    (re.compile(r"aws.?waf|awselb|cloudfront", re.I), "AWS (CloudFront/WAF)"),
    (re.compile(r"\bbarracuda\b", re.I), "Barracuda"),
    (re.compile(r"\bf5\b|big-?ip", re.I), "F5 BIG-IP"),
    (re.compile(r"\bfortiweb\b|fortinet", re.I), "Fortinet"),
    (re.compile(r"\bazion\b", re.I), "Azion"),
    (re.compile(r"\bwpengine\b", re.I), "WP Engine"),
)


# -----------------------------------------------------------------------------
# Atomic file & coercion helpers
# -----------------------------------------------------------------------------

def _safe_token(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._") or "unknown"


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
    return _write_text_atomic(path, json.dumps(data, indent=2, default=str) + "\n")


def _first(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, list):
        return str(value[0]) if value else None
    return str(value)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x) for x in value if x not in (None, "")]
    s = str(value).strip()
    return [s] if s else []


def _cdn_from_record(rec: dict) -> tuple[Optional[str], Optional[str]]:
    cdn_name = rec.get("cdn_name")
    cdn_type = rec.get("cdn_type")
    if cdn_name:
        return str(cdn_name), (str(cdn_type) if cdn_type else None)
    if rec.get("cdn") is True:
        return "unknown", (str(cdn_type) if cdn_type else None)
    return None, None


def _infer_os(webserver: Optional[str], tech: list[str]) -> Optional[str]:
    haystack = " ".join([webserver or "", *tech])
    if not haystack.strip():
        return None
    for rx, label in _OS_HINTS:
        if rx.search(haystack):
            return label
    return None


def _infer_waf(cdn_name: Optional[str], tech: list[str], webserver: Optional[str]) -> Optional[str]:
    haystack = " ".join([cdn_name or "", webserver or "", *tech])
    if not haystack.strip():
        return None
    for rx, label in _WAF_HINTS:
        if rx.search(haystack):
            return label
    return None


# -----------------------------------------------------------------------------
# Scope policy helpers (mirror Stage 1)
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


def _is_host_allowed_by_scope(host: str, scope_snap: Optional[ScopeSnapshot]) -> tuple[bool, str]:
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
# httpx JSON -> enriched LiveHost & Dud adapters
# -----------------------------------------------------------------------------

def _extract_asn(rec: dict) -> Optional[dict[str, Any]]:
    asn = rec.get("asn")
    if not isinstance(asn, dict):
        return None
    cleaned = {
        "as_number": asn.get("as_number"),
        "as_name": asn.get("as_name"),
        "as_country": asn.get("as_country"),
        "as_range": _as_list(asn.get("as_range")),
    }
    return cleaned if any(v for v in cleaned.values()) else None


def _httpx_to_livehost(rec: dict) -> Optional[LiveHost]:
    """Map a raw httpx -json record into an enriched LiveHost."""
    if not isinstance(rec, dict):
        return None
    raw_url = rec.get("url") or rec.get("input")
    if not raw_url:
        return None
    url = normalize_url(str(raw_url))

    host_ip = rec.get("host_ip")
    if not host_ip:
        maybe_host = rec.get("host")
        if maybe_host and is_ip(str(maybe_host)):
            host_ip = str(maybe_host)
    if not host_ip:
        a_recs = _as_list(rec.get("a"))
        if a_recs:
            host_ip = a_recs[0]
    if host_ip:
        host_ip = _first(host_ip)

    tls = rec.get("tls") if isinstance(rec.get("tls"), dict) else {}
    tls_subject = tls.get("subject_cn") or tls.get("subject_dn")
    tls_issuer = tls.get("issuer_cn") or tls.get("issuer_dn")
    tls_expiry = tls.get("not_after") or tls.get("expire") or tls.get("expiration")
    tls_sans = _as_list(tls.get("subject_an"))

    fav = rec.get("favicon")
    favicon_hash: Optional[str] = None
    if isinstance(fav, dict):
        favicon_hash = str(fav.get("hash")) if fav.get("hash") is not None else None
    elif fav is not None:
        favicon_hash = str(fav)

    status = rec.get("status_code")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None

    cdn_name, cdn_type = _cdn_from_record(rec)
    tech = _as_list(rec.get("tech"))
    webserver = rec.get("webserver")
    asn = _extract_asn(rec)
    hashes = rec.get("hash") if isinstance(rec.get("hash"), dict) else {}

    raw_host = rec.get("host")
    hostname = (str(raw_host).strip().lower()
                if raw_host and not is_ip(str(raw_host)) else url_host(url))

    try:
        return LiveHost(
            url=url, status_code=status, title=rec.get("title"),
            final_url=normalize_url(str(rec["url"])) if rec.get("url") else None,
            input=rec.get("input"), host=hostname,
            port=str(rec.get("port")) if rec.get("port") is not None else None,
            scheme=rec.get("scheme"), webserver=webserver,
            content_length=rec.get("content_length"), content_type=rec.get("content_type"),
            location=rec.get("location"), tech=tech,
            cdn_name=cdn_name, cdn_type=cdn_type, cname=_as_list(rec.get("cname")),
            host_ip=host_ip, tls_subject_cn=tls_subject, tls_issuer=tls_issuer,
            tls_expiry=str(tls_expiry) if tls_expiry else None, favicon_hash=favicon_hash,
            a_records=_as_list(rec.get("a")), aaaa_records=_as_list(rec.get("aaaa")),
            asn=asn, inferred_os=_infer_os(webserver, tech),
            inferred_waf=_infer_waf(cdn_name, tech, webserver),
            response_time=rec.get("time"), method=rec.get("method"), jarm=rec.get("jarm"),
            tls_version=tls.get("tls_version"), tls_cipher=tls.get("cipher"), tls_sans=tls_sans,
            body_sha256=hashes.get("body_sha256"),
            chain_status_codes=rec.get("chain_status_codes") or [],
        )
    except Exception:
        return None


def _build_dud_record(*, host: str, reason: str, rec: Optional[dict] = None,
                      lh: Optional[LiveHost] = None) -> dict[str, Any]:
    rec = rec or {}
    cnames = (lh.cname if lh else None) or _as_list(rec.get("cname"))
    a_recs = _as_list(rec.get("a"))
    host_ip = (lh.host_ip if lh else None) or rec.get("host_ip") or (a_recs[0] if a_recs else None)
    cdn_name, cdn_type = _cdn_from_record(rec)
    return {
        "host": normalize_domain(host),
        "url": (lh.url if lh else rec.get("url") or rec.get("input") or ""),
        "status_code": lh.status_code if lh else rec.get("status_code"),
        "reason": reason, "failed": bool(rec.get("failed", False)), "error": rec.get("error"),
        "cname": cnames, "has_cname": bool(cnames), "a_records": a_recs,
        "aaaa_records": _as_list(rec.get("aaaa")), "host_ip": _first(host_ip),
        "cdn_name": cdn_name, "cdn_type": cdn_type,
        "webserver": lh.webserver if lh else rec.get("webserver"),
        "title": lh.title if lh else rec.get("title"), "asn": _extract_asn(rec),
        "recorded_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


# -----------------------------------------------------------------------------
# Per-host probing: httpx (primary) → curl (fail-safe)
# -----------------------------------------------------------------------------

def _probe_host_httpx(runner: Runner, host: str, cfg: dict, raw_out: Path,
                      per_host_timeout: int) -> tuple[Any, list[dict]]:
    """Run httpx against a single host. Returns (RunResult, [raw records])."""
    httpx_cfg = cfg.get("httpx", {}) or {}
    http_cfg = cfg.get("http", {}) or {}
    connect_timeout = int(http_cfg.get("connect_timeout_seconds", 10))
    max_redirects = int(http_cfg.get("max_redirects", 5))

    flags = list(httpx_cfg.get("flags", []) or [])
    for f in _EXTRA_TELEMETRY_FLAGS:
        if f not in flags:
            flags.append(f)

    host_file = raw_out.parent / f".{_safe_token(host)}_target.txt"
    _write_text_atomic(host_file, host + "\n")

    cmd = [cfg["tools"]["httpx"], "-l", str(host_file), "-json", "-o", str(raw_out),
           *flags, "-timeout", str(connect_timeout), "-maxr", str(max_redirects)]
    # Consistent UA + configured headers + active BBP research header (via runner).
    if httpx_cfg.get("inject_bbp_header", True):
        cmd += runner.header_cli_args(host)

    res = runner.run("httpx", host, cmd, timeout=per_host_timeout, safe_check=False)
    records: list[dict] = []
    if raw_out.exists():
        for line in raw_out.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return res, records


_CURL_STATUS_RE = re.compile(r"^HTTP/[\d.]+\s+(\d{3})", re.I | re.M)
_CURL_SERVER_RE = re.compile(r"^Server:\s*(.+)$", re.I | re.M)
_CURL_LOCATION_RE = re.compile(r"^Location:\s*(.+)$", re.I | re.M)


def _probe_host_curl(runner: Runner, host: str, cfg: dict, timeout: int) -> Optional[LiveHost]:
    """Fail-safe: when httpx is unavailable, use curl -sSIL to establish liveness,
    status, Server header, and final redirect. Produces a minimal LiveHost."""
    live_codes = set((cfg.get("httpx", {}) or {}).get("live_status_codes", []) or [])
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        cmd = ["curl", "-sS", "-I", "-L", "--max-time", str(min(timeout, 60)),
               *runner.header_cli_args(host, flag="-H"), url]
        res = runner.run("httpx", host, cmd, timeout=timeout, safe_check=False)
        if not res.ok or not res.stdout:
            continue
        statuses = _CURL_STATUS_RE.findall(res.stdout)
        if not statuses:
            continue
        final_status = int(statuses[-1])
        if live_codes and final_status not in live_codes:
            continue
        server_m = _CURL_SERVER_RE.findall(res.stdout)
        loc_m = _CURL_LOCATION_RE.findall(res.stdout)
        server = server_m[-1].strip() if server_m else None
        final_url = normalize_url((loc_m[-1].strip() if loc_m else url))
        try:
            return LiveHost(
                url=normalize_url(url), status_code=final_status, final_url=final_url,
                input=host, host=host, scheme=scheme, webserver=server,
                inferred_os=_infer_os(server, []), inferred_waf=_infer_waf(None, [], server),
                discovered_by="curl_fallback",
            )
        except Exception:
            return None
    return None


# -----------------------------------------------------------------------------
# IP inventory + evaluation score (unchanged shape; geo merged in later)
# -----------------------------------------------------------------------------

def _build_ip_inventory(live_hosts: list[LiveHost], duds: list[dict[str, Any]],
                        geo_by_ip: dict[str, dict]) -> dict[str, Any]:
    by_ip: dict[str, dict[str, Any]] = {}

    def _ensure(ip: str) -> dict[str, Any]:
        if ip not in by_ip:
            by_ip[ip] = {"ip": ip, "is_cdn": False, "cdn_name": None, "asn": None,
                         "geo": geo_by_ip.get(ip), "domains": [], "live_urls": [],
                         "dud_domains": [], "ports": [], "services": [], "status_codes": []}
        return by_ip[ip]

    def _add(lst: list, val: Any) -> None:
        if val is not None and val != "" and val not in lst:
            lst.append(val)

    for lh in live_hosts:
        dumped = lh.model_dump()
        ips: list[str] = []
        if lh.host_ip and is_ip(lh.host_ip):
            ips.append(lh.host_ip)
        for ip in (dumped.get("a_records") or []) + (dumped.get("aaaa_records") or []):
            if is_ip(ip) and ip not in ips:
                ips.append(ip)
        domain = lh.host or url_host(lh.url)
        for ip in ips:
            e = _ensure(ip)
            _add(e["domains"], domain); _add(e["live_urls"], lh.url)
            _add(e["ports"], lh.port); _add(e["status_codes"], lh.status_code)
            if lh.webserver:
                _add(e["services"], lh.webserver)
            for t in lh.tech:
                _add(e["services"], t)
            if lh.cdn_name:
                e["is_cdn"] = True
                e["cdn_name"] = e["cdn_name"] or lh.cdn_name
            if dumped.get("asn") and not e["asn"]:
                e["asn"] = dumped["asn"]

    for d in duds:
        ips = []
        if d.get("host_ip") and is_ip(str(d["host_ip"])):
            ips.append(str(d["host_ip"]))
        for ip in d.get("a_records") or []:
            if is_ip(ip) and ip not in ips:
                ips.append(ip)
        for ip in ips:
            e = _ensure(ip)
            _add(e["dud_domains"], d.get("host"))
            if d.get("cdn_name"):
                e["is_cdn"] = True
                e["cdn_name"] = e["cdn_name"] or d["cdn_name"]

    ip_list = sorted(by_ip.values(), key=lambda x: (-len(x["domains"]), x["ip"]))
    cdn_count = sum(1 for x in ip_list if x["is_cdn"])
    return {
        "summary": {"unique_ips": len(ip_list), "origin_ips": len(ip_list) - cdn_count,
                    "cdn_ips": cdn_count, "shared_ips": sum(1 for x in ip_list if len(x["domains"]) > 1)},
        "ip_addresses": ip_list,
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def _compute_evaluation_score(*, probed_count: int, live_hosts: list[LiveHost],
                              ip_summary: dict[str, Any]) -> dict[str, Any]:
    if probed_count <= 0 or not live_hosts:
        return {"score": 0, "grade": "Cold", "breakdown": {}}
    live_pts = round(min(1.0, len(live_hosts) / max(1, probed_count)) * 30)
    tech_pts = min(20, len({t for lh in live_hosts for t in lh.tech}) * 2)
    unique_ips = int(ip_summary.get("unique_ips", 0)) or 1
    origin_pts = round((int(ip_summary.get("origin_ips", 0)) / unique_ips) * 20)
    interesting = sum(1 for lh in live_hosts if lh.status_code in {200, 201, 401, 403})
    interesting_pts = min(15, round((interesting / len(live_hosts)) * 15))
    enriched = sum(1 for lh in live_hosts if (lh.title or lh.webserver or lh.tls_subject_cn or lh.host_ip))
    telemetry_pts = min(15, round((enriched / len(live_hosts)) * 15))
    total = max(0, min(100, live_pts + tech_pts + origin_pts + interesting_pts + telemetry_pts))
    grade = ("Prime Target Surface" if total >= 80 else "Strong Surface" if total >= 60
             else "Moderate Surface" if total >= 35 else "Thin Surface")
    return {"score": total, "grade": grade,
            "breakdown": {"live_ratio": live_pts, "tech_diversity": tech_pts,
                          "origin_exposure": origin_pts, "interesting_responses": interesting_pts,
                          "telemetry_coverage": telemetry_pts}}


# -----------------------------------------------------------------------------
# Per-domain artifact + AI facts
# -----------------------------------------------------------------------------

def _per_domain_report(lh: LiveHost, geo: Optional[dict], ai_verdict: Optional[dict]) -> dict:
    d = lh.model_dump()
    return {
        "stage": "httpx", "host": lh.host, "url": lh.url, "final_url": lh.final_url,
        "status_code": lh.status_code, "title": lh.title, "scheme": lh.scheme,
        "webserver": lh.webserver, "server_os_guess": d.get("inferred_os"),
        "waf_or_firewall": d.get("inferred_waf"), "tech": lh.tech,
        "ip": lh.host_ip, "a_records": d.get("a_records"), "aaaa_records": d.get("aaaa_records"),
        "cname": lh.cname, "cdn": {"name": lh.cdn_name, "type": lh.cdn_type},
        "asn": d.get("asn"), "geo": geo,
        "tls": {"subject_cn": lh.tls_subject_cn, "issuer": lh.tls_issuer,
                "expiry": lh.tls_expiry, "version": d.get("tls_version"),
                "cipher": d.get("tls_cipher"), "sans": d.get("tls_sans")},
        "content_length": lh.content_length, "content_type": lh.content_type,
        "response_time": d.get("response_time"), "favicon_hash": lh.favicon_hash,
        "discovered_by": d.get("discovered_by", "httpx"),
        "ai_triage": ai_verdict,
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def _ai_facts(lh: LiveHost, geo: Optional[dict]) -> dict:
    d = lh.model_dump()
    return {
        "url": lh.url, "status": lh.status_code, "title": lh.title,
        "server": lh.webserver, "os_guess": d.get("inferred_os"),
        "waf": d.get("inferred_waf"), "tech": lh.tech[:12],
        "ip": lh.host_ip, "geo": enrich.geo_summary(geo) if geo else None,
        "cdn": lh.cdn_name, "cname": lh.cname[:5],
        "tls_issuer": lh.tls_issuer, "content_type": lh.content_type,
    }


# -----------------------------------------------------------------------------
# Per-stage Telegram summary
# -----------------------------------------------------------------------------

def _format_dispatch(*, run_dir: Path, scope_snap: Optional[ScopeSnapshot], program_name: str,
                     probed: int, live_hosts: list[LiveHost], duds: list[dict], ip_summary: dict,
                     eval_score: dict, blocked: int, duration_s: float,
                     ai_intel: dict[str, str], fallback_used: int) -> str:
    esc = notifier.escape_html
    duds_cname = sum(1 for d in duds if d.get("has_cname"))
    lines = [
        "⚔️ <b>RAGNAROK // HTTPX RECON DISPATCH</b> ⚔️",
        "<i>Valhalla Security Labs — Stage 02: Live Host Discovery</i>",
        "",
        f"🎯 <b>Operation:</b> <code>{esc(program_name)}</code>",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"📡 <b>Probed:</b> {probed} hosts (per-domain)  •  ⏱ <b>{duration_s:.1f}s</b>",
        "",
        "<b>ᚺ SURFACE TELEMETRY</b>",
        f"  🟢 <b>Live:</b> <b>{len(live_hosts)}</b> / {probed}"
        + (f"  <i>({fallback_used} via curl fallback)</i>" if fallback_used else ""),
        f"  ⚪ <b>Duds:</b> <b>{len(duds)}</b> <i>({duds_cname} with CNAMEs)</i>",
        f"  🌐 <b>Unique IPs:</b> <b>{ip_summary['unique_ips']}</b> "
        f"<i>({ip_summary['origin_ips']} origin • {ip_summary['cdn_ips']} CDN)</i>",
        f"  🛡️ <b>OOS / Denied:</b> <b>{blocked}</b>",
        f"  📊 <b>Surface Score:</b> <b>{eval_score['score']}/100</b> — <i>{esc(eval_score['grade'])}</i>",
    ]
    if live_hosts:
        lines.append("")
        lines.append(f"<b>🔥 LIVE TARGETS ({len(live_hosts)})</b>")
        for lh in live_hosts[:15]:
            extra = []
            if lh.model_dump().get("inferred_waf"):
                extra.append(lh.model_dump()["inferred_waf"])
            if lh.tech:
                extra.append(", ".join(lh.tech[:2]))
            tail = f" [{esc(' | '.join(extra))}]" if extra else ""
            lines.append(f"  • <code>{esc(lh.url)}</code> — <b>{lh.status_code}</b>{tail}")
        if len(live_hosts) > 15:
            lines.append(f"  <i>... +{len(live_hosts) - 15} more in httpx/output.json</i>")
    if ai_intel:
        lines.append("")
        lines.append("<b>🤖 AI RECON INTEL</b>")
        for host, note in list(ai_intel.items())[:8]:
            lines.append(f"  • <code>{esc(host)}</code> — <i>{esc(note)}</i>")
    lines.append("")
    lines.append("ᚾ <i>Handing off live_scope.json to Stage 03 (Nmap) — Skál!</i>")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(runner: Runner, full_scope_path: Path, run_dir: Path, cfg: dict,
              force: bool = False) -> Path:
    """Run Stage 2 (true per-domain probe). Returns live_scope.json path."""
    t0 = time.time()
    run_dir = Path(run_dir)
    full_scope_path = Path(full_scope_path)
    httpx_dir = run_dir / "httpx"
    httpx_dir.mkdir(parents=True, exist_ok=True)

    live_scope_path = run_dir / ARTIFACTS["live_scope"]
    httpx_output_path = httpx_dir / "output.json"
    dud_output_path = httpx_dir / "dud_output.json"
    ip_addresses_path = httpx_dir / "ip_addresses.json"
    result_path = run_dir / "live_scope_result.json"

    if live_scope_path.exists() and httpx_output_path.exists() and not force:
        runner.log_event("httpx", "all", "skip", reason="output exists", path=str(live_scope_path))
        return live_scope_path

    if not full_scope_path.exists():
        raise FileNotFoundError(
            f"full_scope.txt not found at {full_scope_path} — run stage 1 (scope) first.")

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = ((scope_snap.program_name if scope_snap and scope_snap.program_name else None)
                    or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
                    or run_dir.parent.name)

    # Dedupe + scope/deny filter BEFORE probing.
    seen: set[str] = set()
    scope_hosts: list[str] = []
    for l in full_scope_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not l.strip() or l.strip().startswith("#"):
            continue
        h = normalize_domain(l)
        if h and h not in seen:
            seen.add(h)
            scope_hosts.append(h)

    probed_hosts: list[str] = []
    denied_hosts: list[dict[str, str]] = []
    for host in scope_hosts:
        ok_scope, reason = _is_host_allowed_by_scope(host, scope_snap)
        if not ok_scope:
            denied_hosts.append({"host": host, "reason": reason})
            runner.log_event("httpx", host, "denied", reason=reason)
            continue
        safe, greason = runner.guard_host(host)
        if not safe:
            denied_hosts.append({"host": host, "reason": greason})
            runner.log_event("httpx", host, "denied", reason=greason)
            continue
        probed_hosts.append(host)

    live_codes = set((cfg.get("httpx", {}) or {}).get("live_status_codes", []) or [])
    per_host_timeout = int((cfg.get("timeouts", {}) or {}).get("httpx_per_host", 120))
    geo_cache = enrich.GeoCache()
    triage_on = ai.triage_enabled(cfg)

    live_hosts: list[LiveHost] = []
    duds: list[dict[str, Any]] = []
    redirected_oos: list[dict[str, str]] = []
    ai_intel: dict[str, str] = {}
    fallback_used = 0
    seen_urls: set[str] = set()

    # --- Per-domain probe loop -------------------------------------------------
    for host in probed_hosts:
        raw_out = httpx_dir / f".{_safe_token(host)}_raw.jsonl"
        res, records = _probe_host_httpx(runner, host, cfg, raw_out, per_host_timeout)

        host_lives: list[LiveHost] = []
        if records:
            for rec in records:
                if rec.get("failed") is True:
                    continue
                lh = _httpx_to_livehost(rec)
                if lh is None:
                    continue
                if live_codes and lh.status_code not in live_codes:
                    duds.append(_build_dud_record(host=host, reason=f"non_live_status:{lh.status_code}", rec=rec, lh=lh))
                    continue
                host_lives.append(lh)
        elif res.missing_tool or not res.ok:
            # Fail-safe: curl fallback when httpx is missing or errored.
            fb = _probe_host_curl(runner, host, cfg, per_host_timeout)
            if fb is not None:
                host_lives.append(fb)
                fallback_used += 1

        if not host_lives:
            duds.append(_build_dud_record(host=host, reason="no_response"))
            continue

        for lh in host_lives:
            # Post-redirect scope + deny guard.
            final_host = normalize_domain(url_host(lh.final_url or lh.url))
            ok_scope, reason = _is_host_allowed_by_scope(final_host, scope_snap)
            if not ok_scope:
                redirected_oos.append({"input": host, "final_host": final_host, "reason": reason})
                denied_hosts.append({"host": final_host, "reason": f"redirect:{reason}"})
                runner.log_event("httpx", final_host, "denied", reason=f"redirect:{reason}")
                continue
            safe, greason = runner.guard_host(final_host)
            if not safe:
                denied_hosts.append({"host": final_host, "reason": greason})
                continue
            if lh.url in seen_urls:
                continue
            seen_urls.add(lh.url)

            # Geo enrichment (ip-api via cache).
            geo = None
            if lh.host_ip and is_ip(lh.host_ip):
                geo = geo_cache.lookup([lh.host_ip], cfg).get(lh.host_ip)

            # Cheap per-host AI triage → intel memory bank.
            verdict = None
            if triage_on:
                verdict = ai.triage_asset(cfg, runner, program_name=program_name, stage="httpx",
                                          tool="httpx", asset=host, facts=_ai_facts(lh, geo),
                                          run_dir=run_dir)
                if verdict and verdict.get("one_line"):
                    ai_intel[host] = verdict["one_line"]

            # Beautiful per-domain artifact.
            _write_json_atomic(httpx_dir / f"{_safe_token(final_host or host)}.json",
                               _per_domain_report(lh, geo, verdict))
            live_hosts.append(lh)

        runner.log_event("httpx", host, "complete", live=len(host_lives),
                         attempts=getattr(res, "attempts", 1))
        # best-effort cleanup of the transient raw file
        try:
            raw_out.unlink(missing_ok=True)
        except OSError:
            pass

    # --- Batch-fill geo for IP inventory (reuses cache; one extra pass max) ----
    all_ips = sorted({lh.host_ip for lh in live_hosts if lh.host_ip and is_ip(lh.host_ip)})
    geo_by_ip = geo_cache.lookup(all_ips, cfg) if all_ips else {}

    ip_inventory = _build_ip_inventory(live_hosts, duds, geo_by_ip)
    eval_score = _compute_evaluation_score(probed_count=len(probed_hosts),
                                           live_hosts=live_hosts, ip_summary=ip_inventory["summary"])
    duration_s = round(time.time() - t0, 2)

    # --- Aggregate artifacts ---------------------------------------------------
    live_dumped = [lh.model_dump() for lh in live_hosts]
    _write_json_atomic(live_scope_path, live_dumped)
    _write_json_atomic(httpx_output_path, {
        "stage": "httpx", "program": program_name, "mode": "per_domain",
        "duration_seconds": duration_s, "evaluation": eval_score,
        "summary": {"input_hosts": len(scope_hosts), "probed_hosts": len(probed_hosts),
                    "live_hosts": len(live_hosts), "dud_hosts": len(duds),
                    "denied_or_oos": len(denied_hosts),
                    "redirected_out_of_scope": len(redirected_oos),
                    "curl_fallback_used": fallback_used,
                    "unique_ips": ip_inventory["summary"]["unique_ips"]},
        "redirected_out_of_scope": redirected_oos, "live_hosts": live_dumped,
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S")})
    _write_json_atomic(dud_output_path, {
        "stage": "httpx",
        "summary": {"total_duds": len(duds), "duds_with_cname": sum(1 for d in duds if d.get("has_cname"))},
        "duds": duds, "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S")})
    _write_json_atomic(ip_addresses_path, ip_inventory)
    _write_json_atomic(result_path, {
        "program_name": program_name, "input_hosts": len(scope_hosts),
        "probed_hosts": len(probed_hosts), "live_hosts": len(live_hosts),
        "dud_hosts": len(duds), "curl_fallback_used": fallback_used,
        "denied_hosts": denied_hosts, "redirected_out_of_scope": redirected_oos,
        "evaluation": eval_score, "ai_triage_enabled": triage_on,
        "unique_ips": ip_inventory["summary"]["unique_ips"], "duration_seconds": duration_s,
        "generated_at": time.time()})

    runner.log_event("httpx", "all", "complete", input=len(scope_hosts),
                     probed=len(probed_hosts), live=len(live_hosts), duds=len(duds),
                     denied=len(denied_hosts), fallback=fallback_used,
                     unique_ips=ip_inventory["summary"]["unique_ips"],
                     eval_score=eval_score["score"], output=str(live_scope_path))

    # --- Per-stage Telegram summary -------------------------------------------
    if notifier.is_configured(cfg):
        notifier.send_telegram(cfg, _format_dispatch(
            run_dir=run_dir, scope_snap=scope_snap, program_name=program_name,
            probed=len(probed_hosts), live_hosts=live_hosts, duds=duds,
            ip_summary=ip_inventory["summary"], eval_score=eval_score,
            blocked=len(denied_hosts), duration_s=duration_s, ai_intel=ai_intel,
            fallback_used=fallback_used,
        ), parse_mode="HTML", runner=runner, stage="httpx")

    return live_scope_path
