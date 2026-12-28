"""
Ragnarok — stages/stage02_httpx.py
Valhalla Security Labs

Stage 2: HTTPX live host discovery, full telemetry extraction, dud & IP
inventories, and Viking/Hacker Telegram recon dispatch.

Input :  full_scope.txt             (from Stage 1 — one host per line)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  live_scope.json            (JSON array of LiveHost — contract for Stages 3-8)
         httpx/output.json          (rich live-host report + evaluation score)
         httpx/dud_output.json      (unreachable / non-live hosts + CNAMEs for future triage)
         httpx/ip_addresses.json    (IP -> domains, services, ASN, CDN mapping)
         httpx/raw.jsonl            (raw httpx -json stream)
         live_scope_result.json     (stage provenance / audit trail)

Safety:
  - Hosts matching scope.json's out_of_scope_hosts (or outside in_scope_hosts
    when enforced) are dropped BEFORE httpx runs.
  - Hosts resolving into safety.deny_cidrs are blocked via Runner.guard_host()
    both pre-probe and post-probe so they never reach Stages 3-8.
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

from lib import notifier
from lib.normalize import (
    is_ip,
    normalize_domain,
    normalize_url,
    url_host,
)
from lib.runner import Runner
from lib.schema import ARTIFACTS, LiveHost, ScopeSnapshot, scope_policy_path


# Extra single-token telemetry flags appended cleanly if not already in config.yaml
_EXTRA_TELEMETRY_FLAGS = (
    "-status-code",
    "-title",
    "-tech-detect",
    "-web-server",
    "-cdn",
    "-cname",
    "-ip",
    "-asn",
    "-tls-grab",
    "-favicon",
    "-content-length",
    "-content-type",
    "-location",
    "-response-time",
    "-jarm",
    "-follow-redirects",
    "-probe",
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


# -----------------------------------------------------------------------------
# Atomic file & coercion helpers
# -----------------------------------------------------------------------------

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


# -----------------------------------------------------------------------------
# Scope policy helpers (mirrors Stage 1)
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

    # Preserve clean hostname separately from IP
    raw_host = rec.get("host")
    hostname = (
        str(raw_host).strip().lower()
        if raw_host and not is_ip(str(raw_host))
        else url_host(url)
    )

    try:
        return LiveHost(
            url=url,
            status_code=status,
            title=rec.get("title"),
            final_url=normalize_url(str(rec["url"])) if rec.get("url") else None,
            input=rec.get("input"),
            host=hostname,
            port=str(rec.get("port")) if rec.get("port") is not None else None,
            scheme=rec.get("scheme"),
            webserver=webserver,
            content_length=rec.get("content_length"),
            content_type=rec.get("content_type"),
            location=rec.get("location"),
            tech=tech,
            cdn_name=cdn_name,
            cdn_type=cdn_type,
            cname=_as_list(rec.get("cname")),
            host_ip=host_ip,
            tls_subject_cn=tls_subject,
            tls_issuer=tls_issuer,
            tls_expiry=str(tls_expiry) if tls_expiry else None,
            favicon_hash=favicon_hash,
            # Enriched extra fields (supported by LiveHost extra="allow")
            a_records=_as_list(rec.get("a")),
            aaaa_records=_as_list(rec.get("aaaa")),
            asn=asn,
            inferred_os=_infer_os(webserver, tech),
            response_time=rec.get("time"),
            method=rec.get("method"),
            jarm=rec.get("jarm"),
            tls_version=tls.get("tls_version"),
            tls_cipher=tls.get("cipher"),
            tls_sans=tls_sans,
            body_sha256=hashes.get("body_sha256"),
            chain_status_codes=rec.get("chain_status_codes") or [],
        )
    except Exception:
        return None


def _build_dud_record(
    *,
    host: str,
    reason: str,
    rec: Optional[dict] = None,
    lh: Optional[LiveHost] = None,
) -> dict[str, Any]:
    rec = rec or {}
    cnames = (lh.cname if lh else None) or _as_list(rec.get("cname"))
    a_recs = _as_list(rec.get("a"))
    host_ip = (lh.host_ip if lh else None) or rec.get("host_ip") or (a_recs[0] if a_recs else None)
    cdn_name, cdn_type = _cdn_from_record(rec)
    return {
        "host": normalize_domain(host),
        "url": (lh.url if lh else rec.get("url") or rec.get("input") or ""),
        "status_code": lh.status_code if lh else rec.get("status_code"),
        "reason": reason,
        "failed": bool(rec.get("failed", False)),
        "error": rec.get("error"),
        "cname": cnames,
        "has_cname": bool(cnames),
        "a_records": a_recs,
        "aaaa_records": _as_list(rec.get("aaaa")),
        "host_ip": _first(host_ip),
        "cdn_name": cdn_name,
        "cdn_type": cdn_type,
        "webserver": lh.webserver if lh else rec.get("webserver"),
        "title": lh.title if lh else rec.get("title"),
        "asn": _extract_asn(rec),
        "recorded_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


# -----------------------------------------------------------------------------
# IP Address & Service Inventory Builder (httpx/ip_addresses.json)
# -----------------------------------------------------------------------------

def _build_ip_inventory(live_hosts: list[LiveHost], duds: list[dict[str, Any]]) -> dict[str, Any]:
    by_ip: dict[str, dict[str, Any]] = {}

    def _ensure_ip(ip: str) -> dict[str, Any]:
        if ip not in by_ip:
            by_ip[ip] = {
                "ip": ip,
                "is_cdn": False,
                "cdn_name": None,
                "asn": None,
                "domains": [],
                "live_urls": [],
                "dud_domains": [],
                "ports": [],
                "services": [],
                "status_codes": [],
            }
        return by_ip[ip]

    def _add_unique(lst: list, val: Any) -> None:
        if val is not None and val != "" and val not in lst:
            lst.append(val)

    for lh in live_hosts:
        dumped = lh.model_dump()
        ips: list[str] = []
        if lh.host_ip and is_ip(lh.host_ip):
            ips.append(lh.host_ip)
        for ip in dumped.get("a_records") or []:
            if is_ip(ip) and ip not in ips:
                ips.append(ip)
        for ip in dumped.get("aaaa_records") or []:
            if is_ip(ip) and ip not in ips:
                ips.append(ip)

        domain = lh.host or url_host(lh.url)
        for ip in ips:
            entry = _ensure_ip(ip)
            _add_unique(entry["domains"], domain)
            _add_unique(entry["live_urls"], lh.url)
            _add_unique(entry["ports"], lh.port)
            _add_unique(entry["status_codes"], lh.status_code)
            if lh.webserver:
                _add_unique(entry["services"], lh.webserver)
            for t in lh.tech:
                _add_unique(entry["services"], t)
            if lh.cdn_name:
                entry["is_cdn"] = True
                entry["cdn_name"] = entry["cdn_name"] or lh.cdn_name
            if dumped.get("asn") and not entry["asn"]:
                entry["asn"] = dumped["asn"]

    for d in duds:
        ips = []
        if d.get("host_ip") and is_ip(str(d["host_ip"])):
            ips.append(str(d["host_ip"]))
        for ip in d.get("a_records") or []:
            if is_ip(ip) and ip not in ips:
                ips.append(ip)
        for ip in ips:
            entry = _ensure_ip(ip)
            _add_unique(entry["dud_domains"], d.get("host"))
            if d.get("cdn_name"):
                entry["is_cdn"] = True
                entry["cdn_name"] = entry["cdn_name"] or d["cdn_name"]
            if d.get("asn") and not entry["asn"]:
                entry["asn"] = d["asn"]

    ip_list = sorted(by_ip.values(), key=lambda x: (-len(x["domains"]), x["ip"]))
    cdn_count = sum(1 for x in ip_list if x["is_cdn"])
    shared_count = sum(1 for x in ip_list if len(x["domains"]) > 1)

    return {
        "summary": {
            "unique_ips": len(ip_list),
            "origin_ips": len(ip_list) - cdn_count,
            "cdn_ips": cdn_count,
            "shared_ips": shared_count,
        },
        "ip_addresses": ip_list,
        "generated_at": time.time(),
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


# -----------------------------------------------------------------------------
# Surface Evaluation Score (transparent 0-100 recon signal heuristic)
# -----------------------------------------------------------------------------

def _compute_evaluation_score(
    *,
    probed_count: int,
    live_hosts: list[LiveHost],
    duds: list[dict[str, Any]],
    ip_summary: dict[str, Any],
) -> dict[str, Any]:
    """
    Transparent 0-100 Recon Surface Score (heuristic measuring active web
    surface richness and telemetry coverage, not a vulnerability rating).
    """
    if probed_count <= 0 or not live_hosts:
        return {
            "score": 0,
            "grade": "Cold",
            "breakdown": {
                "live_ratio": 0,
                "tech_diversity": 0,
                "origin_exposure": 0,
                "interesting_responses": 0,
                "telemetry_coverage": 0,
            },
        }

    live_ratio = min(1.0, len(live_hosts) / max(1, probed_count))
    live_pts = round(live_ratio * 30)

    unique_tech = {t for lh in live_hosts for t in lh.tech}
    tech_pts = min(20, len(unique_tech) * 2)

    origin_ips = int(ip_summary.get("origin_ips", 0))
    unique_ips = int(ip_summary.get("unique_ips", 0))
    origin_ratio = (origin_ips / unique_ips) if unique_ips > 0 else 0.0
    origin_pts = round(origin_ratio * 20)

    interesting = sum(
        1 for lh in live_hosts if lh.status_code in {200, 201, 401, 403}
    )
    interesting_pts = min(15, round((interesting / len(live_hosts)) * 15))

    enriched = sum(
        1
        for lh in live_hosts
        if (lh.title or lh.webserver or lh.tls_subject_cn or lh.host_ip)
    )
    telemetry_pts = min(15, round((enriched / len(live_hosts)) * 15))

    total = max(0, min(100, live_pts + tech_pts + origin_pts + interesting_pts + telemetry_pts))
    grade = (
        "Prime Target Surface"
        if total >= 80
        else "Strong Surface"
        if total >= 60
        else "Moderate Surface"
        if total >= 35
        else "Thin Surface"
    )
    return {
        "score": total,
        "grade": grade,
        "breakdown": {
            "live_ratio": live_pts,
            "tech_diversity": tech_pts,
            "origin_exposure": origin_pts,
            "interesting_responses": interesting_pts,
            "telemetry_coverage": telemetry_pts,
        },
    }


# -----------------------------------------------------------------------------
# Viking / Hacker Telegram Dispatch for Stage 2
# -----------------------------------------------------------------------------

def format_httpx_telegram_dispatch(
    *,
    run_dir: Path,
    scope_snap: Optional[ScopeSnapshot],
    probed_count: int,
    live_hosts: list[LiveHost],
    duds: list[dict[str, Any]],
    ip_summary: dict[str, Any],
    eval_score: dict[str, Any],
    blocked_count: int,
    duration_s: float,
    httpx_ok: bool,
    httpx_error: Optional[str],
) -> str:
    esc = notifier.escape_html
    target_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )
    status_badge = "✅ HTTPX Complete" if httpx_ok else f"❌ HTTPX Failed ({esc(httpx_error or 'error')})"
    duds_with_cname = sum(1 for d in duds if d.get("has_cname"))

    lines = [
        "⚔️ <b>RAGNAROK // HTTPX RECON DISPATCH</b> ⚔️",
        "<i>Valhalla Security Labs — Stage 02: Live Host Discovery</i>",
        "",
        f"🎯 <b>Operation:</b> <code>{esc(target_name)}</code>",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"📡 <b>Status:</b> {status_badge}  •  ⏱ <b>{duration_s:.1f}s</b>",
        "",
        "<b>ᚺ SURFACE TELEMETRY</b>",
        f"  🟢 <b>Active Domains:</b> <b>{len(live_hosts)}</b> / {probed_count} probed",
        f"  ⚪ <b>Dud Domains:</b> <b>{len(duds)}</b> <i>({duds_with_cname} with CNAMEs → dud_output.json)</i>",
        f"  🌐 <b>Unique IPs:</b> <b>{ip_summary['unique_ips']}</b> "
        f"<i>({ip_summary['origin_ips']} origin • {ip_summary['cdn_ips']} CDN • {ip_summary['shared_ips']} shared)</i>",
        f"  🛡️ <b>OOS / Denied Blocked:</b> <b>{blocked_count}</b>",
        f"  📊 <b>Evaluation Score:</b> <b>{eval_score['score']}/100</b> — <i>{esc(eval_score['grade'])}</i>",
    ]

    if live_hosts:
        lines.append("")
        lines.append(f"<b>🔥 LIVE TARGETS ({len(live_hosts)})</b>")
        for lh in live_hosts[:15]:
            tech_str = f" [{esc(', '.join(lh.tech[:3]))}]" if lh.tech else ""
            srv_str = f" ({esc(lh.webserver)})" if lh.webserver and not tech_str else ""
            lines.append(
                f"  • <code>{esc(lh.url)}</code> — <b>{lh.status_code}</b>{srv_str}{tech_str}"
            )
        if len(live_hosts) > 15:
            lines.append(f"  <i>... +{len(live_hosts) - 15} more in httpx/output.json</i>")

    lines.append("")
    lines.append("<b>📁 ARTIFACTS SAVED</b>")
    lines.append("  • <code>httpx/output.json</code>  •  <code>httpx/dud_output.json</code>")
    lines.append("  • <code>httpx/ip_addresses.json</code>  •  <code>live_scope.json</code>")
    lines.append("")
    lines.append("ᚾ <i>Handing off live_scope.json to Stage 03 (Nmap) — Skál!</i>")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    full_scope_path: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run Stage 2. Returns path to live_scope.json (the Stage 3+ contract).

    Also writes:
      - <run_dir>/httpx/output.json
      - <run_dir>/httpx/dud_output.json
      - <run_dir>/httpx/ip_addresses.json
      - <run_dir>/live_scope_result.json
    """
    t0 = time.time()
    run_dir = Path(run_dir)
    full_scope_path = Path(full_scope_path)

    httpx_dir = run_dir / "httpx"
    httpx_dir.mkdir(parents=True, exist_ok=True)

    live_scope_path = run_dir / ARTIFACTS["live_scope"]
    httpx_output_path = httpx_dir / "output.json"
    dud_output_path = httpx_dir / "dud_output.json"
    ip_addresses_path = httpx_dir / "ip_addresses.json"
    probe_targets_path = httpx_dir / "probe_targets.txt"
    raw_jsonl_path = httpx_dir / "raw.jsonl"
    result_path = run_dir / "live_scope_result.json"

    # Idempotent skip
    if live_scope_path.exists() and httpx_output_path.exists() and not force:
        runner.log_event(
            "httpx", "all", "skip",
            reason="output exists",
            path=str(live_scope_path),
        )
        return live_scope_path

    # --- 1. Read Stage 1 full_scope.txt & enforce scope.json + deny_cidrs --
    if not full_scope_path.exists():
        raise FileNotFoundError(
            f"full_scope.txt not found at {full_scope_path} — "
            f"run stage 1 (scope) first, or check that --services included scope"
        )

    scope_snap = _load_scope_snapshot(run_dir)
    raw_scope_hosts = [
        normalize_domain(l)
        for l in full_scope_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if l.strip() and not l.strip().startswith("#")
    ]
    # Dedupe preserving order
    seen_in: set[str] = set()
    scope_hosts: list[str] = []
    for h in raw_scope_hosts:
        if h and h not in seen_in:
            seen_in.add(h)
            scope_hosts.append(h)

    probed_hosts: list[str] = []
    denied_hosts: list[dict[str, str]] = []
    for host in scope_hosts:
        ok_scope, scope_reason = _is_host_allowed_by_scope(host, scope_snap)
        if not ok_scope:
            denied_hosts.append({"host": host, "url": "", "reason": scope_reason})
            runner.log_event("httpx", host, "denied", reason=scope_reason)
            continue
        safe, guard_reason = runner.guard_host(host)
        if not safe:
            denied_hosts.append({"host": host, "url": "", "reason": guard_reason})
            runner.log_event("httpx", host, "denied", reason=guard_reason)
            continue
        probed_hosts.append(host)

    if not probed_hosts:
        _write_json_atomic(live_scope_path, [])
        _write_json_atomic(httpx_output_path, {"summary": {"probed": 0, "live": 0}, "live_hosts": []})
        _write_json_atomic(dud_output_path, {"summary": {"total_duds": 0, "duds_with_cname": 0}, "duds": []})
        _write_json_atomic(ip_addresses_path, _build_ip_inventory([], []))
        runner.log_event("httpx", "all", "complete", live=0, denied=len(denied_hosts), reason="no eligible hosts")
        return live_scope_path

    _write_text_atomic(probe_targets_path, "\n".join(probed_hosts) + "\n")

    # --- 2. Build maximally capable, profile-scaled httpx command ----------
    httpx_cfg = cfg.get("httpx", {}) or {}
    http_cfg = cfg.get("http", {}) or {}
    rate_cfg = cfg.get("rate", {}) or {}
    profile_cfg = cfg.get("profile", {}) or {}
    active_profile = profile_cfg.get("active", "balanced")
    rate_mult = float((profile_cfg.get(active_profile) or {}).get("rate_multiplier", 1.0))

    threads = max(1, int(round(int(rate_cfg.get("httpx_threads", 50)) * rate_mult)))
    rate_limit = max(1, int(round(int(rate_cfg.get("httpx_rate_limit", 100)) * rate_mult)))
    timeout = int((cfg.get("timeouts", {}) or {}).get("httpx", 1800))
    connect_timeout = int(http_cfg.get("connect_timeout_seconds", 10))
    max_redirects = int(http_cfg.get("max_redirects", 5))

    flags: list[str] = list(httpx_cfg.get("flags", []) or [])
    for extra_flag in _EXTRA_TELEMETRY_FLAGS:
        if extra_flag not in flags:
            flags.append(extra_flag)

    cmd: list[str] = [
        cfg["tools"]["httpx"],
        "-l", str(probe_targets_path),
        "-json",
        "-o", str(raw_jsonl_path),
        *flags,
        "-threads", str(threads),
        "-rate-limit", str(rate_limit),
        "-timeout", str(connect_timeout),
        "-maxr", str(max_redirects),
    ]

    # Inject User-Agent & BBP research headers from merged config
    if httpx_cfg.get("inject_bbp_header", True):
        headers = http_cfg.get("headers", {}) or {}
        for h_name, h_val in headers.items():
            if h_name and h_val:
                cmd.extend(["-H", f"{h_name}: {h_val}"])

    # --- 3. Run httpx -------------------------------------------------------
    res = runner.run("httpx", "all", cmd, timeout=timeout)

    raw_lines: list[str] = []
    if raw_jsonl_path.exists():
        raw_lines = [
            l.strip()
            for l in raw_jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if l.strip()
        ]

    # --- 4. Parse JSONL into Live vs. Dud + post-redirect safety guard -----
    live_codes = set(httpx_cfg.get("live_status_codes", []) or [])
    live_hosts: list[LiveHost] = []
    duds: list[dict[str, Any]] = []
    redirected_oos: list[dict[str, str]] = []
    probed_seen: set[str] = set()
    skipped_parse_error = 0

    for line in raw_lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            skipped_parse_error += 1
            continue

        input_host = normalize_domain(str(rec.get("input") or rec.get("host") or ""))
        if input_host:
            probed_seen.add(input_host)

        # Failed probe -> dud_output.json (preserve CNAMEs / IPs for takeover triage!)
        if rec.get("failed") is True:
            duds.append(
                _build_dud_record(
                    host=input_host or str(rec.get("url") or "unknown"),
                    reason="probe_failed",
                    rec=rec,
                )
            )
            continue

        lh = _httpx_to_livehost(rec)
        if lh is None:
            skipped_parse_error += 1
            continue

        hostname = normalize_domain(lh.host or url_host(lh.url))
        if hostname:
            probed_seen.add(hostname)

        # Check non-live status codes -> dud_output.json
        if live_codes and lh.status_code not in live_codes:
            duds.append(
                _build_dud_record(
                    host=hostname or input_host,
                    reason=f"non_live_status:{lh.status_code}",
                    rec=rec,
                    lh=lh,
                )
            )
            continue

        # Post-redirect out-of-scope & deny_cidrs guard
        final_host = normalize_domain(url_host(lh.final_url or lh.url))
        ok_scope, scope_reason = _is_host_allowed_by_scope(final_host, scope_snap)
        if not ok_scope:
            redirected_oos.append({
                "input": input_host,
                "final_url": lh.final_url or lh.url,
                "final_host": final_host,
                "reason": scope_reason,
            })
            denied_hosts.append({"host": final_host, "url": lh.url, "reason": f"redirect:{scope_reason}"})
            runner.log_event("httpx", final_host, "denied", reason=f"redirect:{scope_reason}")
            continue

        safe, guard_reason = runner.guard_host(final_host)
        if not safe:
            denied_hosts.append({"host": final_host, "url": lh.url, "reason": guard_reason})
            runner.log_event("httpx", final_host, "denied", reason=guard_reason)
            continue

        live_hosts.append(lh)

    # Any probed host that produced zero records at all is also a dud
    for host in probed_hosts:
        if host not in probed_seen:
            duds.append(_build_dud_record(host=host, reason="no_response"))

    # --- 5. Dedupe live hosts by canonical URL & duds by host --------------
    seen_urls: set[str] = set()
    deduped_live: list[LiveHost] = []
    for lh in live_hosts:
        if lh.url in seen_urls:
            continue
        seen_urls.add(lh.url)
        deduped_live.append(lh)

    live_hostnames = {normalize_domain(lh.host or url_host(lh.url)) for lh in deduped_live}
    seen_duds: set[str] = set()
    deduped_duds: list[dict[str, Any]] = []
    for d in duds:
        dh = d.get("host", "")
        # If a host succeeded on one scheme (e.g. https) and failed on http, don't call it a dud
        if not dh or dh in live_hostnames or dh in seen_duds:
            continue
        seen_duds.add(dh)
        deduped_duds.append(d)

    # --- 6. Build IP inventory & Surface Evaluation Score ------------------
    ip_inventory = _build_ip_inventory(deduped_live, deduped_duds)
    eval_score = _compute_evaluation_score(
        probed_count=len(probed_hosts),
        live_hosts=deduped_live,
        duds=deduped_duds,
        ip_summary=ip_inventory["summary"],
    )
    duration_s = round(time.time() - t0, 2)

    # --- 7. Write all JSON artifacts atomically ----------------------------
    # 7a. live_scope.json (pure LiveHost[] contract for Stages 3-8)
    live_dumped = [lh.model_dump() for lh in deduped_live]
    _write_json_atomic(live_scope_path, live_dumped)

    # 7b. httpx/output.json (rich live host report)
    _write_json_atomic(
        httpx_output_path,
        {
            "stage": "httpx",
            "profile": active_profile,
            "httpx_ok": res.ok,
            "httpx_error": res.error,
            "duration_seconds": duration_s,
            "evaluation": eval_score,
            "summary": {
                "input_hosts": len(scope_hosts),
                "probed_hosts": len(probed_hosts),
                "live_hosts": len(deduped_live),
                "dud_hosts": len(deduped_duds),
                "denied_or_oos": len(denied_hosts),
                "redirected_out_of_scope": len(redirected_oos),
                "unique_ips": ip_inventory["summary"]["unique_ips"],
            },
            "redirected_out_of_scope": redirected_oos,
            "live_hosts": live_dumped,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    # 7c. httpx/dud_output.json (dead / non-live hosts + CNAMEs for future takeover audit)
    _write_json_atomic(
        dud_output_path,
        {
            "stage": "httpx",
            "summary": {
                "total_duds": len(deduped_duds),
                "duds_with_cname": sum(1 for d in deduped_duds if d.get("has_cname")),
            },
            "duds": deduped_duds,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    # 7d. httpx/ip_addresses.json (IP -> domains/services/ASN/CDN map)
    _write_json_atomic(ip_addresses_path, ip_inventory)

    # 7e. live_scope_result.json (provenance)
    _write_json_atomic(
        result_path,
        {
            "input_hosts": len(scope_hosts),
            "probed_hosts": len(probed_hosts),
            "raw_httpx_records": len(raw_lines),
            "live_hosts": len(deduped_live),
            "dud_hosts": len(deduped_duds),
            "skipped_parse_error": skipped_parse_error,
            "denied_hosts": denied_hosts,
            "redirected_out_of_scope": redirected_oos,
            "evaluation": eval_score,
            "artifacts": {
                "live_scope": str(live_scope_path),
                "httpx_output": str(httpx_output_path),
                "dud_output": str(dud_output_path),
                "ip_addresses": str(ip_addresses_path),
            },
            "httpx_ok": res.ok,
            "httpx_duration": res.duration,
            "duration_seconds": duration_s,
            "live_status_codes": sorted(live_codes),
            "generated_at": time.time(),
        },
    )

    runner.log_event(
        "httpx", "all", "complete",
        input=len(scope_hosts),
        probed=len(probed_hosts),
        live=len(deduped_live),
        duds=len(deduped_duds),
        denied=len(denied_hosts),
        unique_ips=ip_inventory["summary"]["unique_ips"],
        eval_score=eval_score["score"],
        output=str(live_scope_path),
    )

    # --- 8. Telegram Recon Dispatch (best-effort) --------------------------
    if notifier.is_configured(cfg):
        dispatch = format_httpx_telegram_dispatch(
            run_dir=run_dir,
            scope_snap=scope_snap,
            probed_count=len(probed_hosts),
            live_hosts=deduped_live,
            duds=deduped_duds,
            ip_summary=ip_inventory["summary"],
            eval_score=eval_score,
            blocked_count=len(denied_hosts),
            duration_s=duration_s,
            httpx_ok=res.ok,
            httpx_error=res.error,
        )
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="httpx")

    return live_scope_path
