"""
Ragnarok — stages/stage03_nmap.py
Valhalla Security Labs

Stage 3: Nmap port & service discovery with combined Stage 1 + Stage 2 target
deduplication, strict scope/deny_cidrs enforcement, per-target result files,
researcher HTTP script identification, and per-target Telegram notifications.

Input :  live_scope.json            (from Stage 2 — array of LiveHost)
         full_scope.txt             (from Stage 1 — combined & deduped with Stage 2)
         httpx/ip_addresses.json    (from Stage 2 — resolved IP inventory)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  nmap/targets_domains.txt         (deduped in-scope domains & subdomains)
         nmap/targets_ips.txt             (deduped guard-checked IPs)
         nmap/targets_combined.json       (combined target manifest & mappings)
         nmap/<target>_results.txt        (human-readable per-target Nmap output)
         nmap/<target>.json               (structured NmapResult per target)
         nmap/<target>.xml                (raw Nmap XML per target)
         nmap_result.json                 (stage provenance / audit trail)

Scan tiers (config-gated, authorized service inventory only):
  Tier 1 (default): top-1000 TCP ports, -sV -sC, profile-aware timing.
  Tier 2 (opt-in):  all 65,535 TCP ports, polite timing (-T2) + scan delay.

Note on Bug Bounty Headers:
  TCP port probes operate at Layer 4 and do not carry HTTP headers. Whenever
  Nmap runs HTTP NSE scripts, Ragnarok passes your configured User-Agent and
  active BBP research header (e.g. X-HackerOne-Research) via --script-args
  http.useragent so HTTP script traffic remains clearly attributed.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional

from lib import notifier
from lib.normalize import is_ip, normalize_domain, url_host
from lib.runner import Runner
from lib.schema import ARTIFACTS, NmapPort, NmapResult, ScopeSnapshot, nmap_path, scope_policy_path


# -----------------------------------------------------------------------------
# Atomic file & naming helpers
# -----------------------------------------------------------------------------

def _safe_target_filename(target: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]+", "_", (target or "").strip().lower()).strip("._")
    return cleaned or "unknown"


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
# Scope & IP safety helpers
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


def _is_domain_allowed(host: str, scope_snap: Optional[ScopeSnapshot]) -> tuple[bool, str]:
    if not scope_snap:
        return True, "ok"
    oos = scope_snap.out_of_scope_hosts or []
    if oos and _host_matches_any(host, oos):
        return False, "explicitly_out_of_scope"
    if scope_snap.enforced and scope_snap.in_scope_hosts:
        if not _host_matches_any(host, scope_snap.in_scope_hosts):
            return False, "not_in_scope_hosts"
    return True, "ok"


def _is_ip_allowed(
    ip_str: str,
    associated_hosts: list[str],
    scope_snap: Optional[ScopeSnapshot],
    runner: Runner,
) -> tuple[bool, str]:
    """
    Validate an IP target:
      1. Must NOT fall inside any configured deny_cidr (private/loopback/link-local).
      2. When scope.json is enforced, must either be explicitly listed in
         in_scope_hosts OR resolve from at least one in-scope domain.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "invalid_ip"

    for net in getattr(runner, "deny_networks", []) or []:
        if ip_obj in net:
            return False, f"{ip_str} in denied {net}"

    if scope_snap and scope_snap.enforced:
        if scope_snap.out_of_scope_hosts and ip_str in scope_snap.out_of_scope_hosts:
            return False, "explicitly_out_of_scope"
        if scope_snap.in_scope_hosts and ip_str in scope_snap.in_scope_hosts:
            return True, "ok"
        if associated_hosts and any(_is_domain_allowed(h, scope_snap)[0] for h in associated_hosts):
            return True, "ok"
        return False, "ip_not_linked_to_in_scope_host"

    return True, "ok"


# -----------------------------------------------------------------------------
# XML -> NmapResult via nmap2json (with stdlib XML fallback)
# -----------------------------------------------------------------------------

def _as_opt_str(val: Any) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, str):
        s = val.strip()
        return s or None
    if isinstance(val, (int, float)):
        return str(val)
    return None


def _xml_to_nmap_result(
    xml_path: Path,
    target: str,
    ip: str,
) -> Optional[NmapResult]:
    try:
        from nmap2json import nmap_file_to_json
    except ImportError:
        return _xml_to_nmap_result_fallback(xml_path, target, ip)

    try:
        hosts = nmap_file_to_json(str(xml_path), wipe_notopen=True)
    except Exception:
        return _xml_to_nmap_result_fallback(xml_path, target, ip)

    if not hosts:
        return NmapResult(host=target, ip=ip, ports=[], raw_xml_path=str(xml_path))

    try:
        h = hosts[0] if isinstance(hosts, list) else hosts
        if not isinstance(h, dict):
            return _xml_to_nmap_result_fallback(xml_path, target, ip)

        raw_ports = h.get("ports") or []
        if isinstance(raw_ports, dict):
            raw_ports = raw_ports.get("port") or [raw_ports]
        if isinstance(raw_ports, dict):
            raw_ports = [raw_ports]

        ports: list[NmapPort] = []

        for p in raw_ports:
            if not isinstance(p, dict):
                continue

            # Normalize scripts (list of dicts, single {id, output} dict, or {id: output} map)
            raw_scripts = p.get("scripts") or p.get("script") or {}
            scripts: dict[str, str] = {}
            if isinstance(raw_scripts, list):
                for s in raw_scripts:
                    if isinstance(s, dict):
                        sid = s.get("id") or s.get("name") or "unknown"
                        scripts[str(sid)] = str(s.get("output", ""))
            elif isinstance(raw_scripts, dict):
                if "id" in raw_scripts and "output" in raw_scripts:
                    scripts[str(raw_scripts.get("id") or "unknown")] = str(raw_scripts.get("output", ""))
                else:
                    for k, v in raw_scripts.items():
                        scripts[str(k)] = str(v)

            try:
                port_num = int(p.get("port") or p.get("portid") or 0)
            except (TypeError, ValueError):
                continue

            # Normalize state (may be string "open" or dict {"state": "open", ...})
            raw_state = p.get("state", "unknown")
            if isinstance(raw_state, dict):
                state_str = str(raw_state.get("state") or "unknown")
            else:
                state_str = str(raw_state or "unknown")

            # Normalize service (nmap2json often returns a nested dict with name/product/version/tunnel)
            raw_svc = p.get("service")
            svc_name: Optional[str] = None
            product: Optional[str] = _as_opt_str(p.get("product"))
            version: Optional[str] = _as_opt_str(p.get("version"))
            extra_info: Optional[str] = _as_opt_str(p.get("extrainfo") or p.get("extra_info"))

            if isinstance(raw_svc, dict):
                svc_name = _as_opt_str(raw_svc.get("name") or raw_svc.get("service"))
                tunnel = _as_opt_str(raw_svc.get("tunnel"))
                if svc_name and tunnel and tunnel == "ssl" and svc_name == "http":
                    svc_name = "https"
                product = product or _as_opt_str(raw_svc.get("product"))
                version = version or _as_opt_str(raw_svc.get("version"))
                extra_info = extra_info or _as_opt_str(raw_svc.get("extrainfo") or raw_svc.get("extra_info"))
            else:
                svc_name = _as_opt_str(raw_svc)

            ports.append(
                NmapPort(
                    port=port_num,
                    protocol=str(p.get("protocol", "tcp")),
                    state=state_str,
                    service=svc_name,
                    product=product,
                    version=version,
                    extra_info=extra_info,
                    scripts=scripts,
                )
            )

        os_matches: list[str] = []
        raw_os = h.get("os") or h.get("osmatch") or []
        if isinstance(raw_os, list):
            for o in raw_os:
                if isinstance(o, dict):
                    name = o.get("name") or o.get("os") or ""
                    if name:
                        os_matches.append(str(name))
                elif isinstance(o, str) and o:
                    os_matches.append(o)
        elif isinstance(raw_os, str) and raw_os:
            os_matches.append(raw_os)

        hostname = _as_opt_str(h.get("hostname"))
        if not hostname:
            raw_hn = h.get("hostnames")
            if isinstance(raw_hn, str):
                hostname = _as_opt_str(raw_hn)
            elif isinstance(raw_hn, list) and raw_hn:
                first_hn = raw_hn[0]
                if isinstance(first_hn, dict):
                    hostname = _as_opt_str(first_hn.get("name"))
                else:
                    hostname = _as_opt_str(first_hn)

        return NmapResult(
            host=target,
            ip=ip,
            hostname=hostname,
            os_matches=os_matches,
            ports=ports,
            raw_xml_path=str(xml_path),
        )
    except Exception:
        return _xml_to_nmap_result_fallback(xml_path, target, ip)


def _xml_to_nmap_result_fallback(
    xml_path: Path,
    target: str,
    ip: str,
) -> Optional[NmapResult]:
    """Stdlib XML parser fallback when nmap2json is not installed."""
    try:
        tree = ET.parse(str(xml_path))
    except Exception:
        return None

    root = tree.getroot()
    ports: list[NmapPort] = []

    for port_el in root.iter("port"):
        try:
            port_num = int(port_el.get("portid", "0"))
        except ValueError:
            continue
        state_el = port_el.find("state")
        state = state_el.get("state", "unknown") if state_el is not None else "unknown"
        svc_el = port_el.find("service")
        service = product = version = extra_info = None
        if svc_el is not None:
            service = svc_el.get("name")
            product = svc_el.get("product")
            version = svc_el.get("version")
            extra_info = svc_el.get("extrainfo")

        scripts: dict[str, str] = {}
        for sc in port_el.findall("script"):
            sid = sc.get("id")
            if sid:
                scripts[sid] = sc.get("output", "")

        ports.append(
            NmapPort(
                port=port_num,
                protocol=port_el.get("protocol", "tcp"),
                state=state,
                service=service,
                product=product,
                version=version,
                extra_info=extra_info,
                scripts=scripts,
            )
        )

    return NmapResult(
        host=target,
        ip=ip,
        ports=ports,
        raw_xml_path=str(xml_path),
    )


# -----------------------------------------------------------------------------
# Scan command builders (authorized, non-evasive, BBP-attributed)
# -----------------------------------------------------------------------------

def _select_scan_type(cfg: dict) -> str:
    """Use -sS when running as root; otherwise cleanly fall back to -sT."""
    nmap_cfg = cfg.get("nmap", {}) or {}
    fallback = str(nmap_cfg.get("privilege_fallback_scan_type", "-sT"))
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return "-sS"
    return fallback


def _build_nse_script_args(cfg: dict) -> Optional[str]:
    """
    Build --script-args for Nmap HTTP NSE scripts carrying the configured
    User-Agent and active BBP research header identifier.
    """
    headers = (cfg.get("http", {}) or {}).get("headers", {}) or {}
    ua = str(headers.get("User-Agent") or "Ragnarok/1.0").strip()

    bbp_tags = [
        f"{k}: {v}"
        for k, v in headers.items()
        if k.lower() != "user-agent" and v
    ]
    if bbp_tags:
        ua = f"{ua} ({'; '.join(bbp_tags)})"

    safe_ua = ua.replace(",", " ").replace('"', "").replace("'", "")
    return f"http.useragent={safe_ua}" if safe_ua else None


def _resolve_timing(cfg: dict, tier_key: str, default: str) -> str:
    profile_cfg = cfg.get("profile", {}) or {}
    active = profile_cfg.get("active", "balanced")
    prof_timing = (profile_cfg.get(active) or {}).get("nmap_timing")
    if tier_key == "tier1" and prof_timing:
        return str(prof_timing)
    tier_cfg = (cfg.get("nmap", {}) or {}).get(tier_key, {}) or {}
    return str(tier_cfg.get("timing") or (cfg.get("rate", {}) or {}).get("nmap_timing") or default)


def _build_tier1_cmd(target: str, xml_out: Path, txt_out: Path, cfg: dict) -> list[str]:
    """Tier 1: top-1000 TCP ports, service/version detection, safe NSE scripts."""
    nmap_cfg = cfg.get("nmap", {}) or {}
    tier1 = nmap_cfg.get("tier1", {}) or {}
    timing = _resolve_timing(cfg, "tier1", "T4")
    max_retries = str(tier1.get("max_retries", (cfg.get("rate", {}) or {}).get("nmap_max_retries", 2)))
    top_ports = str(tier1.get("top_ports", 1000))
    scripts = tier1.get("scripts") or ["http-waf-detect", "http-waf-fingerprint", "http-methods", "ssl-cert"]

    cmd = [
        cfg["tools"]["nmap"],
        "-Pn",
        _select_scan_type(cfg),
        "-sV",
        "-sC",
        "--top-ports", top_ports,
        "--open",
        f"-{timing}" if not timing.startswith("-") else timing,
        "--max-retries", max_retries,
        "-oX", str(xml_out),
        "-oN", str(txt_out),
        "--script", ",".join(scripts),
    ]
    script_args = _build_nse_script_args(cfg)
    if script_args:
        cmd.extend(["--script-args", script_args])
    cmd.append(target)
    return cmd


def _build_tier2_cmd(target: str, xml_out: Path, txt_out: Path, cfg: dict) -> list[str]:
    """Tier 2: opt-in full 65,535 TCP port inventory with polite timing."""
    nmap_cfg = cfg.get("nmap", {}) or {}
    tier1 = nmap_cfg.get("tier1", {}) or {}
    tier2 = nmap_cfg.get("tier2", {}) or {}
    timing = _resolve_timing(cfg, "tier2", "T2")
    scan_delay = str(tier2.get("scan_delay", "200ms"))
    max_retries = str(tier2.get("max_retries", 1))
    scripts = tier1.get("scripts") or ["http-waf-detect", "http-waf-fingerprint", "http-methods", "ssl-cert"]

    cmd = [
        cfg["tools"]["nmap"],
        "-Pn",
        _select_scan_type(cfg),
        "-sV",
        "-sC",
        "-p-",
        "--open",
        f"-{timing}" if not timing.startswith("-") else timing,
        "--scan-delay", scan_delay,
        "--max-retries", max_retries,
        "-oX", str(xml_out),
        "-oN", str(txt_out),
        "--script", ",".join(scripts),
    ]
    script_args = _build_nse_script_args(cfg)
    if script_args:
        cmd.extend(["--script-args", script_args])
    cmd.append(target)
    return cmd


# -----------------------------------------------------------------------------
# Target aggregation (Stage 1 + Stage 2 domains/subdomains + Stage 2 IPs)
# -----------------------------------------------------------------------------

def _collect_targets(
    run_dir: Path,
    live_scope_path: Path,
    scope_snap: Optional[ScopeSnapshot],
    runner: Runner,
) -> dict[str, Any]:
    """
    Combine & deduplicate domains/subdomains from Stage 1 (full_scope.txt)
    and Stage 2 (live_scope.json), plus unique IPs from Stage 2
    (live_scope.json + httpx/ip_addresses.json).
    Filters every target against scope.json and deny_cidrs.
    """
    raw_domains: list[str] = []
    raw_ips: list[str] = []
    ip_to_hosts: dict[str, list[str]] = {}
    host_to_ip: dict[str, str] = {}

    # 1. Stage 1 full_scope.txt
    full_scope_path = run_dir / ARTIFACTS["full_scope"]
    if full_scope_path.exists():
        for line in full_scope_path.read_text(encoding="utf-8", errors="replace").splitlines():
            h = normalize_domain(line)
            if h and not line.strip().startswith("#"):
                raw_domains.append(h)

    # 2. Stage 2 live_scope.json
    if live_scope_path.exists():
        live_hosts = json.loads(live_scope_path.read_text(encoding="utf-8"))
        for lh in live_hosts if isinstance(live_hosts, list) else []:
            hostname = normalize_domain(str(lh.get("host") or url_host(lh.get("url", "")) or ""))
            ip = str(lh.get("host_ip") or lh.get("ip") or "").strip()
            if hostname and not is_ip(hostname):
                raw_domains.append(hostname)
            if ip and is_ip(ip):
                raw_ips.append(ip)
                if hostname:
                    ip_to_hosts.setdefault(ip, [])
                    if hostname not in ip_to_hosts[ip]:
                        ip_to_hosts[ip].append(hostname)
                    host_to_ip[hostname] = ip

    # 3. Stage 2 httpx/ip_addresses.json (if present)
    ip_inv_path = run_dir / "httpx" / "ip_addresses.json"
    if ip_inv_path.exists():
        try:
            inv = json.loads(ip_inv_path.read_text(encoding="utf-8"))
            for item in inv.get("ip_addresses") or []:
                ip = str(item.get("ip") or "").strip()
                if ip and is_ip(ip):
                    raw_ips.append(ip)
                    for d in item.get("domains") or []:
                        dn = normalize_domain(str(d))
                        if dn:
                            ip_to_hosts.setdefault(ip, [])
                            if dn not in ip_to_hosts[ip]:
                                ip_to_hosts[ip].append(dn)
                            host_to_ip.setdefault(dn, ip)
        except (OSError, json.JSONDecodeError):
            pass

    # Dedupe & filter domains against scope.json + deny_cidrs
    domains: list[str] = []
    seen_domains: set[str] = set()
    blocked: list[dict[str, str]] = []

    for d in raw_domains:
        if d in seen_domains:
            continue
        seen_domains.add(d)
        ok_scope, scope_reason = _is_domain_allowed(d, scope_snap)
        if not ok_scope:
            blocked.append({"target": d, "type": "domain", "reason": scope_reason})
            runner.log_event("nmap", d, "denied", reason=scope_reason)
            continue
        safe, guard_reason = runner.guard_host(d)
        if not safe:
            blocked.append({"target": d, "type": "domain", "reason": guard_reason})
            runner.log_event("nmap", d, "denied", reason=guard_reason)
            continue
        domains.append(d)

    # Dedupe & filter IPs against deny_cidrs + linked in-scope domains
    ips: list[str] = []
    seen_ips: set[str] = set()
    for ip in raw_ips:
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        ok_ip, ip_reason = _is_ip_allowed(ip, ip_to_hosts.get(ip, []), scope_snap, runner)
        if not ok_ip:
            blocked.append({"target": ip, "type": "ip", "reason": ip_reason})
            runner.log_event("nmap", ip, "denied", reason=ip_reason)
            continue
        ips.append(ip)

    domains.sort()
    ips.sort()
    return {
        "domains": domains,
        "ips": ips,
        "ip_to_hosts": ip_to_hosts,
        "host_to_ip": host_to_ip,
        "blocked": blocked,
    }


# -----------------------------------------------------------------------------
# Per-target Telegram notification
# -----------------------------------------------------------------------------

def format_nmap_target_telegram(
    *,
    program_name: str,
    target: str,
    target_type: str,
    nmap_res: NmapResult,
    tier_label: str,
    duration_s: float,
    index: int,
    total: int,
) -> str:
    esc = notifier.escape_html
    open_ports = nmap_res.open_ports

    lines = [
        f"⚔️ <b>RAGNAROK // NMAP [{index}/{total}]</b>",
        f"<b>{esc(program_name)}</b>",
        f"<code>{esc(target)}</code> <i>({target_type} • {tier_label} • {duration_s:.1f}s)</i>",
        "",
        f"<b>Open Ports ({len(open_ports)}):</b>",
    ]
    if open_ports:
        for p in open_ports[:30]:
            svc_parts = [p.service or "unknown"]
            if p.product:
                svc_parts.append(p.product)
            if p.version:
                svc_parts.append(p.version)
            lines.append(f"  • <code>{p.port}/{p.protocol}</code>  {esc(' '.join(svc_parts))}")
        if len(open_ports) > 30:
            lines.append(
                f"  <i>... +{len(open_ports) - 30} more in nmap/{esc(_safe_target_filename(target))}_results.txt</i>"
            )
    else:
        lines.append("  • <i>No open ports detected</i>")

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
    full_scan_hosts: Optional[list[str]] = None,
) -> Path:
    """
    Run Stage 3. Returns path to nmap_result.json (provenance).

    Combines & deduplicates in-scope domains/subdomains from Stage 1 + Stage 2
    plus resolved IPs from Stage 2, scans each target sequentially, writes
    per-target <target>_results.txt + <target>.json + <target>.xml under
    <run_dir>/nmap/, and sends a Telegram update after each completed target.
    """
    t0 = time.time()
    run_dir = Path(run_dir)
    live_scope_path = Path(live_scope_path)
    result_path = run_dir / "nmap_result.json"
    nmap_dir = run_dir / ARTIFACTS["nmap_dir"]
    nmap_dir.mkdir(parents=True, exist_ok=True)

    if not live_scope_path.exists() and not (run_dir / ARTIFACTS["full_scope"]).exists():
        raise FileNotFoundError(
            f"Neither {live_scope_path} nor full_scope.txt exists — run Stage 1/2 first."
        )

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )

    # --- 1. Combine & deduplicate targets from Stage 1 + Stage 2 -----------
    collected = _collect_targets(run_dir, live_scope_path, scope_snap, runner)
    domains: list[str] = collected["domains"]
    ips: list[str] = collected["ips"]
    ip_to_hosts: dict[str, list[str]] = collected["ip_to_hosts"]
    host_to_ip: dict[str, str] = collected["host_to_ip"]
    blocked: list[dict[str, str]] = collected["blocked"]

    _write_text_atomic(
        nmap_dir / "targets_domains.txt",
        "\n".join(domains) + ("\n" if domains else ""),
    )
    _write_text_atomic(
        nmap_dir / "targets_ips.txt",
        "\n".join(ips) + ("\n" if ips else ""),
    )
    _write_json_atomic(
        nmap_dir / "targets_combined.json",
        {
            "domains": domains,
            "ips": ips,
            "ip_to_hosts": ip_to_hosts,
            "host_to_ip": host_to_ip,
            "blocked": blocked,
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    # Build ordered sequential scan queue: domains/subdomains first, then unique IPs
    scan_queue: list[tuple[str, str]] = [
        *((d, "domain") for d in domains),
        *((ip, "ip") for ip in ips),
    ]

    if not scan_queue:
        _write_json_atomic(
            result_path,
            {
                "total_targets": 0,
                "scanned": 0,
                "blocked": blocked,
                "reason": "no eligible targets after scope/deny_cidrs filtering",
                "generated_at": time.time(),
            },
        )
        runner.log_event("nmap", "all", "complete", scanned=0, blocked=len(blocked))
        return result_path

    # --- 2. Determine Tier 2 opt-in targets --------------------------------
    tier2_cfg = (cfg.get("nmap", {}) or {}).get("tier2", {}) or {}
    tier2_enabled = bool(tier2_cfg.get("enabled", False))
    if full_scan_hosts is None:
        full_scan_hosts = tier2_cfg.get("hosts", []) or []
    tier2_set = {str(h).strip().lower() for h in (full_scan_hosts or [])}
    for h in list(tier2_set):
        if h in host_to_ip:
            tier2_set.add(host_to_ip[h])

    # --- 3. Sequential scan loop (one target at a time + Telegram ping) ----
    scanned: list[dict[str, Any]] = []
    cache_hits: list[str] = []
    errors: list[dict[str, str]] = []
    timeout_per_host = int((cfg.get("timeouts", {}) or {}).get("nmap", 1800))
    tg_enabled = notifier.is_configured(cfg)

    for idx, (target, target_type) in enumerate(scan_queue, start=1):
        safe_name = _safe_target_filename(target)
        out_json = nmap_path(run_dir, safe_name)
        xml_path = nmap_dir / f"{safe_name}.xml"
        txt_path = nmap_dir / f"{safe_name}_results.txt"

        # Idempotent per-target skip
        if out_json.exists() and txt_path.exists() and not force:
            cache_hits.append(target)
            runner.log_event("nmap", target, "skip", reason="cached")
            continue

        # Defense-in-depth safety check right before execution
        if target_type == "ip":
            safe, reason = _is_ip_allowed(target, ip_to_hosts.get(target, []), scope_snap, runner)
        else:
            safe, reason = runner.guard_host(target)
        if not safe:
            errors.append({"target": target, "error": f"denied:{reason}"})
            runner.log_event("nmap", target, "denied", reason=reason)
            continue

        use_tier2 = tier2_enabled and (target in tier2_set)
        if use_tier2:
            cmd = _build_tier2_cmd(target, xml_path, txt_path, cfg)
            tier_label = "tier2"
        else:
            cmd = _build_tier1_cmd(target, xml_path, txt_path, cfg)
            tier_label = "tier1"

        t_item = time.time()
        # For IP targets already verified via _is_ip_allowed above, pass safe_check=False
        # so Runner.guard_host doesn't reject an IP literal against hostname-only in_scope_hosts.
        res = runner.run(
            "nmap",
            target,
            cmd,
            timeout=timeout_per_host,
            safe_check=(target_type != "ip"),
        )
        item_dur = round(time.time() - t_item, 2)

        if not res.ok and not xml_path.exists():
            errors.append({"target": target, "error": res.error or f"exit {res.returncode}"})
            continue

        resolved_ip = target if target_type == "ip" else host_to_ip.get(target, "")
        nmap_res = _xml_to_nmap_result(xml_path, target, resolved_ip)
        if nmap_res is None:
            errors.append({"target": target, "error": "xml parse failed"})
            continue

        nmap_res_dict = nmap_res.model_dump()
        nmap_res_dict["target_type"] = target_type
        nmap_res_dict["hosts_on_ip"] = ip_to_hosts.get(resolved_ip, [target] if target_type == "domain" else [])
        nmap_res_dict["scan_tier"] = tier_label
        nmap_res_dict["results_txt_path"] = str(txt_path)
        _write_json_atomic(out_json, nmap_res_dict)

        open_count = len(nmap_res.open_ports)
        scanned.append({
            "target": target,
            "target_type": target_type,
            "ip": resolved_ip,
            "tier": tier_label,
            "open_ports": open_count,
            "total_ports_recorded": len(nmap_res.ports),
            "results_txt": str(txt_path),
            "results_json": str(out_json),
            "duration_seconds": item_dur,
        })
        runner.log_event(
            "nmap", target, "complete",
            target_type=target_type,
            tier=tier_label,
            open_ports=open_count,
            duration=item_dur,
        )

        # Send per-target Telegram notification immediately upon completion
        if tg_enabled:
            msg = format_nmap_target_telegram(
                program_name=program_name,
                target=target,
                target_type=target_type,
                nmap_res=nmap_res,
                tier_label=tier_label,
                duration_s=item_dur,
                index=idx,
                total=len(scan_queue),
            )
            notifier.send_telegram(cfg, msg, parse_mode="HTML", runner=runner, stage="nmap")

    # --- 4. Write stage provenance -----------------------------------------
    duration_s = round(time.time() - t0, 2)
    _write_json_atomic(
        result_path,
        {
            "program_name": program_name,
            "domains_queued": len(domains),
            "ips_queued": len(ips),
            "total_targets": len(scan_queue),
            "scanned": len(scanned),
            "cache_hits": len(cache_hits),
            "blocked": blocked,
            "errors": errors,
            "tier2_enabled": tier2_enabled,
            "scans": scanned,
            "duration_seconds": duration_s,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    runner.log_event(
        "nmap", "all", "complete",
        targets=len(scan_queue),
        scanned=len(scanned),
        cached=len(cache_hits),
        blocked=len(blocked),
        errors=len(errors),
        duration=duration_s,
    )

    return result_path
