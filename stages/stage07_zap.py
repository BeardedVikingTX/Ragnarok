"""
Ragnarok — stages/stage07_zap.py
Valhalla Security Labs

Stage 7: OWASP ZAP Automation Framework scanning & alert triage.

Input :  live_scope.json            (from Stage 2 — live hosts & metadata)
         full_scope.txt             (from Stage 1 — reconciled against Stage 2)
         httpx/dud_output.json      (optional — dead Stage 1 hosts skipped)
         ffuf/<host>.json           (optional, from Stage 4 — URL context)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  zap/<domain>.json          (ZapResult — canonical contract)
         zap/<domain>_results.json  (structured triage: High/Med vs Low/Info)
         zap/<domain>_results.txt   (human-readable alert summary)
         zap/<domain>_raw.json      (raw ZAP traditional-json report)
         zap/plans/<domain>_plan.yaml (generated Automation Framework plan)
         zap/sessions/<domain>/     (per-host ZAP session directory)
         zap_result.json            (stage provenance / audit trail)

Tools:   zaproxy / zap.sh (-cmd -autorun <plan.yaml> -dir <session_dir>)

Execution order (strictly sequential, domain-by-domain):
  For each target domain/subdomain:
    1. Compare against scope.json (out_of_scope_hosts / in_scope_hosts) and
       Runner.guard_host() (deny_cidrs) — skip immediately if out-of-scope.
    2. Build a scope-locked ZAP Automation Framework YAML plan (including
       logout + out-of-scope excludePaths, profile-scaled activeScan pacing,
       and optional pre-verified authentication).
    3. Run ZAP headless (-cmd -autorun) into a per-host session directory.
    4. Parse ZAP's traditional-json report (supporting both modern
       `instances[]` and flat alert layouts), deduplicate, filter out-of-scope
       alerts, and triage into High/Medium actionable alerts vs Low/Info.
    5. Atomically write zap/<domain>.json, zap/<domain>_results.json, and
       zap/<domain>_results.txt.
    6. Send a per-domain Telegram overview dispatch before advancing to the
       next domain.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from lib import ai
from lib import notifier
from lib import webcheck
from lib.normalize import normalize_domain, normalize_url, url_host
from lib.runner import Runner
from lib.schema import (
    ARTIFACTS,
    ScopeSnapshot,
    ZapAlert,
    ZapResult,
    ffuf_path,
    scope_policy_path,
    zap_path,
)

_WEBCHECK_RISK = {"high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}


def _fallback_alerts(base_url: str, cfg: dict) -> list[ZapAlert]:
    """Map the read-only built-in webcheck probe into ZapAlert objects, used
    when ZAP is missing/errored/empty so the stage still reports real signal."""
    out: list[ZapAlert] = []
    for item in webcheck.probe(base_url, cfg):
        out.append(ZapAlert(
            plugin_id=None,
            alert=item["title"],
            name=item["title"],
            risk=_WEBCHECK_RISK.get(item["severity"], "Informational"),
            confidence="Medium",
            url=item.get("url"),
            method=item.get("method", "GET"),
            param=None,
            attack=None,
            evidence=item.get("evidence"),
            description=item.get("evidence"),
            solution=None,
            reference=None,
            cwe_id=None,
            wasc_id=None,
            source=item["source"],
        ))
    return out


def _ai_triage_host(
    cfg: dict, runner: Runner, *, program_name: str, host: str,
    triage: dict[str, Any], run_dir: Path,
) -> str:
    """One cheap, ledger-gated AI brief over this host's actionable ZAP alerts."""
    if not ai.triage_enabled(cfg):
        return ""
    facts = {
        "host": host,
        "risk_counts": triage.get("risk_counts"),
        "actionable": [
            {"risk": a.get("risk"), "name": a.get("name"), "url": a.get("url"), "param": a.get("param")}
            for a in triage.get("actionable_alerts", [])[:20]
        ],
        "cwe_ids": triage.get("cwe_ids", []),
    }
    try:
        res = ai.triage_asset(
            cfg, runner, program_name=program_name, stage="zap",
            tool="zap", asset=host, facts=facts, run_dir=run_dir,
        )
    except Exception:  # noqa: BLE001
        return ""
    return (res or {}).get("one_line", "") if res else ""


_RISK_ORDER = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "informational": 3,
    "unknown": 4,
}


# -----------------------------------------------------------------------------
# Atomic file & safe naming helpers
# -----------------------------------------------------------------------------

def _safe_token(text: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]+", "_", (text or "").strip().lower()).strip("._")
    return cleaned or fallback


def _write_text_atomic(path: Path, content: str, mode: Optional[int] = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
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
# Stage 1 + Stage 2 Target Reconciliation
# -----------------------------------------------------------------------------

def _load_stage1_hosts(run_dir: Path) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()

    full_scope = run_dir / ARTIFACTS["full_scope"]
    if full_scope.exists():
        for line in full_scope.read_text(encoding="utf-8", errors="replace").splitlines():
            h = normalize_domain(line.strip())
            if h and not h.startswith("#") and h not in seen:
                seen.add(h)
                hosts.append(h)

    domains_json = run_dir / ARTIFACTS["domains_input"]
    if domains_json.exists():
        try:
            data = json.loads(domains_json.read_text(encoding="utf-8", errors="replace"))
            for item in data.get("in_scope_domains") or data.get("domains") or []:
                s = str(item).strip()
                if s.startswith("*."):
                    s = s[2:]
                h = normalize_domain(s)
                if h and h not in seen:
                    seen.add(h)
                    hosts.append(h)
        except (OSError, json.JSONDecodeError):
            pass

    return hosts


def _load_stage2_dead_hosts(run_dir: Path) -> set[str]:
    dead: set[str] = set()
    dud_path = run_dir / "httpx" / "dud_output.json"
    if not dud_path.exists():
        return dead
    try:
        data = json.loads(dud_path.read_text(encoding="utf-8", errors="replace"))
        records = data.get("dead_hosts", data) if isinstance(data, dict) else data
        if isinstance(records, list):
            for rec in records:
                if isinstance(rec, dict):
                    h = normalize_domain(str(rec.get("host") or rec.get("input") or ""))
                else:
                    h = normalize_domain(str(rec))
                if h:
                    dead.add(h)
    except (OSError, json.JSONDecodeError):
        pass
    return dead


def _load_ffuf_context_count(run_dir: Path, host: str) -> int:
    p = ffuf_path(run_dir, host)
    if not p.exists():
        return 0
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return len(data.get("all_urls") or [])
    except (OSError, json.JSONDecodeError):
        return 0


def _collect_targets(
    live_scope_path: Path,
    run_dir: Path,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    live_hosts: list[dict[str, Any]] = []
    if live_scope_path.exists():
        try:
            loaded = json.loads(live_scope_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                live_hosts = loaded
        except (OSError, json.JSONDecodeError):
            live_hosts = []

    if not live_hosts:
        httpx_out = run_dir / "httpx" / "output.json"
        if httpx_out.exists():
            try:
                loaded = json.loads(httpx_out.read_text(encoding="utf-8"))
                live_hosts = loaded.get("live_hosts", []) if isinstance(loaded, dict) else []
            except (OSError, json.JSONDecodeError):
                live_hosts = []

    stage1_hosts = _load_stage1_hosts(run_dir)
    dead_hosts = _load_stage2_dead_hosts(run_dir)

    targets: list[dict[str, Any]] = []
    seen_hosts: set[str] = set()

    for lh in live_hosts:
        if not isinstance(lh, dict):
            continue
        raw_url = lh.get("url")
        if not raw_url:
            continue
        base_url = normalize_url(str(raw_url))
        host = normalize_domain(str(lh.get("host") or url_host(base_url) or ""))
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        targets.append({
            "host": host,
            "base_url": base_url,
            "source": "stage02_httpx",
            "status_code": lh.get("status_code"),
            "webserver": lh.get("webserver"),
        })

    stage1_added = 0
    dead_skipped = 0
    for h in stage1_hosts:
        if h in seen_hosts:
            continue
        if h in dead_hosts:
            dead_skipped += 1
            continue
        seen_hosts.add(h)
        stage1_added += 1
        targets.append({
            "host": h,
            "base_url": f"https://{h}",
            "source": "stage01_scope",
            "status_code": None,
            "webserver": None,
        })

    stats = {
        "stage2_live_hosts": len(live_hosts),
        "stage1_hosts_total": len(stage1_hosts),
        "stage1_hosts_added": stage1_added,
        "stage2_dead_skipped": dead_skipped,
        "combined_candidates": len(targets),
    }
    return targets, stats


# -----------------------------------------------------------------------------
# Pre-scan account hook
# -----------------------------------------------------------------------------

def _ensure_account(host: str, base_url: str, cfg: dict, runner: Runner) -> dict[str, Any]:
    """
    Verify whether authenticated ZAP credentials are enabled & ready.
    Never performs automated account registration; requires pre-verified
    credentials in local values.yaml/config when auth is enabled.
    """
    auth_cfg = (cfg.get("zap", {}) or {}).get("authentication", {}) or {}
    if not auth_cfg.get("enabled", False):
        return {"ready": False, "enabled": False, "reason": "auth disabled in config"}

    if auth_cfg.get("credentials_verified", False) and auth_cfg.get("username"):
        return {"ready": True, "enabled": True, "reason": "credentials pre-verified in config"}

    runner.log_event(
        "zap", host, "auth_not_ready",
        reason="configure zap.authentication.credentials_verified: true with valid local credentials",
    )
    return {
        "ready": False,
        "enabled": True,
        "reason": "credentials not verified — running scan unauthenticated",
    }


# -----------------------------------------------------------------------------
# Automation Framework plan builder (scope-locked & profile-scaled)
# -----------------------------------------------------------------------------

def _profile_rate_multiplier(cfg: dict) -> float:
    prof = cfg.get("profile", {}) or {}
    active = prof.get("active", "balanced")
    return float((prof.get(active) or {}).get("rate_multiplier", 1.0))


def _build_automation_plan(
    *,
    host: str,
    base_url: str,
    report_dir: Path,
    report_filename: str,
    cfg: dict,
    scope_snap: Optional[ScopeSnapshot],
    auth_ready: bool,
) -> dict[str, Any]:
    """
    Build a scope-locked OWASP ZAP Automation Framework YAML plan for one host.
    """
    zap_cfg = cfg.get("zap", {}) or {}
    auth_cfg = zap_cfg.get("authentication", {}) or {}
    rate_cfg = cfg.get("rate", {}) or {}
    mult = _profile_rate_multiplier(cfg)
    active_profile = str((cfg.get("profile", {}) or {}).get("active", "balanced")).lower()

    escaped_base = re.escape(base_url.rstrip("/"))
    exclude_paths = [
        f"{escaped_base}/logout.*",
        f"{escaped_base}/signout.*",
        f"{escaped_base}/sign-out.*",
    ]

    # Inject out-of-scope host regexes so ZAP never follows links into OOS assets
    if scope_snap and scope_snap.out_of_scope_hosts:
        for rule in scope_snap.out_of_scope_hosts:
            base = _rule_base(rule)
            if base:
                exclude_paths.append(rf"https?://([^/]*\.)?{re.escape(base)}(:\d+)?/.*")

    context: dict[str, Any] = {
        "name": f"ragnarok_{_safe_token(host)}",
        "urls": [base_url],
        "includePaths": [f"{escaped_base}(/.*)?$"],
        "excludePaths": exclude_paths,
    }

    auth_method = str(auth_cfg.get("method", "form")).lower()
    if auth_ready and auth_cfg.get("enabled", False):
        if auth_method == "form":
            context["authentication"] = {
                "method": "form",
                "parameters": {
                    "loginPageUrl": auth_cfg.get("login_page_url", f"{base_url.rstrip('/')}/login"),
                    "loginRequestData": auth_cfg.get(
                        "login_request_data",
                        "username={%username%}&password={%password%}",
                    ),
                    "usernameParameter": auth_cfg.get("username_parameter", "username"),
                    "passwordParameter": auth_cfg.get("password_parameter", "password"),
                },
                "verification": {
                    "method": "response",
                    "loggedInRegex": auth_cfg.get("logged_in_regex", "Logout|Sign Out|Dashboard"),
                    "loggedOutRegex": auth_cfg.get("logged_out_regex", "Login|Sign In"),
                },
            }
            context["sessionManagement"] = {"method": "cookie"}
            context["users"] = [{
                "name": auth_cfg.get("username", "ragnarok_user"),
                "credentials": {
                    "username": auth_cfg.get("username", ""),
                    "password": auth_cfg.get("password", ""),
                },
            }]
        elif auth_method == "browser":
            context["authentication"] = {
                "method": "browser",
                "parameters": {
                    "loginPageUrl": auth_cfg.get("login_page_url", f"{base_url.rstrip('/')}/login"),
                },
            }
            context["users"] = [{
                "name": auth_cfg.get("username", "ragnarok_user"),
                "credentials": {
                    "username": auth_cfg.get("username", ""),
                    "password": auth_cfg.get("password", ""),
                },
            }]

    jobs: list[dict[str, Any]] = []

    # 1. Classic Spider
    spider_cfg = zap_cfg.get("spider", {}) or {}
    jobs.append({
        "type": "spider",
        "parameters": {
            "context": context["name"],
            "url": base_url,
            "maxDuration": int(spider_cfg.get("max_duration_minutes", 5)),
            "maxDepth": int(spider_cfg.get("max_depth", 5)),
            "maxChildren": int(spider_cfg.get("max_children", 0)),
            "acceptCookies": True,
            "requestWaitTime": 400 if active_profile == "stealth" else 200,
        },
    })

    # 2. Ajax Spider (for SPAs / JS-heavy apps)
    ajax_cfg = zap_cfg.get("ajax_spider", {}) or {}
    if ajax_cfg.get("enabled", True):
        jobs.append({
            "type": "spiderAjax",
            "parameters": {
                "context": context["name"],
                "url": base_url,
                "maxDuration": int(ajax_cfg.get("max_duration_minutes", 3)),
                "browserId": str(ajax_cfg.get("browser", "chrome-headless")),
            },
        })

    # 3. Passive Scan Wait
    passive_cfg = zap_cfg.get("passive_wait", {}) or {}
    jobs.append({
        "type": "passiveScan-wait",
        "parameters": {
            "maxDuration": int(passive_cfg.get("max_duration_minutes", 10)),
        },
    })

    # 4. Active Scan (profile-scaled threads & delay)
    active_cfg = zap_cfg.get("active_scan", {}) or {}
    if active_cfg.get("enabled", True):
        base_threads = int(rate_cfg.get("zap_threads_per_host", 2))
        eff_threads = max(1, int(round(base_threads * mult)))
        base_delay = int(rate_cfg.get("zap_delay_ms", 0))
        if base_delay > 0:
            eff_delay = max(0, int(round(base_delay / max(mult, 0.25))))
        elif active_profile == "stealth":
            eff_delay = 250
        else:
            eff_delay = 0

        jobs.append({
            "type": "activeScan",
            "parameters": {
                "context": context["name"],
                "policy": str(active_cfg.get("policy", "Default Policy")),
                "maxScanDurationInMins": int(active_cfg.get("max_duration_minutes", 30)),
                "maxRuleDurationInMins": int(active_cfg.get("max_rule_duration_minutes", 5)),
                "threadPerHost": eff_threads,
                "delayInMs": eff_delay,
            },
        })

    # 5. Report (traditional-json) written to reportDir / reportFile
    jobs.append({
        "type": "report",
        "parameters": {
            "template": "traditional-json",
            "reportDir": str(report_dir),
            "reportFile": report_filename,
            "reportTitle": f"Ragnarok ZAP Report — {host}",
        },
    })

    return {
        "env": {
            "contexts": [context],
            "parameters": {
                "failOnError": False,
                "failOnWarning": False,
                "progressToStdout": True,
            },
        },
        "jobs": jobs,
    }


# -----------------------------------------------------------------------------
# ZAP JSON report parsing & alert triage
# -----------------------------------------------------------------------------

def _to_int_or_none(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        n = int(val)
        return n if n >= 0 else None
    except (TypeError, ValueError):
        return None


def _normalize_risk(raw_risk: str) -> str:
    r = (raw_risk or "").strip()
    if " (" in r:
        r = r.split(" (", 1)[0].strip()
    low = r.lower()
    if low == "high":
        return "High"
    if low == "medium":
        return "Medium"
    if low == "low":
        return "Low"
    if low in ("informational", "info"):
        return "Informational"
    return r or "Unknown"


def _parse_zap_json(
    json_path: Path,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[ZapAlert], int]:
    """
    Parse ZAP's traditional-json report into deduplicated, scope-verified
    ZapAlert objects. Handles both modern `instances[]` and flat alert layouts.
    Returns (alerts, oos_alerts_dropped).
    """
    if not json_path.exists():
        return [], 0

    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return [], 0

    sites = data.get("site") or []
    if not isinstance(sites, list):
        return [], 0

    alerts: list[ZapAlert] = []
    seen_keys: set[tuple[str, str, str, str, str]] = set()
    oos_dropped = 0

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or "")
        for a in site.get("alerts") or []:
            if not isinstance(a, dict):
                continue

            plugin_id = str(a.get("pluginid")) if a.get("pluginid") is not None else None
            alert_title = a.get("alert") or a.get("name")
            name = a.get("name") or a.get("alert")
            risk = _normalize_risk(str(a.get("riskdesc") or a.get("risk") or ""))
            confidence = a.get("confidence")
            cwe = _to_int_or_none(a.get("cweid"))
            wasc = _to_int_or_none(a.get("wascid"))

            instances = a.get("instances")
            if isinstance(instances, list) and instances:
                inst_rows = instances
            else:
                inst_rows = [{
                    "uri": a.get("url") or site_name,
                    "method": a.get("method"),
                    "param": a.get("param"),
                    "attack": a.get("attack"),
                    "evidence": a.get("evidence"),
                }]

            for inst in inst_rows:
                if not isinstance(inst, dict):
                    continue
                url = str(inst.get("uri") or inst.get("url") or a.get("url") or site_name or "")
                u_host = normalize_domain(url_host(url))
                if u_host and not _is_host_allowed(u_host, scope_snap)[0]:
                    oos_dropped += 1
                    continue

                method = inst.get("method") or a.get("method")
                param = inst.get("param") or a.get("param")
                attack = inst.get("attack") or a.get("attack")
                evidence = inst.get("evidence") or a.get("evidence")

                dedupe_key = (plugin_id or "", str(name or ""), risk, url, str(param or ""))
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)

                alerts.append(
                    ZapAlert(
                        plugin_id=plugin_id,
                        alert=alert_title,
                        name=name,
                        risk=risk,
                        confidence=confidence,
                        url=url or None,
                        method=method,
                        param=param,
                        attack=attack,
                        evidence=evidence,
                        description=a.get("desc") or a.get("description"),
                        solution=a.get("solution"),
                        reference=a.get("reference"),
                        cwe_id=cwe,
                        wasc_id=wasc,
                    )
                )

    alerts.sort(
        key=lambda al: (
            _RISK_ORDER.get(str(al.risk or "unknown").lower(), 9),
            str(al.name or ""),
            str(al.url or ""),
        )
    )
    return alerts, oos_dropped


def _summarize_triage(alerts: list[ZapAlert]) -> dict[str, Any]:
    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0, "Unknown": 0}
    actionable: list[dict[str, Any]] = []
    low_and_info: list[dict[str, Any]] = []
    cwe_ids: set[str] = set()

    for al in alerts:
        d = al.model_dump()
        risk = str(d.get("risk") or "Unknown")
        if risk not in counts:
            risk = "Unknown"
        counts[risk] += 1
        if d.get("cwe_id") is not None:
            cwe_ids.add(f"CWE-{d['cwe_id']}")
        if risk in ("High", "Medium"):
            actionable.append(d)
        else:
            low_and_info.append(d)

    # Unique alert titles for compact executive overview
    unique_actionable_names: list[str] = []
    seen_names: set[str] = set()
    for item in actionable:
        n = f"[{item['risk'].upper()}] {item.get('name') or item.get('alert') or 'Alert'}"
        if n not in seen_names:
            seen_names.add(n)
            unique_actionable_names.append(n)

    return {
        "risk_counts": counts,
        "actionable_alerts": actionable,
        "low_and_info_alerts": low_and_info,
        "unique_actionable_summary": unique_actionable_names,
        "cwe_ids": sorted(cwe_ids),
    }


# -----------------------------------------------------------------------------
# Human-readable text report + Per-Domain Telegram Dispatch
# -----------------------------------------------------------------------------

def _format_text_report(
    *,
    program_name: str,
    target: dict[str, Any],
    triage: dict[str, Any],
    auth_status: dict[str, Any],
    zap_ok: bool,
    duration_s: float,
    ffuf_urls: int,
) -> str:
    c = triage["risk_counts"]
    lines = [
        "========================================================================",
        f"RAGNAROK // STAGE 7 OWASP ZAP REPORT — {target['host']}",
        "========================================================================",
        f"Program        : {program_name}",
        f"Base URL       : {target['base_url']}",
        f"Auth Mode      : {'Authenticated' if auth_status.get('ready') else 'Unauthenticated'} ({auth_status.get('reason')})",
        f"Stage 4 URLs   : {ffuf_urls}",
        f"ZAP Status     : {'OK' if zap_ok else 'PARTIAL/ERROR'} ({duration_s:.1f}s)",
        f"Captured       : {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        "",
        f"RISK SUMMARY   : HIGH={c['High']} | MEDIUM={c['Medium']} | LOW={c['Low']} | INFO={c['Informational']}",
    ]
    if triage["cwe_ids"]:
        lines.append(f"CWEs DETECTED  : {', '.join(triage['cwe_ids'])}")

    lines.extend(["", "--- ACTIONABLE ALERTS (HIGH / MEDIUM) ---"])
    if triage["actionable_alerts"]:
        for idx, item in enumerate(triage["actionable_alerts"], start=1):
            risk = str(item.get("risk") or "Medium").upper()
            name = item.get("name") or item.get("alert") or "Alert"
            method = item.get("method") or "GET"
            url = item.get("url") or target["base_url"]
            param = f" (param={item['param']})" if item.get("param") else ""
            cwe = f" [CWE-{item['cwe_id']}]" if item.get("cwe_id") is not None else ""
            lines.append(f"[{idx}] [{risk}]{cwe} {name}")
            lines.append(f"    {method} {url}{param}")
            if item.get("evidence"):
                lines.append(f"    Evidence: {str(item['evidence'])[:160]}")
    else:
        lines.append("  None detected.")

    lines.extend(["", "--- LOW & INFORMATIONAL ALERTS ---"])
    if triage["low_and_info_alerts"]:
        for idx, item in enumerate(triage["low_and_info_alerts"], start=1):
            risk = str(item.get("risk") or "Informational").upper()
            name = item.get("name") or item.get("alert") or "Alert"
            url = item.get("url") or ""
            lines.append(f"[{idx}] [{risk}] {name} -> {url}")
    else:
        lines.append("  None.")

    lines.append("")
    return "\n".join(lines)


def format_zap_domain_telegram(
    *,
    program_name: str,
    target: dict[str, Any],
    triage: dict[str, Any],
    auth_ready: bool,
    zap_ok: bool,
    duration_s: float,
    index: int,
    total: int,
    ai_summary: str = "",
    fallback_used: bool = False,
) -> str:
    esc = notifier.escape_html
    c = triage["risk_counts"]
    actionable = triage["actionable_alerts"]
    total_alerts = sum(c.values())
    scan_badge = ("OK" if zap_ok else "PARTIAL") + (" • failsafe" if fallback_used else "")
    auth_badge = "Auth" if auth_ready else "Unauth"

    lines = [
        f"⚡ <b>RAGNAROK // OWASP ZAP AUDIT [{index}/{total}]</b>",
        f"🎯 <b>Target:</b> <code>{esc(program_name)}</code>",
        f"🌐 <b>Domain:</b> <code>{esc(target['host'])}</code>  <i>({duration_s:.1f}s • {scan_badge} • {auth_badge})</i>",
        f"📊 <b>Total Alerts:</b> <b>{total_alerts}</b>",
        "",
        "<b>ᚠ RISK OVERVIEW</b>",
        f"  🔴 <b>HIGH:</b> <b>{c['High']}</b> • 🟠 <b>MED:</b> <b>{c['Medium']}</b>",
        f"  🔵 <b>LOW:</b> <b>{c['Low']}</b> • ⚪ <b>INFO:</b> <b>{c['Informational']}</b>",
    ]

    if triage["cwe_ids"]:
        cwe_preview = ", ".join(triage["cwe_ids"][:6])
        lines.append(f"  🧬 <b>CWEs:</b> <code>{esc(cwe_preview)}</code>")

    if actionable:
        lines.append("")
        lines.append("<b>⚡ TOP ACTIONABLE ALERTS</b>")
        for item in actionable[:6]:
            risk = str(item.get("risk") or "Medium").upper()
            name = str(item.get("name") or item.get("alert") or "Alert")[:60]
            url = str(item.get("url") or "")[:60]
            param = f" (param: <code>{esc(item['param'])}</code>)" if item.get("param") else ""
            lines.append(f"  • <b>[{risk}]</b> {esc(name)}{param}\n    <code>{esc(url)}</code>")
        if len(actionable) > 6:
            lines.append(f"  <i>… +{len(actionable) - 6} more in zap/{esc(_safe_token(target['host']))}_results.json</i>")
    else:
        lines.append("  ✅ <i>No high/medium ZAP alerts detected.</i>")

    if ai_summary:
        lines.append("")
        lines.append(f"🧠 <b>AI:</b> <i>{esc(ai_summary[:300])}</i>")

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
    Run Stage 7 (OWASP ZAP) sequentially domain-by-domain.
    Returns path to zap_result.json (stage provenance).
    """
    t_stage_start = time.time()
    run_dir = Path(run_dir)
    live_scope_path = Path(live_scope_path)
    result_path = run_dir / "zap_result.json"

    zap_dir = run_dir / ARTIFACTS["zap_dir"]
    zap_dir.mkdir(parents=True, exist_ok=True)
    plans_dir = zap_dir / "plans"
    plans_dir.mkdir(parents=True, exist_ok=True)
    sessions_dir = zap_dir / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Reconcile Stage 2 + Stage 1 targets -----------------------------
    if not live_scope_path.exists() and not (run_dir / ARTIFACTS["full_scope"]).exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} and full_scope.txt is missing — "
            f"run Stage 1 (scope) and Stage 2 (httpx) first"
        )

    candidates, recon_stats = _collect_targets(live_scope_path, run_dir)
    if not candidates:
        _write_json_atomic(result_path, {"hosts": 0, "reason": "empty target list", "reconciliation": recon_stats})
        runner.log_event("zap", "all", "complete", hosts=0, reason="empty target list")
        return result_path

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )

    timeout_per_host = int((cfg.get("timeouts", {}) or {}).get("zap", 3600))
    zap_bin = (cfg.get("tools", {}) or {}).get("zaproxy", "zaproxy")
    tg_enabled = notifier.is_configured(cfg)

    # --- 2. Pre-filter against scope.json + deny_cidrs ----------------------
    eligible: list[dict[str, Any]] = []
    blocked: list[dict[str, str]] = []

    for target in candidates:
        host = target["host"]
        ok_scope, scope_reason = _is_host_allowed(host, scope_snap)
        if not ok_scope:
            blocked.append({"host": host, "reason": scope_reason})
            runner.log_event("zap", host, "denied", reason=scope_reason)
            continue

        safe, guard_reason = runner.guard_host(host)
        if not safe:
            blocked.append({"host": host, "reason": guard_reason})
            runner.log_event("zap", host, "denied", reason=guard_reason)
            continue

        eligible.append(target)

    # --- 3. Sequential per-domain ZAP scan -> triage -> save -> notify ------
    processed: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    totals_by_risk = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0, "Unknown": 0}
    total_actionable = 0

    for idx, target in enumerate(eligible, start=1):
        t_host = time.time()
        host = target["host"]
        base_url = target["base_url"]
        safe_host = _safe_token(host)

        out_contract_path = zap_path(run_dir, host)
        results_json_path = zap_dir / f"{safe_host}_results.json"
        results_txt_path = zap_dir / f"{safe_host}_results.txt"
        raw_report_filename = f"{safe_host}_raw.json"
        raw_report_path = zap_dir / raw_report_filename
        plan_path = plans_dir / f"{safe_host}_plan.yaml"
        session_dir = sessions_dir / safe_host

        # Idempotent skip per host
        if out_contract_path.exists() and results_json_path.exists() and not force:
            runner.log_event("zap", host, "skip", reason="cached")
            continue

        session_dir.mkdir(parents=True, exist_ok=True)
        auth_status = _ensure_account(host, base_url, cfg, runner)
        auth_ready = bool(auth_status.get("ready", False))

        # Build & atomically write Automation Framework YAML plan
        plan = _build_automation_plan(
            host=host,
            base_url=base_url,
            report_dir=zap_dir,
            report_filename=raw_report_filename,
            cfg=cfg,
            scope_snap=scope_snap,
            auth_ready=auth_ready,
        )

        try:
            import yaml
            plan_yaml = yaml.safe_dump(plan, sort_keys=False, default_flow_style=False)
        except ImportError:
            errors.append({"host": host, "error": "PyYAML not installed"})
            runner.log_event("zap", host, "error", error="PyYAML not installed")
            continue

        # Restrict permissions to 0600 when plan embeds authenticated credentials
        _write_text_atomic(plan_path, plan_yaml, mode=0o600 if auth_ready else None)

        # Run ZAP headless
        cmd = [
            zap_bin,
            "-cmd",
            "-autorun", str(plan_path),
            "-dir", str(session_dir),
        ]
        res = runner.run("zap", host, cmd, timeout=timeout_per_host)
        if not res.ok and res.error:
            errors.append({"host": host, "error": str(res.error)})

        # Parse & triage ZAP report
        alerts, oos_alerts_dropped = _parse_zap_json(raw_report_path, scope_snap)

        # Fail-safe: ZAP missing/errored/empty -> built-in read-only probe
        fallback_used = False
        zap_available = webcheck.tool_available(cfg, "zaproxy")
        if not alerts or not zap_available or not res.ok:
            fb = _fallback_alerts(base_url, cfg)
            if fb:
                fallback_used = True
                alerts.extend(fb)
                runner.log_event(
                    "zap", host, "fallback",
                    reason=("zap unavailable" if not zap_available else "zap empty/errored"),
                    builtin_alerts=len(fb),
                )

        triage = _summarize_triage(alerts)
        ai_summary = _ai_triage_host(cfg, runner, program_name=program_name, host=host, triage=triage, run_dir=run_dir)
        ffuf_urls = _load_ffuf_context_count(run_dir, host)
        host_dur = round(time.time() - t_host, 2)

        for risk_key, count in triage["risk_counts"].items():
            if risk_key in totals_by_risk:
                totals_by_risk[risk_key] += count
        actionable_count = len(triage["actionable_alerts"])
        total_actionable += actionable_count

        # Write canonical ZapResult: zap/<domain>.json
        contract_model = ZapResult(
            host=host,
            base_url=base_url,
            alerts=alerts,
            scan_duration_seconds=res.duration if res.duration is not None else host_dur,
            raw_report_path=str(raw_report_path) if raw_report_path.exists() else None,
            risk_counts=triage["risk_counts"],
            actionable_alerts_count=actionable_count,
            cwe_ids=triage["cwe_ids"],
            auth_ready=auth_ready,
        )
        _write_json_atomic(out_contract_path, contract_model.model_dump())

        # Write detailed triage JSON: zap/<domain>_results.json
        detailed_payload = {
            "program_name": program_name,
            "host": host,
            "base_url": base_url,
            "source": target["source"],
            "auth_status": auth_status,
            "stage4_urls_known": ffuf_urls,
            "zap_ok": res.ok,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "duration_seconds": host_dur,
            "oos_alerts_dropped": oos_alerts_dropped,
            "risk_counts": triage["risk_counts"],
            "cwe_ids": triage["cwe_ids"],
            "unique_actionable_summary": triage["unique_actionable_summary"],
            "actionable_alerts": triage["actionable_alerts"],
            "low_and_info_alerts": triage["low_and_info_alerts"],
            "plan_path": str(plan_path),
            "raw_report_path": str(raw_report_path) if raw_report_path.exists() else None,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        _write_json_atomic(results_json_path, detailed_payload)

        # Write human-readable report: zap/<domain>_results.txt
        report_txt = _format_text_report(
            program_name=program_name,
            target=target,
            triage=triage,
            auth_status=auth_status,
            zap_ok=res.ok,
            duration_s=host_dur,
            ffuf_urls=ffuf_urls,
        )
        _write_text_atomic(results_txt_path, report_txt)

        processed.append({
            "host": host,
            "base_url": base_url,
            "zap_ok": res.ok,
            "auth_ready": auth_ready,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "alerts_total": len(alerts),
            "actionable_alerts": actionable_count,
            "risk_counts": triage["risk_counts"],
            "cwe_ids": triage["cwe_ids"],
            "results_json": str(results_json_path),
            "results_txt": str(results_txt_path),
            "duration_seconds": host_dur,
        })
        runner.log_event(
            "zap", host, "complete",
            alerts=len(alerts),
            actionable=actionable_count,
            risks=triage["risk_counts"],
            zap_ok=res.ok,
            auth_ready=auth_ready,
            duration=host_dur,
        )

        # Per-domain Telegram dispatch BEFORE advancing to next domain
        if tg_enabled:
            msg = format_zap_domain_telegram(
                program_name=program_name,
                target=target,
                triage=triage,
                auth_ready=auth_ready,
                zap_ok=res.ok,
                duration_s=host_dur,
                index=idx,
                total=len(eligible),
                ai_summary=ai_summary,
                fallback_used=fallback_used,
            )
            notifier.send_telegram(cfg, msg, parse_mode="HTML", runner=runner, stage="zap")

    # --- 4. Write stage provenance -----------------------------------------
    duration_s = round(time.time() - t_stage_start, 2)
    _write_json_atomic(
        result_path,
        {
            "program_name": program_name,
            "reconciliation": recon_stats,
            "hosts_in_scope": len(eligible),
            "hosts_processed": len(processed),
            "total_actionable_alerts": total_actionable,
            "totals_by_risk": totals_by_risk,
            "blocked": blocked,
            "errors": errors,
            "hosts": processed,
            "duration_seconds": duration_s,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    runner.log_event(
        "zap", "all", "complete",
        hosts=len(processed),
        actionable=total_actionable,
        blocked=len(blocked),
        errors=len(errors),
        duration=duration_s,
    )

    return result_path
