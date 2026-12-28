"""
Ragnarok — stages/stage06_nuclei.py
Valhalla Security Labs

Stage 6: Nuclei template-based vulnerability scanning & triage.

Input :  ffuf/<host>.json            (from Stage 4 — URL inventory)
         live_scope.json             (from Stage 2 — live hosts & metadata)
         full_scope.txt              (from Stage 1 — reconciled against Stage 2)
         httpx/dud_output.json       (optional — dead Stage 1 hosts skipped)
         run_dir/scope.json          (optional — enforced in/out-of-scope policy)

Output:  nuclei/<domain>.jsonl       (canonical JSONL — contract for Stage 7+)
         nuclei/<domain>_results.json (structured triage: critical/high/med vs low/info)
         nuclei/<domain>_results.txt  (human-readable vulnerability report)
         nuclei/<domain>_raw.jsonl    (raw Nuclei JSONL output)
         nuclei_result.json           (stage provenance / audit trail)

Tools:   nuclei (-jsonl)

Execution order (strictly sequential, domain-by-domain):
  For each target domain/subdomain:
    1. Compare against scope.json (out_of_scope_hosts / in_scope_hosts) and
       Runner.guard_host() (deny_cidrs) — skip immediately if out-of-scope.
    2. Build a scope-verified URL list from Stage 4 (ffuf/<domain>.json ->
       all_urls), falling back to base_url if Stage 4 wasn't run.
    3. Run Nuclei with profile-scaled concurrency/rate limits, mandatory
       dos/fuzz exclusions, and Bug Bounty Program attribution headers (-H).
    4. Parse & deduplicate findings, extract CVE/CWE/CVSS metadata, and
       triage into actionable vulnerabilities (critical/high/medium) vs.
       low/informational items.
    5. Atomically write nuclei/<domain>.jsonl, nuclei/<domain>_results.json,
       and nuclei/<domain>_results.txt.
    6. Send a per-domain Telegram dispatch with Target, domain, URLs scanned,
       severity counts, CVEs, and top actionable findings, then move to the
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
from lib.normalize import dedupe_urls, normalize_domain, normalize_url, url_host
from lib.runner import Runner
from lib.schema import (
    ARTIFACTS,
    NucleiFinding,
    ScopeSnapshot,
    ffuf_path,
    nuclei_path,
    scope_policy_path,
)


def _fallback_findings(base_url: str, host: str, cfg: dict) -> list[NucleiFinding]:
    """Map the read-only built-in webcheck probe into NucleiFinding objects,
    used when nuclei is missing/errored/empty so the stage still reports real,
    content-validated signal."""
    out: list[NucleiFinding] = []
    for item in webcheck.probe(base_url, cfg):
        out.append(NucleiFinding(
            template_id=f"ragnarok-builtin-{item['category']}",
            template_path=None,
            info_name=item["title"],
            severity=item["severity"],
            host=host,
            matched_at=item.get("url"),
            type="http",
            matcher_name=item.get("category"),
            extracted_results=[item["evidence"]] if item.get("evidence") else [],
            tags=["builtin", "failsafe"],
            timestamp=None,
            raw={},
            cve_ids=[],
            cwe_ids=[],
            cvss_score=None,
            description=item.get("evidence"),
            references=[],
            source=item["source"],
        ))
    return out


def _ai_triage_host(
    cfg: dict, runner: Runner, *, program_name: str, host: str,
    triage: dict[str, Any], run_dir: Path,
) -> str:
    """One cheap, ledger-gated AI brief over this host's actionable findings."""
    if not ai.triage_enabled(cfg):
        return ""
    facts = {
        "host": host,
        "severity_counts": triage.get("severity_counts"),
        "actionable": [
            {"sev": f.get("severity"), "name": f.get("info_name"),
             "tid": f.get("template_id"), "matched": f.get("matched_at")}
            for f in triage.get("actionable_vulnerabilities", [])[:20]
        ],
        "cve_ids": triage.get("cve_ids", []),
        "cwe_ids": triage.get("cwe_ids", []),
    }
    try:
        res = ai.triage_asset(
            cfg, runner, program_name=program_name, stage="nuclei",
            tool="nuclei", asset=host, facts=facts, run_dir=run_dir,
        )
    except Exception:  # noqa: BLE001
        return ""
    return (res or {}).get("one_line", "") if res else ""


_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)

_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "unknown": 5,
}

# Safety floor: destructive/noisy tags are always excluded
_MANDATORY_EXCLUDE_TAGS = ("dos", "fuzz")


# -----------------------------------------------------------------------------
# Atomic file & safe naming helpers
# -----------------------------------------------------------------------------

def _safe_token(text: str, fallback: str = "unknown") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]+", "_", (text or "").strip().lower()).strip("._")
    return cleaned or fallback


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
# Stage 1 + Stage 2 Target Reconciliation & Stage 4 URL loading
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


def _collect_targets(
    live_scope_path: Path,
    run_dir: Path,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """
    Combine Stage 2 live hosts with any Stage 1 hosts not confirmed dead by
    Stage 2 (httpx/dud_output.json).
    """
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
            "tech": lh.get("tech") or [],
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
            "tech": [],
        })

    stats = {
        "stage2_live_hosts": len(live_hosts),
        "stage1_hosts_total": len(stage1_hosts),
        "stage1_hosts_added": stage1_added,
        "stage2_dead_skipped": dead_skipped,
        "combined_candidates": len(targets),
    }
    return targets, stats


def _load_host_urls(
    run_dir: Path,
    host: str,
    base_url: str,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], int, bool]:
    """
    Load URLs for `host` from Stage 4 (ffuf/<host>.json -> all_urls), filtering
    every URL through scope.json so no out-of-scope URL enters Nuclei.
    Returns (in_scope_urls, oos_urls_dropped, used_degraded_root_only).
    """
    raw_urls: list[str] = []
    ffuf_file = ffuf_path(run_dir, host)
    if ffuf_file.exists():
        try:
            data = json.loads(ffuf_file.read_text(encoding="utf-8", errors="replace"))
            raw_urls = [str(u) for u in (data.get("all_urls") or []) if u]
        except (OSError, json.JSONDecodeError):
            raw_urls = []

    degraded = False
    if not raw_urls:
        raw_urls = [base_url]
        degraded = True
    elif base_url not in raw_urls:
        raw_urls.insert(0, base_url)

    in_scope: list[str] = []
    oos_dropped = 0
    for u in dedupe_urls(raw_urls):
        uh = normalize_domain(url_host(u))
        if not uh or not _is_host_allowed(uh, scope_snap)[0]:
            oos_dropped += 1
            continue
        in_scope.append(u)

    if not in_scope:
        in_scope = [base_url]
        degraded = True

    return in_scope, oos_dropped, degraded


# -----------------------------------------------------------------------------
# JSONL parsing & vulnerability triage
# -----------------------------------------------------------------------------

def _extract_cves_cwes(rec: dict[str, Any], info: dict[str, Any]) -> tuple[list[str], list[str], Optional[float]]:
    cves: set[str] = set()
    cwes: set[str] = set()
    cvss: Optional[float] = None

    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    for raw_cve in classification.get("cve-id") or []:
        if raw_cve:
            cves.add(str(raw_cve).upper())
    for raw_cwe in classification.get("cwe-id") or []:
        if raw_cwe:
            cwes.add(str(raw_cwe).upper())
    if classification.get("cvss-score") is not None:
        try:
            cvss = float(classification["cvss-score"])
        except (TypeError, ValueError):
            cvss = None

    blob = " ".join(
        str(x)
        for x in (
            rec.get("template-id") or "",
            info.get("name") or "",
            info.get("description") or "",
            info.get("reference") or "",
        )
    )
    for m in _CVE_RE.finditer(blob):
        cves.add(m.group(0).upper())
    for m in _CWE_RE.finditer(blob):
        cwes.add(m.group(0).upper())

    return sorted(cves), sorted(cwes), cvss


def _parse_nuclei_jsonl(
    jsonl_path: Path,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[NucleiFinding], list[str], int]:
    """
    Parse nuclei -jsonl output into deduplicated, scope-verified NucleiFinding
    objects. Returns (findings, kept_raw_jsonl_lines, oos_findings_dropped).
    """
    if not jsonl_path.exists():
        return [], [], 0

    findings: list[NucleiFinding] = []
    kept_lines: list[str] = []
    seen_keys: set[tuple[str, str, str]] = set()
    oos_dropped = 0

    for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue

        matched_at = str(rec.get("matched-at") or rec.get("host") or "")
        finding_host = normalize_domain(url_host(matched_at) or str(rec.get("host") or ""))
        if finding_host and not _is_host_allowed(finding_host, scope_snap)[0]:
            oos_dropped += 1
            continue

        tid = str(rec.get("template-id") or "")
        mname = str(rec.get("matcher-name") or "")
        dedupe_key = (tid, matched_at, mname)
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        tags_raw = info.get("tags")
        if isinstance(tags_raw, list):
            tags = [str(t) for t in tags_raw if t]
        elif isinstance(tags_raw, str):
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
        else:
            tags = []

        extracted = rec.get("extracted-results")
        if not isinstance(extracted, list):
            extracted = []

        sev = str(info.get("severity") or "unknown").strip().lower()
        if sev not in _SEVERITY_ORDER:
            sev = "unknown"

        cves, cwes, cvss = _extract_cves_cwes(rec, info)
        refs_raw = info.get("reference")
        if isinstance(refs_raw, list):
            refs = [str(r) for r in refs_raw if r]
        elif isinstance(refs_raw, str) and refs_raw.strip():
            refs = [refs_raw.strip()]
        else:
            refs = []

        findings.append(
            NucleiFinding(
                template_id=rec.get("template-id"),
                template_path=rec.get("template-path"),
                info_name=info.get("name"),
                severity=sev,
                host=rec.get("host"),
                matched_at=matched_at or rec.get("matched-at"),
                type=rec.get("type"),
                matcher_name=rec.get("matcher-name"),
                extracted_results=[str(x) for x in extracted],
                tags=tags,
                timestamp=rec.get("timestamp"),
                raw=rec,
                cve_ids=cves,
                cwe_ids=cwes,
                cvss_score=cvss,
                description=info.get("description"),
                references=refs,
            )
        )
        kept_lines.append(line)

    # Sort findings by severity (critical -> high -> medium -> low -> info)
    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(str(f.severity or "unknown").lower(), 9),
            str(f.template_id or ""),
            str(f.matched_at or ""),
        )
    )
    return findings, kept_lines, oos_dropped


def _summarize_triage(findings: list[NucleiFinding]) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    actionable: list[dict[str, Any]] = []
    low_and_info: list[dict[str, Any]] = []
    all_cves: set[str] = set()
    all_cwes: set[str] = set()

    for f in findings:
        d = f.model_dump(exclude={"raw"})
        sev = str(d.get("severity") or "unknown").lower()
        if sev not in counts:
            sev = "unknown"
        counts[sev] += 1
        for c in d.get("cve_ids") or []:
            all_cves.add(str(c).upper())
        for c in d.get("cwe_ids") or []:
            all_cwes.add(str(c).upper())
        if sev in ("critical", "high", "medium"):
            actionable.append(d)
        else:
            low_and_info.append(d)

    return {
        "severity_counts": counts,
        "actionable_vulnerabilities": actionable,
        "low_and_info": low_and_info,
        "cve_ids": sorted(all_cves),
        "cwe_ids": sorted(all_cwes),
    }


# -----------------------------------------------------------------------------
# Command builder (profile-scaled, safe exclude-tags floor, BBP headers)
# -----------------------------------------------------------------------------

def _profile_rate_multiplier(cfg: dict) -> float:
    prof = cfg.get("profile", {}) or {}
    active = prof.get("active", "balanced")
    return float((prof.get(active) or {}).get("rate_multiplier", 1.0))


def _nuclei_cmd(
    urls_file: Path,
    out_jsonl: Path,
    cfg: dict,
) -> list[str]:
    """
    Build one bounded, profile-scaled Nuclei invocation for a host's URL list.
    """
    nuc_cfg = cfg.get("nuclei", {}) or {}
    rate_cfg = cfg.get("rate", {}) or {}
    mult = _profile_rate_multiplier(cfg)

    cmd = [
        cfg["tools"]["nuclei"],
        "-l", str(urls_file),
        "-jsonl",
        "-o", str(out_jsonl),
        "-nc",
    ]

    severity = nuc_cfg.get("severity", "low,medium,high,critical")
    if severity:
        cmd.extend(["-severity", str(severity)])

    # Always exclude dos & fuzz templates as a safety floor
    cfg_exclude = [str(t).strip().lower() for t in (nuc_cfg.get("exclude_tags") or []) if t]
    merged_exclude: list[str] = []
    for t in (*_MANDATORY_EXCLUDE_TAGS, *cfg_exclude):
        if t and t not in merged_exclude:
            merged_exclude.append(t)
    cmd.extend(["-exclude-tags", ",".join(merged_exclude)])

    concurrency = max(1, int(round(int(rate_cfg.get("nuclei_concurrency", 25)) * mult)))
    bulk_size = max(1, int(round(int(rate_cfg.get("nuclei_bulk_size", 25)) * mult)))
    rate_limit = max(1, int(round(int(rate_cfg.get("nuclei_rate_limit", 100)) * mult)))

    cmd.extend(["-c", str(concurrency), "-bs", str(bulk_size), "-rl", str(rate_limit)])

    req_timeout = nuc_cfg.get("request_timeout", 10)
    if req_timeout:
        cmd.extend(["-timeout", str(req_timeout)])

    retries = nuc_cfg.get("retries", 1)
    if retries is not None:
        cmd.extend(["-retries", str(retries)])

    for flag in nuc_cfg.get("flags", []) or []:
        f_str = str(flag).strip()
        if f_str:
            cmd.append(f_str)

    if nuc_cfg.get("inject_bbp_header", True):
        headers = (cfg.get("http", {}) or {}).get("headers", {}) or {}
        for k, v in headers.items():
            if k and v:
                cmd.extend(["-H", f"{k}: {v}"])

    templates = nuc_cfg.get("templates") or []
    if templates:
        cmd.extend(["-t", ",".join(str(t) for t in templates)])

    tags = nuc_cfg.get("tags") or []
    if tags:
        cmd.extend(["-tags", ",".join(str(t) for t in tags)])

    if nuc_cfg.get("follow_redirects", False):
        cmd.append("-fr")

    if nuc_cfg.get("omit_raw", True):
        cmd.append("-or")

    return cmd


# -----------------------------------------------------------------------------
# Human-readable text report + Per-Domain Telegram Dispatch
# -----------------------------------------------------------------------------

def _format_text_report(
    *,
    program_name: str,
    target: dict[str, Any],
    urls_scanned: int,
    degraded: bool,
    triage: dict[str, Any],
    nuclei_ok: bool,
    duration_s: float,
) -> str:
    c = triage["severity_counts"]
    lines = [
        "========================================================================",
        f"RAGNAROK // STAGE 6 NUCLEI REPORT — {target['host']}",
        "========================================================================",
        f"Program        : {program_name}",
        f"Base URL       : {target['base_url']}",
        f"URLs Scanned   : {urls_scanned} ({'root-only fallback' if degraded else 'Stage 4 ffuf+spider inventory'})",
        f"Nuclei Status  : {'OK' if nuclei_ok else 'PARTIAL/ERROR'} ({duration_s:.1f}s)",
        f"Captured       : {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        "",
        f"SEVERITY       : CRIT={c['critical']} | HIGH={c['high']} | MED={c['medium']} | LOW={c['low']} | INFO={c['info']}",
    ]
    if triage["cve_ids"]:
        lines.append(f"CVEs DETECTED  : {', '.join(triage['cve_ids'])}")
    if triage["cwe_ids"]:
        lines.append(f"CWEs DETECTED  : {', '.join(triage['cwe_ids'])}")

    lines.extend(["", "--- ACTIONABLE VULNERABILITIES (CRITICAL / HIGH / MEDIUM) ---"])
    if triage["actionable_vulnerabilities"]:
        for idx, item in enumerate(triage["actionable_vulnerabilities"], start=1):
            sev = str(item.get("severity") or "medium").upper()
            tid = item.get("template_id") or "unknown"
            name = item.get("info_name") or tid
            matched = item.get("matched_at") or item.get("host") or ""
            cvss = f" (CVSS {item['cvss_score']})" if item.get("cvss_score") is not None else ""
            lines.append(f"[{idx}] [{sev}]{cvss} {name} [{tid}]")
            lines.append(f"    Matched: {matched}")
            if item.get("extracted_results"):
                lines.append(f"    Extracted: {', '.join(item['extracted_results'][:5])}")
            if item.get("cve_ids"):
                lines.append(f"    CVEs: {', '.join(item['cve_ids'])}")
    else:
        lines.append("  None detected.")

    lines.extend(["", "--- LOW & INFORMATIONAL ---"])
    if triage["low_and_info"]:
        for idx, item in enumerate(triage["low_and_info"], start=1):
            sev = str(item.get("severity") or "info").upper()
            tid = item.get("template_id") or "unknown"
            name = item.get("info_name") or tid
            matched = item.get("matched_at") or ""
            lines.append(f"[{idx}] [{sev}] {name} ({tid}) -> {matched}")
    else:
        lines.append("  None.")

    lines.append("")
    return "\n".join(lines)


def format_nuclei_domain_telegram(
    *,
    program_name: str,
    target: dict[str, Any],
    urls_scanned: int,
    triage: dict[str, Any],
    nuclei_ok: bool,
    duration_s: float,
    index: int,
    total: int,
    ai_summary: str = "",
    fallback_used: bool = False,
) -> str:
    esc = notifier.escape_html
    c = triage["severity_counts"]
    actionable = triage["actionable_vulnerabilities"]
    total_findings = sum(c.values())
    scan_badge = ("OK" if nuclei_ok else "PARTIAL") + (" • failsafe" if fallback_used else "")

    lines = [
        f"☢️ <b>RAGNAROK // NUCLEI STRIKE [{index}/{total}]</b>",
        f"🎯 <b>Target:</b> <code>{esc(program_name)}</code>",
        f"🌐 <b>Domain:</b> <code>{esc(target['host'])}</code>  <i>({duration_s:.1f}s • {scan_badge})</i>",
        f"🔗 <b>URLs Scanned:</b> <b>{urls_scanned}</b> • <b>Total Findings:</b> <b>{total_findings}</b>",
        "",
        "<b>ᚠ SEVERITY MATRIX</b>",
        f"  🔴 <b>CRIT:</b> <b>{c['critical']}</b> • 🟠 <b>HIGH:</b> <b>{c['high']}</b> • 🟡 <b>MED:</b> <b>{c['medium']}</b>",
        f"  🔵 <b>LOW:</b> <b>{c['low']}</b> • ⚪ <b>INFO:</b> <b>{c['info']}</b>",
    ]

    if triage["cve_ids"]:
        cve_preview = ", ".join(triage["cve_ids"][:6])
        lines.append(f"  🧬 <b>CVEs:</b> <code>{esc(cve_preview)}</code>")

    if actionable:
        lines.append("")
        lines.append("<b>⚡ TOP ACTIONABLE VULNERABILITIES</b>")
        for item in actionable[:6]:
            sev = str(item.get("severity") or "med").upper()
            name = str(item.get("info_name") or item.get("template_id") or "finding")[:65]
            tid = str(item.get("template_id") or "")
            matched = str(item.get("matched_at") or "")[:60]
            lines.append(f"  • <b>[{sev}]</b> {esc(name)} (<code>{esc(tid)}</code>)\n    <code>{esc(matched)}</code>")
        if len(actionable) > 6:
            lines.append(f"  <i>… +{len(actionable) - 6} more in nuclei/{esc(_safe_token(target['host']))}_results.json</i>")
    else:
        lines.append("  ✅ <i>No critical/high/medium vulnerabilities detected.</i>")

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
    Run Stage 6 (Nuclei) sequentially domain-by-domain.
    Returns path to nuclei_result.json (stage provenance).
    """
    t_stage_start = time.time()
    run_dir = Path(run_dir)
    live_scope_path = Path(live_scope_path)
    result_path = run_dir / "nuclei_result.json"
    nuclei_dir = run_dir / ARTIFACTS["nuclei_dir"]
    nuclei_dir.mkdir(parents=True, exist_ok=True)
    urls_dir = run_dir / "nuclei_urls"
    urls_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Reconcile Stage 2 + Stage 1 targets -----------------------------
    if not live_scope_path.exists() and not (run_dir / ARTIFACTS["full_scope"]).exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} and full_scope.txt is missing — "
            f"run Stage 1 (scope) and Stage 2 (httpx) first"
        )

    candidates, recon_stats = _collect_targets(live_scope_path, run_dir)
    if not candidates:
        _write_json_atomic(result_path, {"hosts": 0, "reason": "empty target list", "reconciliation": recon_stats})
        runner.log_event("nuclei", "all", "complete", hosts=0, reason="empty target list")
        return result_path

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )

    timeout_per_host = int((cfg.get("timeouts", {}) or {}).get("nuclei", 1800))
    tg_enabled = notifier.is_configured(cfg)

    # --- 2. Pre-filter against scope.json + deny_cidrs ----------------------
    eligible: list[dict[str, Any]] = []
    blocked: list[dict[str, str]] = []

    for target in candidates:
        host = target["host"]
        ok_scope, scope_reason = _is_host_allowed(host, scope_snap)
        if not ok_scope:
            blocked.append({"host": host, "reason": scope_reason})
            runner.log_event("nuclei", host, "denied", reason=scope_reason)
            continue

        safe, guard_reason = runner.guard_host(host)
        if not safe:
            blocked.append({"host": host, "reason": guard_reason})
            runner.log_event("nuclei", host, "denied", reason=guard_reason)
            continue

        eligible.append(target)

    # --- 3. Sequential per-domain scan -> triage -> save -> notify ----------
    processed: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    totals_by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    total_actionable = 0

    for idx, target in enumerate(eligible, start=1):
        t_host = time.time()
        host = target["host"]
        base_url = target["base_url"]
        safe_host = _safe_token(host)

        out_jsonl_path = nuclei_path(run_dir, host)
        results_json_path = nuclei_dir / f"{safe_host}_results.json"
        results_txt_path = nuclei_dir / f"{safe_host}_results.txt"
        raw_jsonl_path = nuclei_dir / f"{safe_host}_raw.jsonl"

        # Idempotent skip per host
        if out_jsonl_path.exists() and results_json_path.exists() and not force:
            runner.log_event("nuclei", host, "skip", reason="cached")
            continue

        # Load & scope-filter Stage 4 URLs
        urls, oos_urls_dropped, degraded = _load_host_urls(run_dir, host, base_url, scope_snap)
        if degraded:
            runner.log_event("nuclei", host, "degraded", reason="no ffuf all_urls, using root only")

        urls_file = urls_dir / f"{safe_host}.txt"
        _write_text_atomic(urls_file, "\n".join(urls) + "\n")

        # Run Nuclei
        cmd = _nuclei_cmd(urls_file, raw_jsonl_path, cfg)
        res = runner.run("nuclei", host, cmd, timeout=timeout_per_host)
        if not res.ok and res.error:
            errors.append({"host": host, "error": str(res.error)})

        # Parse, scope-filter, deduplicate & triage findings
        findings, kept_lines, oos_findings_dropped = _parse_nuclei_jsonl(raw_jsonl_path, scope_snap)

        # Fail-safe: nuclei missing/errored/empty -> built-in read-only probe
        fallback_used = False
        nuclei_available = webcheck.tool_available(cfg, "nuclei")
        if not findings or not nuclei_available or not res.ok:
            fb = _fallback_findings(base_url, host, cfg)
            if fb:
                fallback_used = True
                findings.extend(fb)
                # Include fallback findings in the canonical JSONL contract so
                # downstream stages see them like any other nuclei record.
                for f in fb:
                    kept_lines.append(json.dumps({
                        "template-id": f.template_id,
                        "info": {"name": f.info_name, "severity": f.severity,
                                 "description": f.description, "tags": f.tags},
                        "host": f.host,
                        "matched-at": f.matched_at,
                        "type": f.type,
                        "matcher-name": f.matcher_name,
                        "extracted-results": f.extracted_results,
                        "source": webcheck.SOURCE,
                    }))
                runner.log_event(
                    "nuclei", host, "fallback",
                    reason=("nuclei unavailable" if not nuclei_available else "nuclei empty/errored"),
                    builtin_findings=len(fb),
                )

        triage = _summarize_triage(findings)
        ai_summary = _ai_triage_host(cfg, runner, program_name=program_name, host=host, triage=triage, run_dir=run_dir)
        host_dur = round(time.time() - t_host, 2)

        for sev, count in triage["severity_counts"].items():
            if sev in totals_by_sev:
                totals_by_sev[sev] += count
        actionable_count = len(triage["actionable_vulnerabilities"])
        total_actionable += actionable_count

        # Write canonical Stage 7+ JSONL contract: nuclei/<domain>.jsonl
        _write_text_atomic(out_jsonl_path, ("\n".join(kept_lines) + "\n") if kept_lines else "")

        # Write structured triage JSON: nuclei/<domain>_results.json
        detailed_payload = {
            "program_name": program_name,
            "host": host,
            "base_url": base_url,
            "source": target["source"],
            "urls_scanned": len(urls),
            "degraded_root_only": degraded,
            "oos_urls_dropped": oos_urls_dropped,
            "oos_findings_dropped": oos_findings_dropped,
            "nuclei_ok": res.ok,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "duration_seconds": host_dur,
            "severity_counts": triage["severity_counts"],
            "cve_ids": triage["cve_ids"],
            "cwe_ids": triage["cwe_ids"],
            "actionable_vulnerabilities": triage["actionable_vulnerabilities"],
            "low_and_info": triage["low_and_info"],
            "canonical_jsonl_path": str(out_jsonl_path),
            "raw_jsonl_path": str(raw_jsonl_path) if raw_jsonl_path.exists() else None,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        _write_json_atomic(results_json_path, detailed_payload)

        # Write human-readable report: nuclei/<domain>_results.txt
        report_txt = _format_text_report(
            program_name=program_name,
            target=target,
            urls_scanned=len(urls),
            degraded=degraded,
            triage=triage,
            nuclei_ok=res.ok,
            duration_s=host_dur,
        )
        _write_text_atomic(results_txt_path, report_txt)

        processed.append({
            "host": host,
            "base_url": base_url,
            "urls_scanned": len(urls),
            "degraded_root_only": degraded,
            "findings_total": len(findings),
            "actionable_vulnerabilities": actionable_count,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "severity_counts": triage["severity_counts"],
            "cve_ids": triage["cve_ids"],
            "nuclei_ok": res.ok,
            "results_json": str(results_json_path),
            "results_txt": str(results_txt_path),
            "duration_seconds": host_dur,
        })
        runner.log_event(
            "nuclei", host, "complete",
            urls=len(urls),
            findings=len(findings),
            actionable=actionable_count,
            severities=triage["severity_counts"],
            cves=len(triage["cve_ids"]),
            nuclei_ok=res.ok,
            duration=host_dur,
        )

        # Per-domain Telegram dispatch BEFORE advancing to next domain
        if tg_enabled:
            msg = format_nuclei_domain_telegram(
                program_name=program_name,
                target=target,
                urls_scanned=len(urls),
                triage=triage,
                nuclei_ok=res.ok,
                duration_s=host_dur,
                index=idx,
                total=len(eligible),
                ai_summary=ai_summary,
                fallback_used=fallback_used,
            )
            notifier.send_telegram(cfg, msg, parse_mode="HTML", runner=runner, stage="nuclei")

    # --- 4. Write stage provenance -----------------------------------------
    duration_s = round(time.time() - t_stage_start, 2)
    _write_json_atomic(
        result_path,
        {
            "program_name": program_name,
            "reconciliation": recon_stats,
            "hosts_in_scope": len(eligible),
            "hosts_processed": len(processed),
            "total_actionable_vulnerabilities": total_actionable,
            "totals_by_severity": totals_by_sev,
            "blocked": blocked,
            "errors": errors,
            "hosts": processed,
            "duration_seconds": duration_s,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    runner.log_event(
        "nuclei", "all", "complete",
        hosts=len(processed),
        actionable=total_actionable,
        blocked=len(blocked),
        errors=len(errors),
        duration=duration_s,
    )

    return result_path
