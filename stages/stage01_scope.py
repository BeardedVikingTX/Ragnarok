"""
Ragnarok — stages/stage01_scope.py
Valhalla Security Labs

Stage 1: Scope expansion, policy-aware host inventory & Telegram scout dispatch.

Input :  run_dir/domains.json  (preferred — pre-filtered by ragnarok.py)
         run_dir/scope.json    (optional — enforced in/out-of-scope policy)
         domains.txt           (fallback when run standalone)

Output:  <run_dir>/<tool>/<domain>_output.json  — per-tool, per-domain JSON
         input_scope.txt                        — normalized input targets
         full_scope.txt                         — deduped, sorted in-scope hosts
         scope_result.json                      — full provenance & audit trail

Execution order (strictly sequential, tool-by-tool, domain-by-domain):
  1. Wildcard entries (starting with "*.") are safe for subdomain enumeration:
     - Tool #1: subfinder  -> runs each wildcard in order, writes subfinder/<domain>_output.json
     - Tool #2: amass      -> (if enabled) runs each wildcard in order, writes amass/<domain>_output.json
     - Tool #3: dnsx       -> (if enabled & thin results) runs qualifying wildcards, writes dnsx/<domain>_output.json
  2. Literal (non-wildcard) entries are NOT expanded — they are preserved as
     individual targets for downstream stages (httpx, nmap, ffuf, ...).
  3. Every discovered subdomain/sub-subdomain (and literal) is checked against
     scope.json's out_of_scope_hosts (and in_scope_hosts when enforced); any
     out-of-scope match is removed before saving.
  4. If Telegram is configured, sends a Viking/Hacker Raven Scout Dispatch
     summarizing tool successes/failures, in-scope targets, out-of-scope
     protections, and bounty/reputation intel.

Contract with stage 2 (httpx):
  full_scope.txt contains ONLY valid, normalized, in-scope hostnames — no
  wildcards, no out-of-scope hosts, no duplicates, no comments.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

from lib import ai, notifier
from lib.normalize import (
    dedupe_preserve_order,
    is_valid_domain,
    normalize_domain,
    split_scope_entries,
    wildcard_base,
)
from lib.runner import Runner
from lib.schema import (
    ARTIFACTS,
    DomainsManifest,
    ScopeEntry,
    ScopeResult,
    ScopeSnapshot,
    domains_input_path,
    scope_policy_path,
)


# -----------------------------------------------------------------------------
# Atomic file & naming helpers
# -----------------------------------------------------------------------------

def _safe_filename_token(domain: str) -> str:
    """Convert a domain into a filesystem-safe filename token."""
    cleaned = re.sub(r"[^a-zA-Z0-9._\-]+", "_", (domain or "").strip().lower()).strip("._")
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


def _write_json_atomic(path: Path, data: dict[str, Any]) -> Path:
    return _write_text_atomic(path, json.dumps(data, indent=2) + "\n")


def _tool_output_path(run_dir: Path, tool: str, domain: str) -> Path:
    """Canonical per-tool, per-domain output file: <run_dir>/<tool>/<domain>_output.json."""
    return run_dir / tool / f"{_safe_filename_token(domain)}_output.json"


# -----------------------------------------------------------------------------
# Manifest & policy loaders
# -----------------------------------------------------------------------------

def _read_domains_file(path: Path) -> list[str]:
    """Read raw lines from domains.txt (standalone fallback)."""
    if not path.exists():
        raise FileNotFoundError(f"domains file not found: {path}")
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def _load_scope_snapshot(run_dir: Path) -> Optional[ScopeSnapshot]:
    """Load run_dir/scope.json if present; returns None otherwise."""
    p = scope_policy_path(run_dir)
    if not p.exists():
        return None
    try:
        return ScopeSnapshot.model_validate_json(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 — degrade cleanly on malformed optional file
        return None


def _load_domains_manifest(run_dir: Path) -> Optional[DomainsManifest]:
    """Load run_dir/domains.json if present; returns None otherwise."""
    p = domains_input_path(run_dir)
    if not p.exists():
        return None
    try:
        return DomainsManifest.model_validate_json(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _load_targets(
    run_dir: Path,
    domains_file: Path,
) -> tuple[list[str], list[str], str, Optional[DomainsManifest]]:
    """
    Load (wildcards, literals, source_label, manifest_or_None).
    Prefers run_dir/domains.json (materialized pre-stage by ragnarok.py);
    falls back to domains_file when Stage 1 is invoked standalone.
    """
    manifest = _load_domains_manifest(run_dir)
    if manifest is not None:
        return (
            list(manifest.wildcards),
            list(manifest.literals),
            str(domains_input_path(run_dir)),
            manifest,
        )

    raw_lines = _read_domains_file(domains_file)
    wildcards, regular = split_scope_entries(raw_lines)
    return wildcards, regular, str(domains_file), None


# -----------------------------------------------------------------------------
# Scope & out-of-scope matching (covers exact, subdomain, and sub-subdomain)
# -----------------------------------------------------------------------------

def _rule_base(rule: str) -> str:
    r = (rule or "").strip().lower().rstrip(".")
    if r.startswith("*."):
        r = r[2:]
    return normalize_domain(r)


def _host_matches_any(host: str, rules: list[str]) -> bool:
    """
    True if host equals or is any depth subdomain (sub.x, a.b.sub.x) of a rule.
    Never matches partial suffix collisions like 'notexample.com'.
    """
    h = normalize_domain(host)
    if not h:
        return False
    for rule in rules:
        b = _rule_base(rule)
        if b and (h == b or h.endswith("." + b)):
            return True
    return False


def _filter_out_of_scope(
    hosts: list[str],
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], list[str]]:
    """
    Remove any host matching scope.json's out_of_scope_hosts (always) or
    falling outside in_scope_hosts (when scope.json has enforced=True).
    Returns (kept_hosts, removed_hosts).
    """
    if not scope_snap:
        return list(hosts), []

    oos_rules = scope_snap.out_of_scope_hosts or []
    in_rules = scope_snap.in_scope_hosts if scope_snap.enforced else []

    kept: list[str] = []
    removed: list[str] = []
    for h in hosts:
        if oos_rules and _host_matches_any(h, oos_rules):
            removed.append(h)
            continue
        if in_rules and not _host_matches_any(h, in_rules):
            removed.append(h)
            continue
        kept.append(h)
    return kept, removed


def _is_in_allowed_bases(host: str, allowed_bases: list[str]) -> bool:
    """True if host equals or is a subdomain of any input allowed base."""
    return _host_matches_any(host, allowed_bases)


# -----------------------------------------------------------------------------
# Per-tool runners (each writes <run_dir>/<tool>/<domain>_output.json)
# -----------------------------------------------------------------------------

def _save_tool_domain_output(
    run_dir: Path,
    tool: str,
    target_wc: str,
    base: str,
    hosts: list[str],
    removed_oos: list[str],
    meta: dict[str, Any],
) -> Path:
    out_path = _tool_output_path(run_dir, tool, base)
    payload = {
        "tool": tool,
        "stage": "scope",
        "target": target_wc,
        "domain": base,
        "ok": bool(meta.get("ok", False)),
        "duration": meta.get("duration", 0.0),
        "error": meta.get("error"),
        "cmd": meta.get("cmd", []),
        "raw_count": meta.get("raw_lines", 0),
        "kept_count": len(hosts),
        "removed_out_of_scope": removed_oos,
        "hosts": hosts,
        "generated_at": time.time(),
        "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    return _write_json_atomic(out_path, payload)


def _run_subfinder(
    runner: Runner,
    base: str,
    cfg: dict,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], list[str], dict[str, Any]]:
    """
    Tool #1: Run subfinder for one wildcard base, scrub out-of-scope hits,
    and save runs/<target>/<timestamp>/subfinder/<domain>_output.json.
    """
    tool = cfg["tools"]["subfinder"]
    flags = cfg.get("subfinder", {}).get("flags", ["-all", "-recursive", "-silent"])
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    cmd = [tool, "-d", base, *flags]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta: dict[str, Any] = {
        "tool": "subfinder",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
    }
    hosts: list[str] = []
    removed_oos: list[str] = []

    if res.ok:
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        meta["raw_lines"] = len(lines)
        parsed = []
        for line in lines:
            h = normalize_domain(line)
            if h and is_valid_domain(h):
                parsed.append(h)
        deduped = dedupe_preserve_order(parsed)
        hosts, removed_oos = _filter_out_of_scope(deduped, scope_snap)

    out_path = _save_tool_domain_output(
        runner.run_dir, "subfinder", f"*.{base}", base, hosts, removed_oos, meta
    )
    meta["output_path"] = str(out_path)
    return hosts, removed_oos, meta


def _run_amass(
    runner: Runner,
    base: str,
    cfg: dict,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], list[str], dict[str, Any]]:
    """
    Tool #2 (optional): Run `amass enum -passive` for one wildcard base, scrub
    out-of-scope hits, and save amass/<domain>_output.json.
    """
    tool = cfg["tools"]["amass"]
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    cmd = [tool, "enum", "-passive", "-d", base, "-nocolor", "-timeout", "10"]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta: dict[str, Any] = {
        "tool": "amass",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
    }
    hosts: list[str] = []
    removed_oos: list[str] = []

    if res.ok:
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        meta["raw_lines"] = len(lines)
        parsed = []
        for line in lines:
            h = normalize_domain(line)
            if h and is_valid_domain(h):
                parsed.append(h)
        deduped = dedupe_preserve_order(parsed)
        hosts, removed_oos = _filter_out_of_scope(deduped, scope_snap)

    out_path = _save_tool_domain_output(
        runner.run_dir, "amass", f"*.{base}", base, hosts, removed_oos, meta
    )
    meta["output_path"] = str(out_path)
    return hosts, removed_oos, meta


def _run_dns_bruteforce(
    runner: Runner,
    base: str,
    cfg: dict,
    wordlist: Path,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], list[str], dict[str, Any]]:
    """
    Tool #3 (conditional fallback): Run dnsx bruteforce when subfinder+amass
    returned fewer than min_subdomains_to_skip hosts. Saves dnsx/<domain>_output.json.
    """
    tool = cfg["tools"].get("dnsx", "dnsx")
    timeout = cfg.get("subfinder", {}).get("timeout_per_wildcard", 900)

    if not wordlist.exists():
        meta = {
            "tool": "dnsx",
            "cmd": [],
            "ok": False,
            "duration": 0.0,
            "error": f"wordlist missing: {wordlist}",
            "raw_lines": 0,
        }
        out_path = _save_tool_domain_output(
            runner.run_dir, "dnsx", f"*.{base}", base, [], [], meta
        )
        meta["output_path"] = str(out_path)
        return [], [], meta

    candidates = []
    for line in wordlist.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip().lower()
        if not w or w.startswith("#"):
            continue
        candidates.append(f"{w}.{base}")

    cand_file = runner.run_dir / "dnsx" / f"{_safe_filename_token(base)}_candidates.txt"
    _write_text_atomic(cand_file, "\n".join(candidates) + ("\n" if candidates else ""))

    cmd = [tool, "-l", str(cand_file), "-silent", "-a", "-resp"]
    res = runner.run("scope", f"*.{base}", cmd, timeout=timeout)

    meta: dict[str, Any] = {
        "tool": "dnsx",
        "cmd": cmd,
        "ok": res.ok,
        "duration": res.duration,
        "error": res.error,
        "raw_lines": 0,
        "candidates": len(candidates),
    }
    hosts: list[str] = []
    removed_oos: list[str] = []

    if res.ok:
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        meta["raw_lines"] = len(lines)
        parsed = []
        for line in lines:
            tok = line.split()[0] if line.split() else ""
            h = normalize_domain(tok)
            if h and is_valid_domain(h):
                parsed.append(h)
        deduped = dedupe_preserve_order(parsed)
        hosts, removed_oos = _filter_out_of_scope(deduped, scope_snap)

    out_path = _save_tool_domain_output(
        runner.run_dir, "dnsx", f"*.{base}", base, hosts, removed_oos, meta
    )
    meta["output_path"] = str(out_path)
    return hosts, removed_oos, meta


def _should_run_bruteforce(discovered_count: int, cfg: dict) -> bool:
    """Brute force is expensive — only fire when other sources came up thin."""
    if not cfg.get("scope", {}).get("dns_bruteforce", {}).get("enabled", False):
        return False
    threshold = cfg.get("scope", {}).get("dns_bruteforce", {}).get(
        "min_subdomains_to_skip", 20
    )
    return discovered_count < threshold


# -----------------------------------------------------------------------------
# Program name + crt.sh passive fallback + per-tool AI triage
# -----------------------------------------------------------------------------

def _program_name_from(
    scope_snap: Optional[ScopeSnapshot],
    dom_manifest: Optional[DomainsManifest],
    run_dir: Path,
) -> str:
    return (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or (dom_manifest.target_slug if dom_manifest else None)
        or run_dir.parent.name
    )


def _run_crtsh(
    runner: Runner,
    base: str,
    cfg: dict,
    scope_snap: Optional[ScopeSnapshot],
) -> tuple[list[str], list[str], dict[str, Any]]:
    """
    Passive Certificate-Transparency fallback via crt.sh. Queries crt.sh only —
    never the target — so it adds coverage without extra load on the program.
    Stdlib HTTP, fully graceful (offline / HTTP error / bad JSON -> ok:false).
    """
    crt_cfg = cfg.get("scope", {}).get("crtsh", {}) or {}
    timeout = int(crt_cfg.get("request_timeout_seconds", 25))
    ua = str((cfg.get("http", {}) or {}).get("user_agent") or "Ragnarok")
    url = f"https://crt.sh/?q=%25.{base}&output=json"

    meta: dict[str, Any] = {
        "tool": "crtsh", "cmd": ["GET", url], "ok": False,
        "duration": 0.0, "error": None, "raw_lines": 0,
    }
    hosts: list[str] = []
    removed_oos: list[str] = []
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        data = json.loads(body) if body.strip() else []
        names: set[str] = set()
        for row in data if isinstance(data, list) else []:
            if not isinstance(row, dict):
                continue
            for field in ("name_value", "common_name"):
                for line in str(row.get(field, "")).splitlines():
                    n = line.strip().lstrip("*.").lower()
                    if n:
                        names.add(n)
        meta["ok"] = True
        meta["raw_lines"] = len(names)
        parsed = [normalize_domain(n) for n in names]
        deduped = dedupe_preserve_order([h for h in parsed if h and is_valid_domain(h)])
        hosts, removed_oos = _filter_out_of_scope(deduped, scope_snap)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            OSError, json.JSONDecodeError, ValueError) as e:
        meta["error"] = f"crtsh fetch failed: {e!r}"

    meta["duration"] = round(time.time() - t0, 2)
    out_path = _save_tool_domain_output(runner.run_dir, "crtsh", f"*.{base}", base, hosts, removed_oos, meta)
    meta["output_path"] = str(out_path)
    runner.log_event(
        "scope", f"*.{base}", "tool_done",
        tool="crtsh", base=base, kept=len(hosts),
        removed_out_of_scope=len(removed_oos), ok=meta["ok"], output=meta["output_path"],
    )
    return hosts, removed_oos, meta


def _triage_tool(
    runner: Runner,
    cfg: dict,
    program_name: str,
    tool: str,
    base: str,
    hosts: list[str],
    removed_oos: list[str],
    run_dir: Path,
    ai_intel: dict[str, list[str]],
) -> None:
    """Cheap per-tool AI triage (no-op unless AI + triage enabled). Records the
    one-line verdict into ai_intel for the stage's Telegram summary."""
    if not ai.triage_enabled(cfg):
        return
    facts = {
        "discovered_subdomains": len(hosts),
        "removed_out_of_scope": len(removed_oos),
        "sample": hosts[:25],
    }
    assessment = ai.triage_asset(
        cfg, runner, program_name=program_name, stage="scope",
        tool=tool, asset=base, facts=facts, run_dir=run_dir,
    )
    if assessment and assessment.get("one_line"):
        ai_intel.setdefault(base, []).append(f"{tool}: {assessment['one_line']}")


# -----------------------------------------------------------------------------
# Viking / Hacker Telegram Raven Scout Dispatch
# -----------------------------------------------------------------------------

def _format_rewards_lines(scope_snap: Optional[ScopeSnapshot]) -> list[str]:
    """Summarize cash bounties or reputation/swag rewards from scope.json."""
    esc = notifier.escape_html
    if not scope_snap or not scope_snap.enforced:
        return ["  • <i>No policy attached (run with --scope for bounty intel)</i>"]

    rewards = scope_snap.rewards or {}
    table = rewards.get("table") or []
    has_cash = bool(rewards.get("currency_amounts_found"))

    if has_cash and table:
        sev_max: dict[str, int] = {}
        for row in table:
            for sev in ("low", "medium", "high", "critical"):
                cell = row.get(sev)
                if isinstance(cell, dict) and cell.get("amount_usd") is not None:
                    amt = int(cell["amount_usd"])
                    sev_max[sev] = max(sev_max.get(sev, 0), amt)
        parts = [
            f"{sev.title()}: <b>${sev_max[sev]:,}</b>"
            for sev in ("low", "medium", "high", "critical")
            if sev in sev_max
        ]
        lines = [f"  💰 <b>Cash Bounty Program</b> — {' | '.join(parts)}"]
        if len(table) > 1:
            lines.append(f"  <i>({len(table)} asset tiers in scope.json)</i>")
        return lines

    # Reputation / Swag / VDP fallback when no cash figures exist
    lines = ["  🏆 <b>Reputation Points &amp; Swag</b> <i>(no cash bounty listed)</i>"]
    if table:
        first = table[0]
        sevs = []
        for sev in ("low", "medium", "high", "critical"):
            cell = first.get(sev)
            if isinstance(cell, dict) and cell.get("raw"):
                sevs.append(f"{sev.title()}: {esc(cell['raw'])}")
        if sevs:
            lines.append(f"  • {' | '.join(sevs[:4])}")
    return lines


def format_scope_telegram_dispatch(
    *,
    run_dir: Path,
    scope_snap: Optional[ScopeSnapshot],
    dom_manifest: Optional[DomainsManifest],
    tool_stats: dict[str, dict[str, Any]],
    wildcards: list[str],
    literals: list[str],
    final_hosts: list[str],
    removed_oos: list[str],
    duration_s: float,
    ai_intel: Optional[dict] = None,
) -> str:
    """Build a Viking/Hacker-themed HTML Telegram dispatch for Stage 1."""
    esc = notifier.escape_html
    target_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or (dom_manifest.target_slug if dom_manifest else None)
        or run_dir.parent.name
    )
    policy_badge = (
        "🛡️ Policy Enforced"
        + (" • Gold Safe Harbor" if scope_snap.safe_harbor_present else "")
        if (scope_snap and scope_snap.enforced)
        else "⚠️ Unenforced (no --scope)"
    )

    lines: list[str] = [
        "⚔️ <b>RAGNAROK // RAVEN SCOUT DISPATCH</b> ⚔️",
        "<i>Valhalla Security Labs — Stage 01: Scope Expansion</i>",
        "",
        f"🎯 <b>Operation:</b> <code>{esc(target_name)}</code>",
        f"📂 <b>Run:</b> <code>{esc(run_dir.parent.name)}/{esc(run_dir.name)}</code>",
        f"📜 <b>Gate:</b> {policy_badge}  •  ⏱ <b>{duration_s:.1f}s</b>",
        "",
        "<b>ᛟ TOOL TELEMETRY</b>",
    ]

    for tool_name in ("subfinder", "amass", "crtsh", "dnsx"):
        st = tool_stats.get(tool_name)
        if not st:
            continue
        if not st["enabled"]:
            lines.append(f"  ⊘ <code>{tool_name}</code> — <i>disabled</i>")
            continue
        if st["attempted"] == 0:
            lines.append(f"  ⊘ <code>{tool_name}</code> — <i>skipped (no qualifying wildcards)</i>")
            continue
        ok_n = st["succeeded"]
        fail_n = st["failed"]
        found_n = st["found"]
        icon = "✅" if fail_n == 0 else ("⚠️" if ok_n > 0 else "❌")
        fail_note = f", <b>{fail_n} failed</b>" if fail_n else ""
        lines.append(
            f"  {icon} <code>{tool_name}</code> — {ok_n}/{st['attempted']} ok{fail_note} "
            f"(<b>{found_n}</b> hosts)"
        )
        for err_item in st.get("errors", [])[:3]:
            lines.append(f"      ↳ <i>{esc(err_item)}</i>")

    # In-scope targets block
    lines.append("")
    lines.append(
        f"<b>⚔️ IN-SCOPE TARGETS ({len(final_hosts)})</b>  "
        f"<i>[{len(wildcards)} wildcards • {len(literals)} literals]</i>"
    )
    if final_hosts:
        max_show = 25
        for h in final_hosts[:max_show]:
            lines.append(f"  • <code>{esc(h)}</code>")
        if len(final_hosts) > max_show:
            lines.append(f"  <i>... +{len(final_hosts) - max_show} more in full_scope.txt</i>")
    else:
        lines.append("  • <i>None (0 in-scope hosts resolved)</i>")

    # Out-of-scope block (pre-stage rejected + Stage 1 scrubbed + policy exclusions)
    pre_rejected = (
        [f"{r.normalized} ({r.reason})" for r in dom_manifest.rejected_by_policy]
        if dom_manifest and dom_manifest.rejected_by_policy
        else []
    )
    policy_oos = list(scope_snap.out_of_scope_hosts) if scope_snap and scope_snap.out_of_scope_hosts else []

    lines.append("")
    lines.append(
        f"<b>🚫 OUT-OF-SCOPE GUARD</b>  "
        f"<i>[scrubbed: {len(removed_oos)} • pre-filtered: {len(pre_rejected)}]</i>"
    )
    if removed_oos:
        for h in removed_oos[:12]:
            lines.append(f"  ✗ <code>{esc(h)}</code> <i>(removed from Stage 1)</i>")
        if len(removed_oos) > 12:
            lines.append(f"  <i>... +{len(removed_oos) - 12} more in scope_result.json</i>")
    if pre_rejected:
        for item in pre_rejected[:8]:
            lines.append(f"  ✗ <code>{esc(item)}</code> <i>(blocked pre-stage)</i>")
    if policy_oos and not removed_oos:
        lines.append(
            f"  🛡️ Active exclusion rules: "
            + ", ".join(f"<code>{esc(x)}</code>" for x in policy_oos[:6])
        )
    if not removed_oos and not pre_rejected and not policy_oos:
        lines.append("  🛡️ <i>Clean perimeter — 0 out-of-scope hits</i>")

    # Rewards / Spoils of War block
    lines.append("")
    lines.append("<b>🪙 SPOILS / REWARDS INTEL</b>")
    lines.extend(_format_rewards_lines(scope_snap))

    # AI recon intel (only when triage produced verdicts this run)
    if ai_intel:
        lines.append("")
        lines.append("<b>🤖 AI RECON INTEL</b>")
        for base, notes in list(ai_intel.items())[:8]:
            for note in notes[:2]:
                lines.append(f"  • <code>{esc(base)}</code> — <i>{esc(note)}</i>")

    lines.append("")
    lines.append("ᚺ <i>Handing off full_scope.txt to Stage 02 (httpx) — Skál!</i>")
    return "\n".join(lines)


# -----------------------------------------------------------------------------
# Stage entry point
# -----------------------------------------------------------------------------

def run_stage(
    runner: Runner,
    domains_file: Path,
    run_dir: Path,
    cfg: dict,
    force: bool = False,
) -> Path:
    """
    Run Stage 1. Returns path to full_scope.txt.

    Reads run_dir/domains.json and run_dir/scope.json when present (falling
    back to domains_file when run standalone). Runs each enumeration tool
    sequentially across wildcard entries ("*.domain"), leaves literal hosts
    unexpanded for individual downstream scanning, removes any out-of-scope
    matches before saving, writes per-tool per-domain JSON files under
    <run_dir>/<tool>/<domain>_output.json, and sends a Telegram Raven Scout
    Dispatch if Telegram is configured.
    """
    t_stage_start = time.time()
    run_dir = Path(run_dir)
    full_scope_path = run_dir / ARTIFACTS["full_scope"]
    result_path = run_dir / ARTIFACTS["scope_result"]
    input_scope_path = run_dir / ARTIFACTS["input_scope"]

    # Idempotent skip
    if full_scope_path.exists() and not force:
        runner.log_event(
            "scope", "all", "skip",
            reason="output exists",
            path=str(full_scope_path),
        )
        return full_scope_path

    # --- 1. Load pre-stage manifests (domains.json + scope.json) -----------
    scope_snap = _load_scope_snapshot(run_dir)
    wildcards, regular, source_label, dom_manifest = _load_targets(
        run_dir, Path(domains_file)
    )

    if not wildcards and not regular:
        raise ValueError(f"no valid target entries found in {source_label}")

    program_name = _program_name_from(scope_snap, dom_manifest, run_dir)
    ai_intel: dict[str, list[str]] = {}

    # Persist the normalized input scope for provenance
    _write_text_atomic(
        input_scope_path,
        "\n".join(wildcards + regular) + "\n",
    )

    wildcard_entries: dict[str, ScopeEntry] = {}
    wildcard_discovered: dict[str, list[str]] = {}
    for wc in wildcards:
        wildcard_entries[wc] = ScopeEntry(raw=wc, normalized=wc, is_wildcard=True)
        wildcard_discovered[wc] = []

    amass_enabled = bool(cfg.get("scope", {}).get("amass", {}).get("enabled", False))
    crtsh_enabled = bool(cfg.get("scope", {}).get("crtsh", {}).get("enabled", True))
    bruteforce_enabled = bool(
        cfg.get("scope", {}).get("dns_bruteforce", {}).get("enabled", False)
    )
    bruteforce_wordlist = (
        Path(cfg.get("paths", {}).get("wordlists", {}).get("subdomains", ""))
        if bruteforce_enabled
        else None
    )

    tool_outputs: dict[str, dict[str, str]] = {"subfinder": {}, "amass": {}, "crtsh": {}, "dnsx": {}}
    tool_stats: dict[str, dict[str, Any]] = {
        "subfinder": {"enabled": True, "attempted": 0, "succeeded": 0, "failed": 0, "found": 0, "errors": []},
        "amass": {"enabled": amass_enabled, "attempted": 0, "succeeded": 0, "failed": 0, "found": 0, "errors": []},
        "crtsh": {"enabled": crtsh_enabled, "attempted": 0, "succeeded": 0, "failed": 0, "found": 0, "errors": []},
        "dnsx": {"enabled": bruteforce_enabled, "attempted": 0, "succeeded": 0, "failed": 0, "found": 0, "errors": []},
    }
    all_removed_oos: list[str] = []

    # --- 2. Tool #1: subfinder (sequentially across every wildcard) --------
    for wc in wildcards:
        base = wildcard_base(wc)
        sf_hosts, sf_oos, sf_meta = _run_subfinder(runner, base, cfg, scope_snap)
        tool_outputs["subfinder"][base] = sf_meta["output_path"]
        tool_stats["subfinder"]["attempted"] += 1
        tool_stats["subfinder"]["found"] += len(sf_hosts)
        if sf_meta["ok"]:
            tool_stats["subfinder"]["succeeded"] += 1
        else:
            tool_stats["subfinder"]["failed"] += 1
            tool_stats["subfinder"]["errors"].append(f"{base}: {sf_meta.get('error', 'failed')}")
        all_removed_oos.extend(sf_oos)
        wildcard_discovered[wc].extend(sf_hosts)
        runner.log_event(
            "scope", wc, "tool_done",
            tool="subfinder",
            base=base,
            kept=len(sf_hosts),
            removed_out_of_scope=len(sf_oos),
            output=sf_meta["output_path"],
        )
        _triage_tool(runner, cfg, program_name, "subfinder", base, sf_hosts, sf_oos, run_dir, ai_intel)

    # --- 3. Tool #2: amass (optional, sequentially across every wildcard) --
    if amass_enabled:
        for wc in wildcards:
            base = wildcard_base(wc)
            am_hosts, am_oos, am_meta = _run_amass(runner, base, cfg, scope_snap)
            tool_outputs["amass"][base] = am_meta["output_path"]
            tool_stats["amass"]["attempted"] += 1
            tool_stats["amass"]["found"] += len(am_hosts)
            if am_meta["ok"]:
                tool_stats["amass"]["succeeded"] += 1
            else:
                tool_stats["amass"]["failed"] += 1
                tool_stats["amass"]["errors"].append(f"{base}: {am_meta.get('error', 'failed')}")
            all_removed_oos.extend(am_oos)
            existing = set(wildcard_discovered[wc])
            wildcard_discovered[wc].extend(h for h in am_hosts if h not in existing)
            runner.log_event(
                "scope", wc, "tool_done",
                tool="amass",
                base=base,
                kept=len(am_hosts),
                removed_out_of_scope=len(am_oos),
                output=am_meta["output_path"],
            )
            _triage_tool(runner, cfg, program_name, "amass", base, am_hosts, am_oos, run_dir, ai_intel)

    # --- 3b. crt.sh passive CT fallback (only when earlier sources came up thin) ---
    if crtsh_enabled:
        threshold = int(cfg.get("scope", {}).get("crtsh", {}).get("fallback_threshold", 20))
        for wc in wildcards:
            base = wildcard_base(wc)
            if len(wildcard_discovered[wc]) >= threshold:
                continue
            cs_hosts, cs_oos, cs_meta = _run_crtsh(runner, base, cfg, scope_snap)
            tool_outputs["crtsh"][base] = cs_meta["output_path"]
            tool_stats["crtsh"]["attempted"] += 1
            tool_stats["crtsh"]["found"] += len(cs_hosts)
            if cs_meta["ok"]:
                tool_stats["crtsh"]["succeeded"] += 1
            else:
                tool_stats["crtsh"]["failed"] += 1
                tool_stats["crtsh"]["errors"].append(f"{base}: {cs_meta.get('error', 'failed')}")
            all_removed_oos.extend(cs_oos)
            existing = set(wildcard_discovered[wc])
            wildcard_discovered[wc].extend(h for h in cs_hosts if h not in existing)
            _triage_tool(runner, cfg, program_name, "crtsh", base, cs_hosts, cs_oos, run_dir, ai_intel)

    # --- 4. Tool #3: dnsx bruteforce fallback (conditional, sequential) ----
    if bruteforce_enabled and bruteforce_wordlist:
        for wc in wildcards:
            base = wildcard_base(wc)
            if not _should_run_bruteforce(len(wildcard_discovered[wc]), cfg):
                continue
            bf_hosts, bf_oos, bf_meta = _run_dns_bruteforce(
                runner, base, cfg, bruteforce_wordlist, scope_snap
            )
            tool_outputs["dnsx"][base] = bf_meta["output_path"]
            tool_stats["dnsx"]["attempted"] += 1
            tool_stats["dnsx"]["found"] += len(bf_hosts)
            if bf_meta["ok"]:
                tool_stats["dnsx"]["succeeded"] += 1
            else:
                tool_stats["dnsx"]["failed"] += 1
                tool_stats["dnsx"]["errors"].append(f"{base}: {bf_meta.get('error', 'failed')}")
            all_removed_oos.extend(bf_oos)
            existing = set(wildcard_discovered[wc])
            wildcard_discovered[wc].extend(h for h in bf_hosts if h not in existing)
            runner.log_event(
                "scope", wc, "tool_done",
                tool="dnsx",
                base=base,
                kept=len(bf_hosts),
                removed_out_of_scope=len(bf_oos),
                output=bf_meta["output_path"],
            )
            _triage_tool(runner, cfg, program_name, "dnsx", base, bf_hosts, bf_oos, run_dir, ai_intel)

    # --- 5. Assemble wildcard & literal entries + suspect / OOS checks -----
    allowed_bases = [wildcard_base(w) for w in wildcards] + regular
    flag_suspects = bool(cfg.get("scope", {}).get("flag_suspect_hosts", True))

    scope_entries: list[ScopeEntry] = []
    all_hosts: list[str] = []
    suspect_hosts: list[str] = []

    for wc in wildcards:
        entry = wildcard_entries[wc]
        entry.expanded = dedupe_preserve_order(wildcard_discovered[wc])
        if flag_suspects:
            for h in entry.expanded:
                if not _is_in_allowed_bases(h, allowed_bases):
                    suspect_hosts.append(h)
        all_hosts.extend(entry.expanded)
        scope_entries.append(entry)

    # Literal hosts (non-wildcard) are NOT expanded — verified against OOS only
    kept_literals, literal_oos = _filter_out_of_scope(regular, scope_snap)
    all_removed_oos.extend(literal_oos)
    for host in kept_literals:
        scope_entries.append(ScopeEntry(raw=host, normalized=host, is_wildcard=False))
        all_hosts.append(host)

    # --- 6. Final normalize, out-of-scope scrub, dedupe, sort --------------
    cleaned = []
    for h in all_hosts:
        n = normalize_domain(h)
        if n and is_valid_domain(n):
            cleaned.append(n)

    deduped_clean = dedupe_preserve_order(cleaned)
    final_in_scope, final_oos = _filter_out_of_scope(deduped_clean, scope_snap)
    all_removed_oos.extend(final_oos)

    final_hosts = sorted(final_in_scope)
    unique_removed_oos = sorted(dedupe_preserve_order(all_removed_oos))
    unique_suspects = dedupe_preserve_order(suspect_hosts)

    # --- 7. Write full_scope.txt (the Stage 2 contract) --------------------
    _write_text_atomic(
        full_scope_path,
        "\n".join(final_hosts) + ("\n" if final_hosts else ""),
    )

    # --- 8. Write scope_result.json (full provenance) ----------------------
    duration_s = round(time.time() - t_stage_start, 2)
    result = ScopeResult(
        domains_file=source_label,
        input_scope=scope_entries,
        full_scope=final_hosts,
    )
    result_dict = result.model_dump()
    result_dict["scope_policy_enforced"] = bool(scope_snap and scope_snap.enforced)
    result_dict["tool_outputs"] = {k: v for k, v in tool_outputs.items() if v}
    result_dict["tool_stats"] = tool_stats
    result_dict["metrics"] = {
        "wildcards_input": len(wildcards),
        "regular_input": len(regular),
        "wildcards_processed": len(wildcards),
        "wildcards_failed": tool_stats["subfinder"]["failed"],
        "discovered_subfinder": tool_stats["subfinder"]["found"],
        "discovered_amass": tool_stats["amass"]["found"],
        "discovered_bruteforce": tool_stats["dnsx"]["found"],
        "removed_out_of_scope_count": len(unique_removed_oos),
        "removed_out_of_scope": unique_removed_oos,
        "full_scope_total": len(final_hosts),
        "suspect_hosts": unique_suspects,
        "duration_seconds": duration_s,
    }
    _write_json_atomic(result_path, result_dict)

    # --- 9. Summary log -----------------------------------------------------
    runner.log_event(
        "scope", "all", "complete",
        source=source_label,
        wildcards=len(wildcards),
        regular=len(regular),
        full_scope=len(final_hosts),
        removed_out_of_scope=len(unique_removed_oos),
        suspects=len(unique_suspects),
        duration=duration_s,
        output=str(full_scope_path),
    )

    # --- 10. Telegram Raven Scout Dispatch (best-effort) -------------------
    if notifier.is_configured(cfg):
        dispatch = format_scope_telegram_dispatch(
            run_dir=run_dir,
            scope_snap=scope_snap,
            dom_manifest=dom_manifest,
            tool_stats=tool_stats,
            wildcards=wildcards,
            literals=regular,
            final_hosts=final_hosts,
            removed_oos=unique_removed_oos,
            duration_s=duration_s,
            ai_intel=ai_intel,
        )
        notifier.send_telegram(cfg, dispatch, parse_mode="HTML", runner=runner, stage="scope")

    return full_scope_path
