#!/usr/bin/env python3
"""
Ragnarök — ragnarok.py
Valhalla Security Labs

Orchestrator for the Ragnarök bug bounty pipeline.

Canonical stage order (NEVER deviates, regardless of --services input order):
    scope -> httpx -> nmap -> ffuf -> nikto -> nuclei -> zap
          -> sqli -> ssrf -> xss -> idor -> rce

Experimental stages (bizlogic, bfla, oauth / stages 13-15) are NOT part of a
bare "--services all" run. They are runnable explicitly and self-skip cleanly
until their stage module ships a run_stage().

The Android APK auditor ("android", stages/stage00_android.py) is also NOT part
of the canonical chain — it doesn't depend on domains/live hosts at all, so it
is never auto-included by a bare "--services all". It only runs when you pass
--apk <file> (auto-added, first) or explicitly list it in --services.

Run directory layout:
    runs/<target_slug>/<YYYYMMDD_HHMMSS>/
        scope.json         # immutable pre-stage policy snapshot
        domains.json       # normalized, deduplicated, policy-filtered targets
        full_scope.txt     # Stage 1 expanded host list
        live_scope.json    # Stage 2 live hosts
        events.jsonl       # redacted machine-readable audit log
        ragnarok.log       # redacted human-readable log
    runs/<target_slug>/latest -> <YYYYMMDD_HHMMSS>

This script also owns the secrets/management CLI (--claude-api,
--set-telegram-bot, --set-bbp-*, --set-mail, --show-config, --test-ai,
--test-telegram, etc.) — all of which write to the user's LOCAL,
gitignored values.yaml/values.json, never to config.yaml. See
values.yaml.example and lib/values_store.py for how that split works.

--scope <policy.md|policy.json> is completely optional. Without it,
Ragnarök writes scope.json with {"enforced": false} and runs normally.
With it:
- a .md/.txt is converted to a sibling <name>.program.json and the run
    STOPS there — a freshly generated file always starts human_reviewed:
    false, and there is no flag that skips that check (see
    lib/program_loader.py for why).
- a .json is loaded and enforced (lib.program_loader.enforce): if the
    policy prohibits automated tooling, the run refuses outright, every
    stage, not just the AI ones.
- once enforced, domains.json is pre-filtered BEFORE Stage 1 runs, and
    full_scope.txt is filtered again after Stage 1 expansion so every
    downstream stage automatically respects the program's scope.

Stage modules are imported LAZILY (only when a stage actually runs), so
--help and every management command stay fast and dependency-light.
"""

from __future__ import annotations

import argparse
import importlib
import itertools
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

import yaml

from lib import identity
from lib import ledger
from lib import values_store as vstore
from lib.program_loader import (
    ScopeViolation,
    derive_domains_from_program,
    derive_target_slug,
    enforce,
    filter_hosts_with_reasons,
    load_program_profile,
    materialize_run_manifests,
    parse_program_markdown,
    program_json_from_markdown,
    program_profile_path,
    save_program_profile,
    slugify,
)
from lib.runner import Runner
from lib.schema import ARTIFACTS


# -----------------------------------------------------------------------------
# Stage registry — single source of truth for ordering, dependencies, display,
# dispatch target, and which pipeline artifact each stage consumes.
#
# NOTE: stage modules are referenced by dotted path and imported lazily in
# run_stage_dispatch(), so this file imports NO stage (and none of their heavy
# deps like `requests`) until a stage actually runs.
# -----------------------------------------------------------------------------

# input kinds: "domains" (domains.txt), "full_scope", "live_scope", "apk"
_STAGE_SPECS: dict[str, dict] = {
    "android":  {"module": "stages.stage00_android",               "input": "apk",        "dep": None,    "experimental": False, "optional": True},
    "scope":    {"module": "stages.stage01_scope",                 "input": "domains",    "dep": None,    "experimental": False, "optional": False},
    "httpx":    {"module": "stages.stage02_httpx",                 "input": "full_scope", "dep": "scope", "experimental": False, "optional": False},
    "nmap":     {"module": "stages.stage03_nmap",                  "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "ffuf":     {"module": "stages.stage04_ffuf",                  "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "nikto":    {"module": "stages.stage05_nikto",                 "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "nuclei":   {"module": "stages.stage06_nuclei",                "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "zap":      {"module": "stages.stage07_zap",                   "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "sqli":     {"module": "stages.stage08_sqli",                  "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "ssrf":     {"module": "stages.stage09_ssrf",                  "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "xss":      {"module": "stages.stage10_xss",                   "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "idor":     {"module": "stages.stage11_idor",                  "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "rce":      {"module": "stages.stage12_rce",                   "input": "live_scope", "dep": "httpx", "experimental": False, "optional": False},
    "bizlogic": {"module": "stages.stage13_business_logic_flaw",   "input": "live_scope", "dep": "httpx", "experimental": True,  "optional": True},
    "bfla":     {"module": "stages.stage14_bfla",                  "input": "live_scope", "dep": "httpx", "experimental": True,  "optional": True},
    "oauth":    {"module": "stages.stage15_oath_misconfiguration", "input": "live_scope", "dep": "httpx", "experimental": True,  "optional": True},
}

# Canonical web pipeline (what a bare "--services all" runs, in this order).
CANONICAL_ORDER = ["scope", "httpx", "nmap", "ffuf", "nikto", "nuclei", "zap",
                   "sqli", "ssrf", "xss", "idor", "rce"]

# Experimental stages: runnable only when named explicitly in --services.
EXPERIMENTAL_ORDER = ["bizlogic", "bfla", "oauth"]

# "android" is a known stage but deliberately standalone (needs --apk).
ALL_KNOWN_STAGES = ["android"] + CANONICAL_ORDER + EXPERIMENTAL_ORDER

STAGE_DEPS = {name: spec["dep"] for name, spec in _STAGE_SPECS.items()}

STAGE_LABELS = {
    "android":  "APK Audit",
    "scope":    "Scope Expansion",
    "httpx":    "Live Host Discovery",
    "nmap":     "Port & Service Scan",
    "ffuf":     "URL Inventory",
    "nikto":    "Nikto Web Scan",
    "nuclei":   "Nuclei Templates",
    "zap":      "ZAP Active Scan",
    "sqli":     "SQL Injection Audit",
    "ssrf":     "SSRF Audit",
    "xss":      "XSS Audit",
    "idor":     "Insecure Direct Object Audit",
    "rce":      "Remote Code Execution Audit",
    "bizlogic": "Business Logic Audit",
    "bfla":     "Broken Function-Level Auth",
    "oauth":    "OAuth Misconfiguration",
}

STAGE_LABELS_SHORT = {
    "android":  "APK",
    "scope":    "Scope",
    "httpx":    "Httpx",
    "nmap":     "Nmap",
    "ffuf":     "Ffuf",
    "nikto":    "Nikto",
    "nuclei":   "Nuclei",
    "zap":      "Zap",
    "sqli":     "Sqli",
    "ssrf":     "Ssrf",
    "xss":      "Xss",
    "idor":     "Idor",
    "rce":      "Rce",
    "bizlogic": "BizLgc",
    "bfla":     "BFLA",
    "oauth":    "OAuth",
}

STAGE_RUNES = {
    "android":  "ᛗ",
    "scope":    "ᛋ",
    "httpx":    "ᚺ",
    "nmap":     "ᚾ",
    "ffuf":     "ᚠ",
    "nikto":    "ᚲ",
    "nuclei":   "ᚢ",
    "zap":      "ᛉ",
    "sqli":     "ᛏ",
    "ssrf":     "ᛊ",
    "xss":      "ᛪ",
    "idor":     "ᛁ",
    "rce":      "ᚱ",
    "bizlogic": "ᛒ",
    "bfla":     "ᚨ",
    "oauth":    "ᛟ",
}


# -----------------------------------------------------------------------------
# Rich imports (degrade gracefully if missing)
# -----------------------------------------------------------------------------

try:
    from rich.console import Console
    from rich.live import Live
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.console import Group
    from rich.align import Align
    from rich import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


# -----------------------------------------------------------------------------
# Palette — hex colors only (no theme, no parsing ambiguity)
# -----------------------------------------------------------------------------

PALETTE = {
    "purple":  "#9D4EDD",
    "red":     "#FF3B5C",
    "green":   "#3DDC84",
    "blue":    "#4A9EFF",
    "yellow":  "#FFD23F",
    "orange":  "#FF7A1A",
    "pink":    "#FF6EC7",
    "cyan":    "#3DF5FF",
    "dim":     "#6B6B7B",
    "gold":    "#E8B339",
    "ice":     "#BFE9FF",
    "blood":   "#C1121F",
    "white":   "#FFFFFF",
}

# Color cycle used by the animated banner + title bar.
CYCLE_COLORS = ["purple", "blue", "cyan", "ice", "green", "gold", "orange", "red", "pink"]

# Braille spinner frames for running stages.
SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

# Honor NO_COLOR convention.
_NO_COLOR = bool(os.environ.get("NO_COLOR"))


def c(name: str, bold: bool = False) -> str:
    if _NO_COLOR:
        return "bold" if bold else ""
    hex_c = PALETTE.get(name, PALETTE["white"])
    return f"bold {hex_c}" if bold else hex_c


# -----------------------------------------------------------------------------
# Responsive terminal sizing
# -----------------------------------------------------------------------------

def current_terminal_size() -> tuple[int, int]:
    try:
        size = shutil.get_terminal_size(fallback=(80, 24))
        return size.columns, size.lines
    except Exception:
        return 80, 24


def terminal_tier(width: int) -> str:
    if width >= 100:
        return "full"
    if width >= 70:
        return "compact"
    if width >= 40:
        return "mini"
    return "micro"


STATUS_ICONS = {
    "running": ("● running", "yellow"),
    "done":    ("✓ done", "green"),
    "error":   ("✗ error", "red"),
    "skipped": ("⊘ skipped", "dim"),
    "pending": ("○ pending", "dim"),
}

STATUS_ICONS_SHORT = {
    "running": ("●", "yellow"),
    "done":    ("✓", "green"),
    "error":   ("✗", "red"),
    "skipped": ("⊘", "dim"),
    "pending": ("○", "dim"),
}


def _status_icon(status: str, tier: str) -> tuple[str, str]:
    table_ = STATUS_ICONS_SHORT if tier in ("mini", "micro") else STATUS_ICONS
    return table_.get(status, table_["pending"])


def _stage_label(stage: str, tier: str) -> str:
    return STAGE_LABELS_SHORT[stage] if tier in ("mini", "micro") else STAGE_LABELS[stage]


# -----------------------------------------------------------------------------
# Banner — scales from full ASCII art down to a single line, with an optional
# animated line-by-line reveal.
# -----------------------------------------------------------------------------

BANNER_ART_FULL = r"""
 ██████╗  █████╗  ██████╗ ███╗   ██╗ █████╗ ██████╗  ██████╗ ██╗  ██╗
 ██╔══██╗██╔══██╗██╔════╝ ████╗  ██║██╔══██╗██╔══██╗██╔═══██╗██║ ██╔╝
 ██████╔╝███████║██║  ███╗██╔██╗ ██║███████║██████╔╝██║   ██║█████╔╝
 ██╔══██╗██╔══██║██║   ██║██║╚██╗██║██╔══██║██╔══██╗██║   ██║██╔═██╗
 ██║  ██║██║  ██║╚██████╔╝██║ ╚████║██║  ██║██║  ██║╚██████╔╝██║  ██╗
 ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
        ᚱ ᚨ ᚷ ᚾ ᚨ ᚱ ᛟ ᚲ  ·  the twilight of the vulnerable
"""

BANNER_SUBTITLE_FULL = [
    ("⚔  V A L H A L L A   S E C U R I T Y   L A B S  ⚔", "gold"),
    ("Automated Bug Bounty Pipeline & Reconnaissance Orchestrator", "ice"),
    ("WEB https://valhallasecuritylabs.com   ·   GIT github.com/BeardedVikingTX", "dim"),
    ('"Skál — and may your findings be plenty"', "cyan"),
]

BANNER_ART_COMPACT = r"""
╔════════════════════════════════════════╗
║        ⚔   R A G N A R Ö K   ⚔          ║
║      Valhalla Security Labs             ║
║   recon → audit → report · in scope     ║
╚════════════════════════════════════════╝
"""


def render_banner(console, tier: str, animate: bool = True) -> None:
    if tier == "full":
        lines = [ln for ln in BANNER_ART_FULL.splitlines() if ln != ""]
        for i, line in enumerate(lines):
            color_name = CYCLE_COLORS[i % len(CYCLE_COLORS)]
            console.print(line, style=c(color_name, bold=True), highlight=False)
            if animate:
                time.sleep(0.02)
        console.print()
        for text, color_name in BANNER_SUBTITLE_FULL:
            console.print(Align.center(Text(text, style=c(color_name, bold=(color_name == "gold")))), highlight=False)
            if animate:
                time.sleep(0.02)
        return

    if tier == "compact":
        lines = [ln for ln in BANNER_ART_COMPACT.splitlines() if ln != ""]
        for i, line in enumerate(lines):
            color_name = CYCLE_COLORS[i % len(CYCLE_COLORS)]
            console.print(line, style=c(color_name, bold=True), highlight=False)
            if animate:
                time.sleep(0.02)
        return

    console.print("⚔ RAGNARÖK — Valhalla Security Labs ⚔", style=c("gold", bold=True), highlight=False)


# -----------------------------------------------------------------------------
# Custom --help renderer (Rich-styled with clean plain-text fallback)
# -----------------------------------------------------------------------------

_HELP_RUN_FLAGS = [
    ("--domains FILE", "Path to domains.txt (required for pipeline runs)."),
    ("--scope FILE", "Policy .md/.txt → parse & save a program profile under runs/<slug>/ (then review)."),
    ("--program NAME", "Run a saved program by name (domains derived from its scope; no --domains needed)."),
    ("--target NAME", "Override target folder slug for runs/<target>/<timestamp>/."),
    ("--services LIST", "Comma-separated stages (default: all). Order always stays canonical."),
    ("--apk FILE", "Path to an .apk file (auto-adds the standalone 'android' stage first)."),
    ("--run-dir DIR", "Reuse an existing run directory (resume or re-run individual stages)."),
    ("--profile MODE", "Rate/timing override: stealth | balanced | aggressive."),
    ("--ai MODE", "AI override: auto | true | false ('true' errors if no key/balance)."),
    ("--force", "Re-run stages even if their output artifacts already exist."),
    ("--no-hud", "Disable the live Rich HUD (plain timestamped logging only)."),
    ("--no-anim", "Keep the HUD but skip the boot animation / spinners."),
    ("--config FILE", "Path to config.yaml (default: config.yaml)."),
    ("-h, --help", "Show this guide and exit."),
]

_HELP_MGMT_FLAGS = [
    ("--init-values", "Create ~/.config/ragnarok/values.yaml from values.yaml.example (chmod 600)."),
    ("--claude-api KEY", "Store Anthropic API key (alias: --set-ai-api KEY)."),
    ("--set-balance USD", "Seed local AI spend ledger after checking Anthropic Console."),
    ("--test-ai", "Probe configured Anthropic key and report ledger tier/balance."),
    ("--set-telegram-bot TOKEN CHAT", "Store Telegram bot token + chat ID for notifications."),
    ("--test-telegram", "Send a test notification via the configured Telegram bot."),
    ("--set-bbp-ho USER", "Set active platform to HackerOne (also: --set-bbp-bc, -int, -ywh)."),
    ("--set-bbp-custom USER HDR", "Set a custom research header name and username."),
    ("--show-bbp", "Show active bug bounty platform and injected research header."),
    ("--set-mail HOST USER PASS", "Store IMAP/mail credentials for test-account registration."),
    ("--set-zap-auth USER PASS", "Store test-account credentials for authenticated ZAP scans."),
    ("--set-mobsf-api KEY", "Store MobSF API key for the Android APK auditor stage."),
    ("--show-config", "Print merged config.yaml + values.yaml with all secrets redacted."),
    ("--show-values-path", "Print the active local values file path."),
    ("--show-program FILE", "Inspect a converted .program.json (scope, restrictions, rewards)."),
]

_HELP_EXAMPLES = [
    ("First-time setup", "python3 ragnarok.py --init-values && python3 ragnarok.py --set-bbp-ho <handle>"),
    ("Convert & review policy", "python3 ragnarok.py --scope program.md --domains domains.txt"),
    ("Inspect parsed policy", "python3 ragnarok.py --show-program program.program.json"),
    ("Run with enforced scope", "python3 ragnarok.py --scope program.program.json --domains domains.txt"),
    ("Plain run (no policy)", "python3 ragnarok.py --domains domains.txt --target my_target --profile stealth"),
    ("Resume a single stage", "python3 ragnarok.py --domains domains.txt --run-dir runs/<target>/latest --services httpx,nuclei"),
    ("Android APK + web run", "python3 ragnarok.py --domains domains.txt --apk app-release.apk"),
]


def render_help(use_rich: bool = True) -> None:
    """Display a structured, operator-friendly --help guide."""
    if use_rich and HAS_RICH and sys.stdout.isatty():
        console = Console(highlight=False)
        cols, _ = current_terminal_size()
        tier = terminal_tier(cols)
        render_banner(console, "compact" if tier in ("full", "compact") else "mini", animate=False)
        console.print(
            "[bold]Usage:[/] python3 ragnarok.py --domains <domains.txt> [options]\n"
            "       python3 ragnarok.py <management-flag> [args]\n",
            style=c("white"),
        )

        chain = " → ".join(f"[{PALETTE['cyan']}]{STAGE_RUNES[s]} {s}[/]" for s in CANONICAL_ORDER)
        exp = ", ".join(EXPERIMENTAL_ORDER)
        console.print(
            Panel.fit(
                f"{chain}\n"
                f"[{PALETTE['dim']}]Experimental (opt-in via --services):[/] "
                f"[{PALETTE['orange']}]{exp}[/] [{PALETTE['dim']}](self-skip until implemented)[/]\n"
                f"[{PALETTE['dim']}]Standalone:[/] [{PALETTE['gold']}]{STAGE_RUNES['android']} android[/] "
                f"[{PALETTE['dim']}](runs first only when --apk <file> is passed or listed in --services)[/]\n"
                f"[{PALETTE['dim']}]Run layout:[/] runs/<target_slug>/<YYYYMMDD_HHMMSS>/  "
                f"[{PALETTE['dim']}](+ scope.json, domains.json, events.jsonl, ragnarok.log, latest symlink)[/]",
                title=f"[{PALETTE['gold']}]Canonical Pipeline[/]",
                border_style=c("purple"),
            )
        )

        run_tbl = Table(title="Pipeline Run Options", title_style=c("cyan", bold=True),
                        border_style=c("blue"), box=box.ROUNDED, show_header=True,
                        header_style=c("gold", bold=True))
        run_tbl.add_column("Flag", style=c("green", bold=True), no_wrap=True)
        run_tbl.add_column("Description", style=c("white"))
        for flag, desc in _HELP_RUN_FLAGS:
            run_tbl.add_row(flag, desc)
        console.print(run_tbl)

        mgmt_tbl = Table(title="Secrets & Management CLI  (writes to ~/.config/ragnarok/values.yaml, never config.yaml)",
                         title_style=c("cyan", bold=True), border_style=c("purple"),
                         box=box.ROUNDED, show_header=True, header_style=c("gold", bold=True))
        mgmt_tbl.add_column("Flag", style=c("yellow", bold=True), no_wrap=True)
        mgmt_tbl.add_column("Description", style=c("white"))
        for flag, desc in _HELP_MGMT_FLAGS:
            mgmt_tbl.add_row(flag, desc)
        console.print(mgmt_tbl)

        ex_lines = [f"[{PALETTE['gold']}]{label:24s}[/]  [{PALETTE['cyan']}]{cmd}[/]"
                    for label, cmd in _HELP_EXAMPLES]
        console.print(Panel.fit("\n".join(ex_lines),
                                title=f"[{PALETTE['gold']}]Quick Start Examples[/]",
                                border_style=c("green")))
        return

    # Plain-text fallback
    lines = [
        "Ragnarök — Automated Bug Bounty Pipeline (Valhalla Security Labs)",
        "",
        "Usage:",
        "  python3 ragnarok.py --domains <domains.txt> [options]",
        "  python3 ragnarok.py <management-flag> [args]",
        "",
        "Canonical Pipeline Order:",
        "  " + " -> ".join(CANONICAL_ORDER),
        "  Experimental (opt-in): " + ", ".join(EXPERIMENTAL_ORDER),
        "  Standalone: android (runs first only when --apk <file> is provided)",
        "",
        "Run Directory Layout:",
        "  runs/<target_slug>/<YYYYMMDD_HHMMSS>/  (latest symlink updated automatically)",
        "  Pre-stage manifests: scope.json, domains.json",
        "",
        "Pipeline Run Options:",
    ]
    for flag, desc in _HELP_RUN_FLAGS:
        lines.append(f"  {flag:<30s} {desc}")
    lines.append("")
    lines.append("Secrets & Management CLI (stored locally in ~/.config/ragnarok/values.yaml):")
    for flag, desc in _HELP_MGMT_FLAGS:
        lines.append(f"  {flag:<30s} {desc}")
    lines.append("")
    lines.append("Quick Start Examples:")
    for label, cmd in _HELP_EXAMPLES:
        lines.append(f"  {label + ':':<26s} {cmd}")
    print("\n".join(lines))


# -----------------------------------------------------------------------------
# Argument parsing & stage resolution
# -----------------------------------------------------------------------------

def parse_stages(raw: Optional[str], apk_requested: bool) -> list[str]:
    """
    Resolve --services into an ordered stage list.

      raw is None/"all":
        -> CANONICAL_ORDER, with "android" PREPENDED only if apk_requested.
           Experimental stages are never part of a bare "all".
      raw given:
        -> explicit stages, re-sorted into canonical order (android first if
           present, then canonical web stages, then experimental stages).
    """
    if not raw or raw.strip().lower() == "all":
        stages = list(CANONICAL_ORDER)
        if apk_requested:
            stages = ["android"] + stages
        return stages

    requested_raw = [s.strip().lower() for s in raw.split(",") if s.strip()]
    unknown = [s for s in requested_raw if s not in ALL_KNOWN_STAGES]
    if unknown:
        print(f"Unknown stage(s): {', '.join(unknown)}", file=sys.stderr)
        print(f"Valid stages: {', '.join(ALL_KNOWN_STAGES)}", file=sys.stderr)
        sys.exit(2)

    requested = set(requested_raw)
    ordered: list[str] = []
    if "android" in requested:
        ordered.append("android")
    ordered += [s for s in CANONICAL_ORDER if s in requested]
    ordered += [s for s in EXPERIMENTAL_ORDER if s in requested]
    return ordered


def _required_artifact_for(stage: str) -> Optional[str]:
    """Which run-dir artifact a stage needs to already exist (if any)."""
    spec = _STAGE_SPECS.get(stage, {})
    inp = spec.get("input")
    if inp == "full_scope":
        return ARTIFACTS["full_scope"]
    if inp == "live_scope":
        return ARTIFACTS["live_scope"]
    return None


def check_dependencies(stages: list[str], run_dir: Path) -> tuple[bool, list[str]]:
    missing: list[str] = []
    for stage in stages:
        dep = STAGE_DEPS.get(stage)
        if dep is None or dep in stages:
            continue
        artifact_name = _required_artifact_for(stage)
        if artifact_name is None:
            continue
        artifact = run_dir / artifact_name
        if not artifact.exists():
            missing.append(
                f"Stage '{stage}' needs '{dep}' (missing {artifact.name} "
                f"in {run_dir}). Add '{dep}' to --services or run it first."
            )
    return (len(missing) == 0), missing


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ragnarok",
        description="Ragnarök — Automated Bug Bounty Pipeline (Valhalla Security Labs)",
        add_help=False,
    )
    ap.add_argument("-h", "--help", action="store_true", help="Show this help guide and exit.")

    # --- Pipeline run flags -------------------------------------------------
    ap.add_argument("--domains", help="Path to domains.txt (required unless using a management flag below)")
    ap.add_argument(
        "--services",
        help="Comma-separated stages to run individually, e.g. --services nuclei or --services scope,httpx. "
             "Default: all (canonical web pipeline; add --apk to also run the android stage).",
    )
    ap.add_argument(
        "--scope", metavar="FILE",
        help="OPTIONAL. Path to a program policy (.md/.txt to convert, or an already-reviewed .program.json "
             "to enforce). Omit entirely for a plain run with no scope gating.",
    )
    ap.add_argument(
        "--program", metavar="NAME",
        help="Run a previously saved program profile by name (runs/<slug>/program.json, "
             "created by --scope <policy.md>). Domains are derived from the saved scope; "
             "--domains is not required.",
    )
    ap.add_argument(
        "--target", metavar="NAME",
        help="OPTIONAL. Override the target directory slug under runs/<target>/<timestamp>/.",
    )
    ap.add_argument(
        "--apk", metavar="FILE",
        help="OPTIONAL. Path to an .apk file for the android stage (stages/stage00_android.py). "
             "Auto-adds 'android' as the first stage of this run; has no effect otherwise.",
    )
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--run-dir", help="Reuse an existing run directory")
    ap.add_argument("--force", action="store_true", help="Re-run stages even if outputs exist")
    ap.add_argument("--no-hud", action="store_true", help="Disable the live HUD (plain logging only)")
    ap.add_argument("--no-anim", action="store_true", help="Keep the HUD but skip the boot animation and spinners")
    ap.add_argument(
        "--profile", choices=["stealth", "balanced", "aggressive"],
        help="Override profile.active for this run only (scales rate/timing across every stage).",
    )
    ap.add_argument(
        "--ai", choices=["auto", "true", "false"], default=None,
        help="Override AI mode for this run only. 'true' errors out if no key/balance is available.",
    )

    # --- Values-file management (secrets) -----------------------------------
    mgmt = ap.add_argument_group("secrets & values-file management")
    mgmt.add_argument("--init-values", action="store_true",
                      help="Create ~/.config/ragnarok/values.yaml from the committed template, if it doesn't exist yet.")
    mgmt.add_argument("--claude-api", metavar="KEY", help="Store your Anthropic API key (alias of --set-ai-api).")
    mgmt.add_argument("--set-ai-api", metavar="KEY", help="Store your Anthropic API key.")
    mgmt.add_argument("--set-balance", metavar="USD", type=float, help="Seed the local AI spend ledger after checking your real balance in the Anthropic Console.")
    mgmt.add_argument("--test-ai", action="store_true", help="Probe the configured Anthropic key and report ledger status.")

    mgmt.add_argument("--set-telegram-bot", nargs=2, metavar=("BOT_TOKEN", "CHAT_ID"), help="Store your own Telegram bot token + chat id.")
    mgmt.add_argument("--test-telegram", action="store_true", help="Send a test message via the configured Telegram bot.")

    mgmt.add_argument("--set-bbp-ho", metavar="USERNAME", help="Set active bug bounty platform to HackerOne with this research username.")
    mgmt.add_argument("--set-bbp-bc", metavar="USERNAME", help="Set active bug bounty platform to Bugcrowd with this research username.")
    mgmt.add_argument("--set-bbp-int", metavar="USERNAME", help="Set active bug bounty platform to Intigriti with this research username.")
    mgmt.add_argument("--set-bbp-ywh", metavar="USERNAME", help="Set active bug bounty platform to YesWeHack with this research username.")
    mgmt.add_argument("--set-bbp-custom", nargs=2, metavar=("USERNAME", "HEADER_NAME"), help="Set a custom research header name + username.")
    mgmt.add_argument("--show-bbp", action="store_true", help="Show the currently active bug bounty platform + username.")

    mgmt.add_argument("--set-mail", nargs=3, metavar=("HOST", "USERNAME", "PASSWORD"), help="Store mail credentials for test-account registration/verification.")
    mgmt.add_argument("--set-zap-auth", nargs=2, metavar=("USERNAME", "PASSWORD"), help="Store the test-account credentials ZAP uses for authenticated scans.")
    mgmt.add_argument("--set-mobsf-api", metavar="KEY", help="Store a MobSF API key for the APK auditor stage.")

    # --- Crawler bot-identity & email server (Stage-4 custom crawler) --------
    mgmt.add_argument("--set-email-address", metavar="ADDRESS", help="Store the crawler's inbox address (e.g. you@domain). Host is derived from the domain unless --set-email-host is given.")
    mgmt.add_argument("--set-email-password", metavar="PASSWORD", help="Store the inbox password in the chmod-600 vault ONLY (never echoed, never written to any artifact). Prefer setting this on your own machine.")
    mgmt.add_argument("--set-email-host", metavar="HOST", help="Override the IMAP/SMTP server host (default: the email address domain).")
    mgmt.add_argument("--set-email-in-imap", metavar="PORT", type=int, help="Store the IMAP (incoming) port, e.g. 993.")
    mgmt.add_argument("--set-email-smtp-port", metavar="PORT", type=int, help="Store the SMTP (outgoing) port, e.g. 465.")
    mgmt.add_argument("--set-phone", metavar="PHONE", help="Store the crawler bot-identity phone number used for form fields.")
    mgmt.add_argument("--set-bot-full-name", metavar="FULL_NAME", help="Store the crawler bot-identity full name; auto-split into first/middle/last for form fields.")

    mgmt.add_argument("--show-config", action="store_true", help="Print the fully resolved config (config.yaml + values merged), secrets redacted.")
    mgmt.add_argument("--show-values-path", action="store_true", help="Print where your local values file lives (or would be created).")
    mgmt.add_argument("--show-program", metavar="FILE", help="Print a human-readable summary of a converted .program.json (rewards, scope, restrictions) without running anything.")

    return ap


# -----------------------------------------------------------------------------
# Management command handlers — each returns (ok: bool, message: str) and
# NEVER touches the scan pipeline. All writes go to values.yaml/json, never
# config.yaml.
# -----------------------------------------------------------------------------

def _resolved_cfg_with_values(cfg: dict) -> dict:
    values = vstore.load_values(cfg)
    return vstore.merge_values_into_config(cfg, values)


def _do_init_values(args, cfg) -> tuple[bool, str]:
    example_path = Path(__file__).resolve().parent / "values.yaml.example"
    try:
        created, path = vstore.bootstrap_from_example(cfg, example_path, fmt="yaml")
    except FileNotFoundError as e:
        return False, f"[✗] {e}"
    if created:
        return True, (
            f"[✓] Created {path} from the template (chmod 600).\n"
            f"    Edit it with your real values — it will never be committed to git."
        )
    return True, f"[i] Values file already exists at {path} — left untouched."


def _do_set_ai_api(args, cfg) -> tuple[bool, str]:
    key = args.claude_api or args.set_ai_api
    if not key or not key.strip():
        return False, "[✗] Empty key — nothing stored."
    path = vstore.set_path(cfg, "ai.api_key", key.strip())
    note = "" if key.startswith("sk-ant-") else "\n    [!] Note: that doesn't look like a typical Anthropic key format (expected 'sk-ant-...') — stored as given."
    return True, f"[✓] Stored Anthropic API key at {path} ({vstore.redact_scalar(key)}).{note}"


def _do_test_ai(args, cfg) -> tuple[bool, str]:
    merged = _resolved_cfg_with_values(cfg)
    ai_cfg = merged.get("ai", {}) or {}
    model = ai_cfg.get("model", "claude-sonnet-5-6")
    api_key = ai_cfg.get("api_key") or os.environ.get(ai_cfg.get("api_key_env", "ANTHROPIC_API_KEY"))

    lines = ["[⚔] Ragnarök — AI Connectivity Test", f"    Model: {model}"]

    if not api_key:
        lines.append("[✗] No API key found. Run --claude-api <key> or set ANTHROPIC_API_KEY.")
        return False, "\n".join(lines)
    lines.append(f"    Key: {vstore.redact_scalar(api_key)}")

    try:
        import anthropic  # noqa: local import — optional dependency
    except ImportError:
        lines.append("[✗] The 'anthropic' package isn't installed. Run: pip install anthropic --break-system-packages")
        return False, "\n".join(lines)

    try:
        client = anthropic.Anthropic(api_key=api_key)
        resp = client.messages.create(
            model=model, max_tokens=1, messages=[{"role": "user", "content": "ping"}]
        )
        usage = getattr(resp, "usage", None)
        in_tok = getattr(usage, "input_tokens", 0) if usage else 0
        out_tok = getattr(usage, "output_tokens", 0) if usage else 0
        pricing = ai_cfg.get("pricing", {}) or {}
        cost = ledger.record_spend(
            cfg, in_tok, out_tok,
            pricing.get("input_per_mtok", 2.00), pricing.get("output_per_mtok", 10.00),
        )
        bal = ledger.remaining(cfg)
        tier = ledger.tier(cfg)
        lines.append(f"[✓] Probe call OK — input={in_tok} output={out_tok} cost=${cost:.6f}")
        lines.append(f"[i] Ledger remaining: ${bal:.2f} (tier: {tier})")
        lines.append("[!] Anthropic has no balance API — this is a local estimate. Reconcile with --set-balance <actual_usd>.")
        return True, "\n".join(lines)
    except Exception as e:  # noqa: BLE001
        lines.append(f"[✗] Probe call failed: {e!r}")
        return False, "\n".join(lines)


def _do_set_balance(args, cfg) -> tuple[bool, str]:
    ledger.set_balance(cfg, args.set_balance)
    bal = ledger.remaining(cfg)
    tier = ledger.tier(cfg)
    return True, f"[✓] Ledger balance set to ${bal:.2f} (tier: {tier})."


def _do_set_telegram_bot(args, cfg) -> tuple[bool, str]:
    token, chat_id = args.set_telegram_bot
    path = vstore.set_many(cfg, {"telegram.bot_token": token, "telegram.chat_id": chat_id})
    return True, f"[✓] Stored Telegram bot config at {path} (token {vstore.redact_scalar(token)}, chat_id {chat_id})."


def _do_test_telegram(args, cfg) -> tuple[bool, str]:
    merged = _resolved_cfg_with_values(cfg)
    tg = merged.get("telegram", {}) or {}
    token, chat_id = tg.get("bot_token"), tg.get("chat_id")
    if not token or not chat_id:
        return False, "[✗] No Telegram bot configured. Run --set-telegram-bot <token> <chat_id> first."

    import urllib.request
    import urllib.parse

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": "Ragnarök test message ✅"}).encode()
    timeout = tg.get("request_timeout_seconds", 10)
    try:
        req = urllib.request.Request(url, data=data)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        return True, f"[✓] Telegram test message sent. Response: {body[:200]}"
    except Exception as e:  # noqa: BLE001
        return False, f"[✗] Telegram test failed: {e!r}"


def _do_set_bbp(cfg, platform: str, username: str) -> tuple[bool, str]:
    path = vstore.set_many(cfg, {"bbp.active_platform": platform, "bbp.username": username})
    label = cfg.get("bbp", {}).get("platforms", {}).get(platform, {}).get("label", platform)
    return True, f"[✓] Active bug bounty platform set to {label} (username: {username}) at {path}."


def _do_set_bbp_custom(args, cfg) -> tuple[bool, str]:
    username, header = args.set_bbp_custom
    path = vstore.set_many(
        cfg, {"bbp.active_platform": "custom", "bbp.custom_header": header, "bbp.custom_username": username}
    )
    return True, f"[✓] Custom BBP header set: '{header}: {username}' (stored at {path})."


def _do_show_bbp(args, cfg) -> tuple[bool, str]:
    values = vstore.load_values(cfg)
    bbp = values.get("bbp", {}) or {}
    if not bbp or not bbp.get("active_platform"):
        return True, "[i] No bug bounty platform configured yet. Use --set-bbp-ho/bc/int/ywh <username> or --set-bbp-custom <username> <header>."
    platform = bbp.get("active_platform")
    if platform == "custom":
        return True, f"[i] Active BBP: custom header '{bbp.get('custom_header', '')}: {bbp.get('custom_username', '')}'"
    plat_cfg = cfg.get("bbp", {}).get("platforms", {}).get(platform, {})
    label = plat_cfg.get("label", platform)
    header = plat_cfg.get("header", "")
    return True, f"[i] Active BBP: {label} — header '{header}: {bbp.get('username', '')}'"


def _do_set_mail(args, cfg) -> tuple[bool, str]:
    host, username, password = args.set_mail
    path = vstore.set_many(cfg, {"mail.host": host, "mail.username": username, "mail.password": password})
    return True, f"[✓] Mail credentials stored at {path} (user={username!r}, host={host!r}, password redacted)."


def _do_set_zap_auth(args, cfg) -> tuple[bool, str]:
    username, password = args.set_zap_auth
    path = vstore.set_many(cfg, {"zap_auth.username": username, "zap_auth.password": password})
    return True, f"[✓] ZAP test-account credentials stored at {path} ({username}, password redacted)."


def _do_set_mobsf_api(args, cfg) -> tuple[bool, str]:
    path = vstore.set_path(cfg, "mobsf.api_key", args.set_mobsf_api)
    return True, f"[✓] MobSF API key stored at {path} ({vstore.redact_scalar(args.set_mobsf_api)})."


def _do_set_email(args, cfg) -> tuple[bool, str]:
    """Store the crawler inbox address/host/ports (and, separately, the
    password) in the vault. The password is NEVER echoed back."""
    updates: dict[str, Any] = {}
    notes: list[str] = []
    if args.set_email_address:
        addr = args.set_email_address.strip()
        updates["email.address"] = addr
        notes.append(f"address={addr!r}")
        if not args.set_email_host and "@" in addr:
            updates["email.host"] = addr.split("@", 1)[1]
            notes.append(f"host={updates['email.host']!r} (derived)")
    if args.set_email_host:
        updates["email.host"] = args.set_email_host.strip()
        notes.append(f"host={args.set_email_host.strip()!r}")
    if args.set_email_in_imap:
        updates["email.imap_port"] = int(args.set_email_in_imap)
        notes.append(f"imap={args.set_email_in_imap}")
    if args.set_email_smtp_port:
        updates["email.smtp_port"] = int(args.set_email_smtp_port)
        notes.append(f"smtp={args.set_email_smtp_port}")
    if args.set_email_password:
        updates["email.password"] = args.set_email_password
        notes.append("password=stored (redacted)")
    if not updates:
        return False, "[✗] No email values provided."
    path = vstore.set_many(cfg, updates)
    return True, f"[✓] Email settings stored at {path} ({', '.join(notes)})."


def _do_set_phone(args, cfg) -> tuple[bool, str]:
    path = vstore.set_path(cfg, "identity.phone", args.set_phone.strip())
    return True, f"[✓] Bot-identity phone stored at {path} ({args.set_phone.strip()!r})."


def _do_set_bot_full_name(args, cfg) -> tuple[bool, str]:
    full = args.set_bot_full_name.strip()
    path = vstore.set_path(cfg, "identity.full_name", full)
    parts = identity.split_name(full)
    bits = [f"first={parts['first']!r}"]
    if parts["middle"]:
        bits.append(f"middle={parts['middle']!r}")
    bits.append(f"last={parts['last']!r}")
    return True, f"[✓] Bot-identity name stored at {path} (full={full!r} → {', '.join(bits)})."


def _do_show_config(args, cfg) -> tuple[bool, str]:
    merged = _resolved_cfg_with_values(cfg)
    redacted = vstore.redact_tree(merged)
    return True, yaml.safe_dump(redacted, sort_keys=False, default_flow_style=False)


def _do_show_values_path(args, cfg) -> tuple[bool, str]:
    st = vstore.storage_status(cfg)
    lines = [
        "[⚔] Ragnarök — Secret Storage Posture",
        f"    backend          : {st['backend']}"
        + ("" if st["backend_available"] else "  [✗] required package NOT installed"),
        f"    config dir       : {st['config_dir']}",
    ]
    if st["values_file"]:
        lines.append(f"    values file      : {st['values_file']} (mode {st['file_mode']})")
    else:
        d = vstore.app_config_dir(cfg)
        default_name = cfg.get("paths_bootstrap", {}).get("values_filename_yaml", "values.yaml")
        lines.append(f"    values file      : none yet — would be {d / default_name} (run --init-values or any --set-*)")
    if st["backend"] == "encrypted":
        lines.append(f"    encryption key   : {'RAGNAROK_SECRET_KEY env' if st['env_secret_key_set'] else 'local key file (export the env var for stronger at-rest protection)'}")
    if st["inside_git_worktree"]:
        lines.append("    [✗] SECURITY: config dir is inside a git working tree — secrets could be committed!")
    if st["ephemeral"]:
        lines.append("    [!] config dir is a temporary directory — values will not persist.")
    ok = not st["inside_git_worktree"] and st["backend_available"]
    return ok, "\n".join(lines)


def _do_show_program(args, cfg) -> tuple[bool, str]:
    path = Path(args.show_program).expanduser().resolve()
    if not path.exists():
        return False, f"[✗] File not found: {path}"
    if path.suffix.lower() in (".md", ".txt"):
        return False, f"[✗] {path.name} is a policy document, not a converted program.json. Run with --scope {path} first to convert it."
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        return False, f"[✗] Could not read {path}: {e!r}"

    lines = [
        f"[⚔] {data.get('program_name', path.name)}",
        f"    target_slug: {data.get('target_slug', derive_target_slug(program=data))}",
        f"    source: {data.get('source_file', '?')}",
        f"    human_reviewed: {data.get('human_reviewed', False)}",
        f"    automated_tools_allowed: {data.get('automated_tools_allowed')}",
    ]
    if data.get("automated_tools_ban_evidence"):
        lines.append(f"      evidence: {data['automated_tools_ban_evidence']}")
    if data.get("in_scope_hosts"):
        lines.append(f"    Scannable network hosts ({len(data['in_scope_hosts'])}): {', '.join(data['in_scope_hosts'][:15])}")
    if data.get("out_of_scope_hosts"):
        lines.append(f"    Explicitly excluded hosts ({len(data['out_of_scope_hosts'])}): {', '.join(data['out_of_scope_hosts'][:15])}")
    lines.append("")
    lines.append(f"    In-scope assets ({len(data.get('in_scope', []))}):")
    for row in data.get("in_scope", [])[:30]:
        restr = f"  [{'; '.join(row['restrictions'])}]" if row.get("restrictions") else ""
        lines.append(f"      - {row.get('asset')} ({row.get('type', '?')}){restr}")
    if len(data.get("in_scope", [])) > 30:
        lines.append(f"      ... and {len(data['in_scope']) - 30} more")
    lines.append("")
    lines.append("    Out-of-scope (prose):")
    for b in data.get("out_of_scope", []):
        lines.append(f"      - {b}")
    lines.append("")
    rewards = data.get("rewards", {}) or {}
    lines.append(f"    Rewards (currency amounts found: {rewards.get('currency_amounts_found', False)}):")
    for row in rewards.get("table", []):
        sevs = {k: v.get("raw") for k, v in row.items() if k in ("low", "medium", "high", "critical")}
        lines.append(f"      - {row.get('asset_group')}: {sevs}")

    return True, "\n".join(lines)


def handle_management(args: argparse.Namespace, cfg: dict) -> Optional[int]:
    """Runs every management flag the user passed, in a fixed safe order,
    prints each result, and returns an exit code. Returns None if no
    management flag was given at all (meaning: proceed to a normal run)."""
    actions: list[tuple[str, tuple[bool, str]]] = []

    if args.init_values:
        actions.append(("--init-values", _do_init_values(args, cfg)))
    if args.claude_api or args.set_ai_api:
        actions.append(("--claude-api/--set-ai-api", _do_set_ai_api(args, cfg)))
    if args.set_balance is not None:
        actions.append(("--set-balance", _do_set_balance(args, cfg)))
    if args.set_telegram_bot:
        actions.append(("--set-telegram-bot", _do_set_telegram_bot(args, cfg)))
    if args.set_bbp_ho:
        actions.append(("--set-bbp-ho", _do_set_bbp(cfg, "hackerone", args.set_bbp_ho)))
    if args.set_bbp_bc:
        actions.append(("--set-bbp-bc", _do_set_bbp(cfg, "bugcrowd", args.set_bbp_bc)))
    if args.set_bbp_int:
        actions.append(("--set-bbp-int", _do_set_bbp(cfg, "intigriti", args.set_bbp_int)))
    if args.set_bbp_ywh:
        actions.append(("--set-bbp-ywh", _do_set_bbp(cfg, "yeswehack", args.set_bbp_ywh)))
    if args.set_bbp_custom:
        actions.append(("--set-bbp-custom", _do_set_bbp_custom(args, cfg)))
    if args.set_mail:
        actions.append(("--set-mail", _do_set_mail(args, cfg)))
    if args.set_zap_auth:
        actions.append(("--set-zap-auth", _do_set_zap_auth(args, cfg)))
    if args.set_mobsf_api:
        actions.append(("--set-mobsf-api", _do_set_mobsf_api(args, cfg)))
    if any([args.set_email_address, args.set_email_password, args.set_email_host,
            args.set_email_in_imap, args.set_email_smtp_port]):
        actions.append(("--set-email-*", _do_set_email(args, cfg)))
    if args.set_phone:
        actions.append(("--set-phone", _do_set_phone(args, cfg)))
    if args.set_bot_full_name:
        actions.append(("--set-bot-full-name", _do_set_bot_full_name(args, cfg)))
    if args.show_config:
        actions.append(("--show-config", _do_show_config(args, cfg)))
    if args.show_values_path:
        actions.append(("--show-values-path", _do_show_values_path(args, cfg)))
    if args.show_bbp:
        actions.append(("--show-bbp", _do_show_bbp(args, cfg)))
    if args.show_program:
        actions.append(("--show-program", _do_show_program(args, cfg)))
    # Network-touching actions last, so a typo in an earlier flag doesn't
    # waste a Telegram/Anthropic round trip.
    if args.test_telegram:
        actions.append(("--test-telegram", _do_test_telegram(args, cfg)))
    if args.test_ai:
        actions.append(("--test-ai", _do_test_ai(args, cfg)))

    if not actions:
        return None

    exit_code = 0
    for _name, (ok, message) in actions:
        print(message)
        if not ok:
            exit_code = 1
    return exit_code


# -----------------------------------------------------------------------------
# Scope (program.json) handling — entirely optional, see module docstring
# -----------------------------------------------------------------------------

def resolve_scope_arg(scope_arg: str) -> tuple[Optional[dict], Optional[str]]:
    """Returns (program_dict_or_None, hard_stop_message_or_None)."""
    scope_path = Path(scope_arg).expanduser().resolve()
    if not scope_path.exists():
        return None, f"Scope file not found: {scope_path}"

    if scope_path.suffix.lower() in (".md", ".txt"):
        out_json = scope_path.with_suffix(".program.json")
        try:
            out_json = program_json_from_markdown(scope_path, out_path=out_json)
        except Exception as e:  # noqa: BLE001
            return None, f"Failed to convert {scope_path.name}: {e!r}"
        print(f"[scope] Converted {scope_path.name} -> {out_json}")
        scope_path = out_json

    try:
        program = json.loads(scope_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        return None, f"Could not read scope JSON at {scope_path}: {e!r}"

    try:
        enforce(program)
    except ScopeViolation as e:
        return None, (
            f"{e}\n"
            f"  (Run --show-program {scope_path} to review what was parsed. "
            f"Ragnarök never auto-approves a scope file — see lib/program_loader.py.)"
        )

    program["_resolved_path"] = str(scope_path)
    return program, None


def _prepare_scope_file(scope_arg: str, cfg: dict) -> int:
    """Parse a program policy (.md/.txt), save a reusable profile under
    runs/<slug>/ (program.json + domains.txt), print a summary, and STOP.
    This never runs the pipeline — review, then `--program <name>`."""
    path = Path(scope_arg).expanduser().resolve()
    if not path.exists():
        print(f"[scope] file not found: {path}", file=sys.stderr)
        return 2
    try:
        md = path.read_text(encoding="utf-8", errors="replace")
        program = parse_program_markdown(md, source_name=path.name)
    except Exception as e:  # noqa: BLE001
        print(f"[scope] failed to parse {path.name}: {e!r}", file=sys.stderr)
        return 2

    runs_dir = (cfg.get("paths", {}) or {}).get("runs_dir", "./runs")
    slug = slugify(program.get("program_name") or path.stem)
    prog_path, domains_path = save_program_profile(program, runs_dir, slug)

    domains = derive_domains_from_program(program)
    wild = [d for d in domains if d.startswith("*.")]
    lits = [d for d in domains if not d.startswith("*.")]
    oos = program.get("out_of_scope_hosts") or []
    rewards = program.get("rewards", {}) or {}
    model = rewards.get("reward_model", "cash" if rewards.get("currency_amounts_found") else "points")
    auto = program.get("automated_tools_allowed")

    print(f"[scope] Parsed '{program.get('program_name', path.stem)}' → saved program profile")
    print(f"        profile : {prog_path}")
    print(f"        domains : {domains_path}  ({len(wild)} wildcards, {len(lits)} literals)")
    if oos:
        print(f"        out-of-scope hosts: {len(oos)}  (e.g. {', '.join(oos[:4])})")
    if model == "cash":
        print(f"        rewards : cash bounty table parsed")
    else:
        pts = rewards.get("default_points", {})
        print(f"        rewards : no cash found → default points "
              f"(crit {pts.get('critical')} / high {pts.get('high')} / med {pts.get('medium')} / low {pts.get('low')})")
    print()
    if auto is True:
        print("        ✅ automated_tools_allowed: true (policy permits tooling)")
    else:
        print("        ⚠️  automated_tools_allowed: false (fail-closed — policy did not clearly permit")
        print("            automated tooling). Confirm against the real policy before running.")
    print()
    print("  NEXT: review the saved profile, then launch by name:")
    print(f"    1. $EDITOR {prog_path}")
    print(f"       → set \"human_reviewed\": true  (and confirm \"automated_tools_allowed\")")
    print(f"    2. python3 ragnarok.py --program {slug}")
    return 0


def _load_program_for_run(program_name: str, cfg: dict):
    """Resolve a saved program profile for a --program run.
    Returns (program_dict, domains_file, slug, error_message_or_None)."""
    runs_dir = (cfg.get("paths", {}) or {}).get("runs_dir", "./runs")
    slug = slugify(program_name)
    program = load_program_profile(runs_dir, slug)
    if program is None:
        return None, None, slug, (
            f"no saved program '{program_name}' found at {program_profile_path(runs_dir, slug)}. "
            f"Run `python3 ragnarok.py --scope <policy.md>` first to create it."
        )
    try:
        enforce(program)
    except ScopeViolation as e:
        return None, None, slug, (
            f"{e}\n  Review {program_profile_path(runs_dir, slug)}, set \"human_reviewed\": true "
            f"(and confirm \"automated_tools_allowed\"), then re-run --program {slug}."
        )
    domains_file = Path(runs_dir).expanduser() / slug / "domains.txt"
    if not domains_file.exists():
        return None, None, slug, (
            f"domains.txt missing under {domains_file.parent} — re-run "
            f"`--scope <policy.md>` to regenerate it."
        )
    program["_resolved_path"] = str(program_profile_path(runs_dir, slug))
    return program, domains_file, slug, None


def _write_text_atomic(path: Path, content: str) -> None:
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


def apply_program_scope_filter(program: dict, run_dir: Path, runner: Runner) -> None:
    """Post-expansion safeguard after Stage 1 ('scope') when --scope is active."""
    full_scope_path = run_dir / ARTIFACTS["full_scope"]
    if not full_scope_path.exists():
        return

    hosts = [l.strip() for l in full_scope_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if not hosts:
        return

    allowed, rejected_objs = filter_hosts_with_reasons(program, hosts)

    if rejected_objs:
        runner.log_event(
            "scope", "all", "program_scope_filtered",
            allowed=len(allowed),
            rejected=len(rejected_objs),
            rejected_sample=[{"host": r.raw, "reason": r.reason} for r in rejected_objs[:50]],
        )
        print(
            f"[scope] Post-expansion filter: {len(rejected_objs)} host(s) dropped — "
            f"outside {program.get('program_name', 'the program')}'s policy:"
        )
        for r in rejected_objs[:20]:
            print(f"    - {r.raw} ({r.reason})")
        if len(rejected_objs) > 20:
            print(f"    ... and {len(rejected_objs) - 20} more (full list in events.jsonl)")

    _write_text_atomic(
        full_scope_path,
        "\n".join(sorted(set(allowed))) + ("\n" if allowed else ""),
    )
    print(f"[scope] {len(allowed)}/{len(hosts)} discovered host(s) kept as in-scope.")


# -----------------------------------------------------------------------------
# Run directory setup — runs/<target_slug>/<YYYYMMDD_HHMMSS>/ + latest symlink
# -----------------------------------------------------------------------------

def _update_latest_symlink(target_root: Path, run_name: str) -> None:
    latest_link = target_root / "latest"
    tmp_link = target_root / f".latest.{os.getpid()}.tmp"
    try:
        if tmp_link.exists() or tmp_link.is_symlink():
            tmp_link.unlink()
        tmp_link.symlink_to(run_name)
        os.replace(tmp_link, latest_link)
    except OSError:
        try:
            if tmp_link.is_symlink():
                tmp_link.unlink()
        except OSError:
            pass


def make_run_dir(cfg: dict, domains_file: Path, run_dir_arg: Optional[str],
                 target_slug: Optional[str] = None) -> Path:
    if run_dir_arg:
        rd = Path(run_dir_arg).expanduser().resolve()
        rd.mkdir(parents=True, exist_ok=True)
        return rd

    runs_root = Path(cfg.get("paths", {}).get("runs_dir", "./runs")).expanduser().resolve()
    slug = target_slug or derive_target_slug(domains_file=domains_file)
    target_root = runs_root / slug
    target_root.mkdir(parents=True, exist_ok=True)

    stamp = time.strftime("%Y%m%d_%H%M%S")
    rd = target_root / stamp
    rd.mkdir(parents=True, exist_ok=True)
    _update_latest_symlink(target_root, stamp)
    return rd


# -----------------------------------------------------------------------------
# Stage dispatch — lazy import, graceful skip of unimplemented/optional stages
# -----------------------------------------------------------------------------

class StageUnavailable(Exception):
    """A stage's module imported fine but has no usable run_stage()."""


def _resolve_stage_input(stage: str, run_dir: Path, cfg: dict) -> Path:
    spec = _STAGE_SPECS[stage]
    kind = spec["input"]
    if kind == "apk":
        apk_path = cfg.get("_apk_file")
        if not apk_path:
            raise ValueError("'android' stage requested but no --apk <file> was given")
        return Path(apk_path)
    if kind == "domains":
        return Path(cfg["_domains_file"])
    if kind == "full_scope":
        return run_dir / ARTIFACTS["full_scope"]
    if kind == "live_scope":
        return run_dir / ARTIFACTS["live_scope"]
    raise ValueError(f"unknown input kind for stage {stage!r}: {kind!r}")


def run_stage_dispatch(stage: str, runner: Runner, run_dir: Path, cfg: dict,
                       force: bool) -> Optional[Path]:
    """Import the stage module lazily and run it. Optional/experimental stages
    whose module is missing or has no run_stage() are skipped (not fatal)."""
    spec = _STAGE_SPECS.get(stage)
    if spec is None:
        raise ValueError(f"unknown stage: {stage}")

    try:
        module = importlib.import_module(spec["module"])
    except ImportError as e:
        if spec.get("optional") or spec.get("experimental"):
            runner.log_event(stage, "all", "skip", reason=f"module not importable: {e!r}")
            print(f"[{stage}] {spec['module']} isn't available yet — skipping.")
            return None
        raise

    run_stage_fn = getattr(module, "run_stage", None)
    if run_stage_fn is None:
        if spec.get("optional") or spec.get("experimental"):
            runner.log_event(stage, "all", "skip", reason="run_stage() not defined yet")
            print(f"[{stage}] {spec['module']} has no run_stage() yet — skipping.")
            return None
        raise StageUnavailable(f"{spec['module']} defines no run_stage()")

    input_path = _resolve_stage_input(stage, run_dir, cfg)
    return run_stage_fn(runner, input_path, run_dir, cfg, force=force)


# -----------------------------------------------------------------------------
# Best-effort live findings count (read <stage>_result.json after completion)
# -----------------------------------------------------------------------------

_FINDING_KEYS = ("confirmed", "confirmed_count", "findings_count", "num_findings",
                 "vulnerabilities", "findings", "total_findings", "live_count",
                 "hosts_live", "total", "count")


def stage_finding_count(run_dir: Path, stage: str) -> Optional[int]:
    """Try to pull a representative integer tally from a stage's result file.
    Returns None if nothing sensible is found. Never raises."""
    candidates = [run_dir / f"{stage}_result.json",
                  run_dir / f"{_STAGE_SPECS.get(stage, {}).get('module', stage).split('.')[-1]}_result.json"]
    for path in candidates:
        try:
            if not path.exists():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, list):
            return len(data)
        if isinstance(data, dict):
            for key in _FINDING_KEYS:
                if key in data:
                    val = data[key]
                    if isinstance(val, int):
                        return val
                    if isinstance(val, list):
                        return len(val)
    return None


# -----------------------------------------------------------------------------
# Responsive HUD
# -----------------------------------------------------------------------------

def _spinner_frame(frame: int) -> str:
    return SPINNER_FRAMES[frame % len(SPINNER_FRAMES)]


def _fmt_eta(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    m, s = divmod(seconds, 60)
    if m < 60:
        return f"{m}m{s:02d}s"
    h, m = divmod(m, 60)
    return f"{h}h{m:02d}m"


def build_hud_view(state: dict):
    """state carries everything the HUD needs (see main())."""
    tier = state["tier"]
    if tier == "micro":
        return _build_hud_micro(state)
    return _build_hud_table(state)


def _ordered_display(stages: list[str]) -> list[str]:
    return (
        [s for s in stages if s == "android"]
        + [s for s in CANONICAL_ORDER if s in stages]
        + [s for s in EXPERIMENTAL_ORDER if s in stages]
    )


def _build_hud_table(state: dict):
    stages = state["stages"]
    stage_status = state["status"]
    stage_elapsed = state["elapsed"]
    findings = state["findings"]
    run_dir = state["run_dir"]
    elapsed = state["run_elapsed"]
    tier = state["tier"]
    frame = state["frame"]
    show_findings = state["show_findings"]

    run_label = f"{run_dir.parent.name}/{run_dir.name}"
    title_color = CYCLE_COLORS[(frame // 3) % len(CYCLE_COLORS)]
    title = f"⚔  RAGNARÖK  ⚔   {run_label}" if tier == "full" else "⚔ RAGNARÖK ⚔"

    table = Table(title=title, title_style=c(title_color, bold=True),
                  border_style=c("purple"), show_lines=False, expand=False,
                  pad_edge=False, box=box.ROUNDED if tier == "full" else box.SIMPLE)

    show_elapsed = tier in ("full", "compact")
    label_width = {"full": 20, "compact": 14, "mini": 8}[tier]
    status_width = {"full": 12, "compact": 10, "mini": 4}[tier]

    table.add_column("ᚱ", justify="center", width=3)
    table.add_column("Stage", style=c("white", bold=True), min_width=label_width, no_wrap=True, overflow="ellipsis")
    table.add_column("Status", justify="left", min_width=status_width, no_wrap=True, overflow="ellipsis")
    if show_findings and tier == "full":
        table.add_column("Findings", justify="right", width=9)
    if show_elapsed:
        table.add_column("Elapsed", justify="right", min_width=8)

    for stage in _ordered_display(stages):
        status = stage_status.get(stage, "pending")
        if status == "running":
            icon_text = f"{_spinner_frame(frame)} running" if tier == "full" else _spinner_frame(frame)
            style_name = "yellow"
        else:
            icon_text, style_name = _status_icon(status, tier)

        row = [
            Text(STAGE_RUNES[stage], style=c("cyan")),
            _stage_label(stage, tier),
            Text(icon_text, style=c(style_name, bold=True)),
        ]
        if show_findings and tier == "full":
            fc = findings.get(stage)
            row.append("" if fc is None else (f"[{PALETTE['red']}]{fc}[/]" if fc else f"[{PALETTE['dim']}]0[/]"))
        if show_elapsed:
            if status in ("done", "error"):
                row.append(f"{stage_elapsed.get(stage, 0.0):5.1f}s")
            elif status == "running":
                row.append(f"{elapsed - state['stage_started_at'].get(stage, elapsed):5.1f}s")
            else:
                row.append("")
        table.add_row(*row)

    return table


def _build_hud_micro(state: dict):
    stages = state["stages"]
    stage_status = state["status"]
    elapsed = state["run_elapsed"]
    frame = state["frame"]
    lines = []
    done = sum(1 for s in stages if stage_status.get(s) == "done")
    lines.append(Text(f"⚔ RAGNARÖK  {done}/{len(stages)}  {elapsed:.0f}s", style=c("gold", bold=True)))
    for stage in _ordered_display(stages):
        status = stage_status.get(stage, "pending")
        if status == "running":
            icon_text, style_name = _spinner_frame(frame), "yellow"
        else:
            icon_text, style_name = _status_icon(status, "micro")
        lines.append(Text(f"{icon_text} {STAGE_LABELS_SHORT[stage]}",
                          style=c(style_name, bold=(status == "running"))))
    return Group(*lines)


def _progress_bar(done: int, total: int, width: int = 24) -> str:
    if total <= 0:
        return ""
    filled = int(round(width * done / total))
    return "█" * filled + "░" * (width - filled)


def print_run_info(console, tier, run_dir, stages, domains_file, force, ai_status,
                   telegram_status, bbp_status, profile_name, scope_status,
                   target_slug, targets_summary) -> None:
    body_lines = [
        f"Target        : {target_slug}",
        f"Run directory : {run_dir}",
        f"Stages        : {', '.join(stages)}",
        f"Domains file  : {domains_file}",
        f"Targets       : {targets_summary}",
        f"Force re-run  : {force}",
        f"Profile       : {profile_name}",
        f"AI            : {ai_status}",
        f"Telegram      : {telegram_status}",
        f"BBP           : {bbp_status}",
        f"Scope         : {scope_status}",
    ]
    if tier in ("full", "compact"):
        body = "\n".join(
            f"[{PALETTE['cyan']}]{line.split(':')[0]}:[/] [bold]{line.split(':', 1)[1].strip()}[/]"
            for line in body_lines
        )
        console.print(Panel.fit(body, border_style=c("green"), title=f"[{PALETTE['gold']}]ᛟ ᛞ ᛁ ᚾ  ᚱ ᚢ ᚾ[/]"))
    else:
        for line in body_lines:
            console.print(line, style=c("dim"))


def print_run_summary(console, tier, run_dir, stages, stage_status, run_elapsed, exit_code) -> None:
    done_stages = [s for s in stages if stage_status.get(s) == "done"]
    err_stages = [s for s in stages if stage_status.get(s) == "error"]
    skipped_stages = [s for s in stages if stage_status.get(s) == "skipped"]

    if tier in ("full", "compact"):
        summary = (
            f"[{PALETTE['green']}]✓ {len(done_stages)}/{len(stages)} stages complete[/]\n"
            f"[{PALETTE['dim']}]Total time: {run_elapsed:.1f}s[/]\n"
            f"[{PALETTE['cyan']}]Run directory:[/] {run_dir}"
        )
        if skipped_stages:
            summary += f"\n[{PALETTE['dim']}]Skipped: {', '.join(skipped_stages)}[/]"
        if err_stages:
            summary += f"\n[{PALETTE['red']}]Failed stages: {', '.join(err_stages)}[/]"
        console.print(Panel(summary,
                            border_style=c("gold") if exit_code == 0 else c("red"),
                            title=(f"[{PALETTE['gold']}]ᛋ ᚲ ᚨ ᛚ[/]" if exit_code == 0 else f"[{PALETTE['red']}]ᛖ ᚱ ᚱ ᛟ ᚱ[/]")))
    else:
        console.print(f"{len(done_stages)}/{len(stages)} stages — {run_elapsed:.1f}s",
                      style=c("green" if exit_code == 0 else "red", bold=True))
        if err_stages:
            console.print(f"Failed: {', '.join(err_stages)}", style=c("red"))
        console.print(str(run_dir), style=c("dim"))


# -----------------------------------------------------------------------------
# AI / Telegram / BBP status strings for the startup panel
# -----------------------------------------------------------------------------

def resolve_ai_status(cfg: dict, args_ai_override: Optional[str]) -> tuple[str, bool]:
    ai_cfg = cfg.get("ai", {}) or {}
    api_key = ai_cfg.get("api_key") or os.environ.get(ai_cfg.get("api_key_env", "ANTHROPIC_API_KEY"))
    mode = args_ai_override or ai_cfg.get("enabled", "auto")

    if mode == "false":
        return "disabled (--ai false)", False
    if not api_key:
        if mode == "true":
            return "ERROR: --ai true but no API key found (run --claude-api <key>)", False
        return "disabled (no API key)", False

    bal_tier = ledger.tier(cfg)
    bal = ledger.remaining(cfg)
    if bal_tier == "disabled":
        return f"disabled (ledger ${bal:.2f})", False
    label = {"full": "enabled", "warn": "enabled, low balance", "critical": "enabled, balance critical"}[bal_tier]
    return f"{label} (${bal:.2f}, {ai_cfg.get('model', 'claude-sonnet-5-6')})", True


def resolve_telegram_status(cfg: dict) -> tuple[str, bool]:
    tg = cfg.get("telegram", {}) or {}
    if tg.get("bot_token") and tg.get("chat_id"):
        return "configured", True
    return "not configured", False


def resolve_bbp_status(cfg: dict) -> str:
    bbp = cfg.get("bbp", {}) or {}
    platform = bbp.get("active_platform")
    if not platform:
        return "none set"
    if platform == "custom":
        return f"custom ({bbp.get('custom_header', '')}: {bbp.get('custom_username', '')})"
    label = cfg.get("bbp", {}).get("platforms", {}).get(platform, {}).get("label", platform)
    return f"{label} ({bbp.get('username', '')})"


def inject_bbp_header(cfg: dict) -> dict:
    """Return a shallow-copied cfg with the active BBP research header merged
    into http.headers, without mutating the caller's dict."""
    bbp = cfg.get("bbp", {}) or {}
    platform = bbp.get("active_platform")
    if not platform:
        return cfg

    headers = dict((cfg.get("http", {}) or {}).get("headers", {}) or {})
    if platform == "custom":
        header_name = bbp.get("custom_header")
        value = bbp.get("custom_username")
    else:
        plat_cfg = cfg.get("bbp", {}).get("platforms", {}).get(platform, {})
        header_name = plat_cfg.get("header")
        value = bbp.get("username")

    if header_name and value:
        headers[header_name] = value

    new_cfg = dict(cfg)
    new_http = dict(cfg.get("http", {}) or {})
    new_http["headers"] = headers
    new_cfg["http"] = new_http
    return new_cfg


# -----------------------------------------------------------------------------
# Error policy
# -----------------------------------------------------------------------------

def _should_abort_on_error(stage: str, cfg: dict) -> bool:
    """Decide whether a failed stage aborts the whole run."""
    orch = cfg.get("orchestrator", {}) or {}
    policy = orch.get("on_stage_error", "dependency")
    if policy == "abort":
        return True
    if policy == "continue":
        return False
    # "dependency": abort only if this stage is something later stages need.
    critical = set(orch.get("critical_stages", ["scope", "httpx"]))
    return stage in critical


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------

def main() -> int:
    ap = build_arg_parser()
    args = ap.parse_args()

    if args.help:
        render_help(use_rich=not args.no_hud)
        return 0

    cfg_path = Path(args.config).expanduser().resolve()
    if not cfg_path.exists():
        print(f"Config not found: {cfg_path}", file=sys.stderr)
        return 2
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))

    mgmt_result = handle_management(args, cfg)
    if mgmt_result is not None:
        return mgmt_result

    # --- Prepare mode: --scope <policy.md> parses + saves a program profile ---
    if args.scope and not args.program and Path(args.scope).expanduser().suffix.lower() in (".md", ".txt"):
        return _prepare_scope_file(args.scope, cfg)

    # --- Program library: --program <name> derives domains from the saved scope
    program: Optional[dict] = None
    scope_status = "none (no --scope given)"
    if args.program:
        program, prog_domains_file, _pslug, perr = _load_program_for_run(args.program, cfg)
        if perr is not None:
            print(f"[program] {perr}", file=sys.stderr)
            return 2
        args.domains = str(prog_domains_file)
        scope_status = f"{program.get('program_name', args.program)} (program library, enforced)"

    if not args.domains:
        print("error: --domains or --program is required (or pass a management flag — see --help)", file=sys.stderr)
        return 2

    values = vstore.load_values(cfg)
    cfg = vstore.merge_values_into_config(cfg, values)
    cfg = inject_bbp_header(cfg)

    if args.profile:
        cfg.setdefault("profile", {})["active"] = args.profile
    profile_name = cfg.get("profile", {}).get("active", "balanced")

    if args.ai:
        cfg.setdefault("ai", {})["enabled"] = args.ai   # so stage triage honors --ai too
    ai_status, ai_enabled = resolve_ai_status(cfg, args.ai)
    if args.ai == "true" and not ai_enabled:
        print(f"[AI] {ai_status}", file=sys.stderr)
        return 2
    telegram_status, _ = resolve_telegram_status(cfg)
    bbp_status = resolve_bbp_status(cfg)

    if args.scope and not args.program:
        program, stop_msg = resolve_scope_arg(args.scope)
        if stop_msg is not None:
            print(f"[scope] {stop_msg}", file=sys.stderr)
            return 2
        scope_status = f"{program.get('program_name', args.scope)} (enforced)"

    if args.apk:
        apk_path = Path(args.apk).expanduser().resolve()
        if not apk_path.exists():
            print(f"APK file not found: {apk_path}", file=sys.stderr)
            return 2
        cfg["_apk_file"] = str(apk_path)

    domains_file = Path(args.domains).expanduser().resolve()
    if not domains_file.exists():
        print(f"Domains file not found: {domains_file}", file=sys.stderr)
        return 2

    cfg["_domains_file"] = str(domains_file)
    stages = parse_stages(args.services, apk_requested=bool(args.apk))

    if "android" in stages and not cfg.get("_apk_file"):
        print("error: 'android' stage requested (via --services) but no --apk <file> was given", file=sys.stderr)
        return 2

    target_slug = derive_target_slug(program=program, domains_file=domains_file, override=args.target)
    run_dir = make_run_dir(cfg, domains_file, args.run_dir, target_slug=target_slug)

    _scope_snap, dom_manifest = materialize_run_manifests(
        run_dir=run_dir, domains_file=domains_file, program=program, target_slug=target_slug,
    )

    targets_summary = "n/a"
    if dom_manifest is not None:
        rej_n = len(dom_manifest.rejected_by_policy)
        inv_n = len(dom_manifest.invalid_entries)
        targets_summary = (
            f"{dom_manifest.total_accepted} accepted "
            f"({len(dom_manifest.wildcards)} wildcards, {len(dom_manifest.literals)} literals)"
        )
        if rej_n:
            targets_summary += f", {rej_n} rejected by policy"
        if inv_n:
            targets_summary += f", {inv_n} invalid"

        if rej_n:
            print(f"[scope] Pre-stage filter dropped {rej_n} target(s) from {domains_file.name}:")
            for r in dom_manifest.rejected_by_policy[:15]:
                print(f"    - {r.raw} ({r.reason})")
            if rej_n > 15:
                print(f"    ... and {rej_n - 15} more (full list in domains.json)")
        if inv_n:
            print(f"[scope] Skipped {inv_n} malformed line(s) in {domains_file.name} (see domains.json).")

        web_stages_requested = any(s != "android" for s in stages)
        if web_stages_requested and dom_manifest.total_accepted == 0:
            print(
                f"[scope] Zero accepted targets remain in {run_dir / ARTIFACTS['domains_input']} "
                f"after policy filtering. Refusing to run empty web stages.",
                file=sys.stderr,
            )
            return 2

    ok, missing = check_dependencies(stages, run_dir)
    if not ok:
        print("Dependency errors:", file=sys.stderr)
        for m in missing:
            print(f"  - {m}", file=sys.stderr)
        return 2

    # --- HUD setup ----------------------------------------------------------
    hud_cfg = cfg.get("hud", {}) or {}
    animate = (not args.no_anim) and bool(hud_cfg.get("animations", True)) and not _NO_COLOR
    boot_anim = animate and bool(hud_cfg.get("boot_animation", True))
    show_findings = bool(hud_cfg.get("show_findings_counts", True))
    show_eta = bool(hud_cfg.get("show_eta", True))
    refresh_rate = int(hud_cfg.get("refresh_per_second", 12))

    cols, _lines = current_terminal_size()
    tier = terminal_tier(cols)
    use_hud = HAS_RICH and not args.no_hud and str(hud_cfg.get("enabled", "auto")).lower() != "false"
    console = Console(highlight=False) if use_hud else None

    if console is not None:
        render_banner(console, tier, animate=boot_anim)
        console.print()
        print_run_info(console, tier, run_dir, stages, domains_file, args.force,
                       ai_status, telegram_status, bbp_status, profile_name, scope_status,
                       target_slug, targets_summary)
    else:
        print(f"Ragnarök — {run_dir} (target: {target_slug})")
        print(f"Stages: {', '.join(stages)} | Targets: {targets_summary}")
        print(f"AI: {ai_status} | Telegram: {telegram_status} | BBP: {bbp_status} | Scope: {scope_status} | Profile: {profile_name}")

    runner = Runner(run_dir, cfg, quiet=(console is not None))

    stage_status: dict[str, str] = {s: "pending" for s in stages}
    stage_elapsed: dict[str, float] = {}
    stage_started_at: dict[str, float] = {}
    stage_findings: dict[str, Optional[int]] = {}
    run_start = time.time()
    frame_counter = itertools.count()

    # Shared state object the HUD reads each refresh.
    hud_state = {
        "stages": stages, "status": stage_status, "elapsed": stage_elapsed,
        "stage_started_at": stage_started_at, "findings": stage_findings,
        "run_dir": run_dir, "run_elapsed": 0.0, "tier": tier, "frame": 0,
        "show_findings": show_findings,
    }

    live = None
    refresh_thread = None
    stop_event = None

    if console is not None:
        import threading

        stop_event = threading.Event()

        def hud_render():
            cur_cols, _ = current_terminal_size()
            hud_state["tier"] = terminal_tier(cur_cols)
            hud_state["run_elapsed"] = time.time() - run_start
            hud_state["frame"] = next(frame_counter)
            view = build_hud_view(hud_state)

            if hud_state["tier"] in ("full", "compact"):
                done = sum(1 for s in stages if stage_status.get(s) == "done")
                total = len(stages)
                bar = _progress_bar(done, total)
                eta_txt = ""
                if show_eta and done and done < total:
                    avg = hud_state["run_elapsed"] / max(done, 1)
                    eta_txt = f"  •  ETA ~{_fmt_eta(avg * (total - done))}"
                progress_text = Text(
                    f"\n  {bar}  {done}/{total}  •  {hud_state['run_elapsed']:.1f}s{eta_txt}  •  Ctrl+C to abort",
                    style=c("dim"),
                )
                return Group(view, progress_text)
            return view

        def refresh_loop():
            while not stop_event.is_set():
                try:
                    live.update(hud_render())
                except Exception:
                    pass
                time.sleep(max(0.05, 1.0 / max(refresh_rate, 1)))

        live = Live(hud_render(), console=console, refresh_per_second=max(refresh_rate, 4),
                    transient=False, vertical_overflow="visible")
        live.start()
        refresh_thread = threading.Thread(target=refresh_loop, daemon=True)
        refresh_thread.start()

    orch = cfg.get("orchestrator", {}) or {}
    stage_retries = int(orch.get("stage_retries", 0))
    retry_backoff = float(orch.get("retry_backoff_seconds", 5))

    exit_code = 0
    try:
        for stage in stages:
            stage_status[stage] = "running"
            stage_started_at[stage] = time.time() - run_start
            t0 = time.time()

            attempt = 0
            while True:
                try:
                    out_path = run_stage_dispatch(stage, runner, run_dir, cfg, args.force)
                    stage_status[stage] = "done"
                    stage_elapsed[stage] = time.time() - t0
                    if show_findings:
                        stage_findings[stage] = stage_finding_count(run_dir, stage)

                    if stage == "scope" and program is not None:
                        apply_program_scope_filter(program, run_dir, runner)

                    if console is not None:
                        fc = stage_findings.get(stage)
                        fc_txt = f" [{PALETTE['red']}]({fc} findings)[/]" if fc else ""
                        console.log(
                            f"[{PALETTE['green']}]✓[/] [bold]{stage}[/] → "
                            f"[{PALETTE['cyan']}]{out_path}[/]{fc_txt} "
                            f"[{PALETTE['dim']}]({stage_elapsed[stage]:.1f}s)[/]"
                        )
                    break  # success

                except KeyboardInterrupt:
                    raise
                except Exception as e:  # noqa: BLE001
                    if attempt < stage_retries:
                        attempt += 1
                        wait = retry_backoff * attempt
                        if console is not None:
                            console.log(f"[{PALETTE['yellow']}]↻[/] [bold]{stage}[/] attempt {attempt}/{stage_retries} failed: {e} — retrying in {wait:.0f}s")
                        else:
                            print(f"RETRY [{stage}] attempt {attempt}/{stage_retries}: {e}", file=sys.stderr)
                        time.sleep(wait)
                        t0 = time.time()
                        continue

                    stage_status[stage] = "error"
                    stage_elapsed[stage] = time.time() - t0
                    exit_code = 1
                    if console is not None:
                        console.log(f"[{PALETTE['red']}]✗[/] [bold]{stage}[/] — {e}")
                    else:
                        print(f"ERROR [{stage}]: {e}", file=sys.stderr)

                    if _should_abort_on_error(stage, cfg):
                        if console is not None:
                            console.log(f"[{PALETTE['red']}]✗ aborting — '{stage}' is required by later stages[/]")
                        else:
                            print(f"Aborting: '{stage}' is a dependency of later stages.", file=sys.stderr)
                        raise  # break out of the for-loop via the outer handler
                    else:
                        if console is not None:
                            console.log(f"[{PALETTE['yellow']}]→ continuing past failed '{stage}' (on_stage_error policy)[/]")
                        else:
                            print(f"Continuing past failed '{stage}'.", file=sys.stderr)
                    break  # non-fatal; move to next stage
            # end while
        # end for
    except KeyboardInterrupt:
        if console is not None:
            console.log(f"[{PALETTE['yellow']}]⚡ Interrupted by user[/]")
        else:
            print("\nInterrupted by user.", file=sys.stderr)
        exit_code = 130
    except Exception:
        # A re-raised fatal stage error already logged above; stop the pipeline.
        exit_code = exit_code or 1
    finally:
        if console is not None and stop_event is not None:
            stop_event.set()
            if refresh_thread is not None:
                refresh_thread.join(timeout=1)
            if live is not None:
                live.update(build_hud_view(hud_state))
                live.stop()

    run_elapsed = time.time() - run_start
    if console is not None:
        console.print()
        cur_cols, _ = current_terminal_size()
        print_run_summary(console, terminal_tier(cur_cols), run_dir, stages, stage_status, run_elapsed, exit_code)
    else:
        done_count = len([s for s in stages if stage_status.get(s) == "done"])
        print(f"\nDone: {done_count}/{len(stages)} stages, {run_elapsed:.1f}s, run_dir={run_dir}")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
