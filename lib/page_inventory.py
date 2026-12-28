"""
Ragnarök — lib/page_inventory.py
Valhalla Security Labs

Shared helper that lets the vulnerability stages (08–12) pull the FULL page
inventory discovered by Stage 4's custom crawler. Stage 4 writes a rich,
scope-locked site map to:

    runs/<target>/<run>/site_mapping/<host>_results.json

which lists every reachable in-scope page plus the forms and fields it found.
The audit stages previously only read ffuf/<host>.json all_urls, so when ffuf
produced nothing they had nothing to test. Pulling the site map in fixes
Step 1 ("collect ALL pages from the previous tools") directly.

Pure read-only helpers; missing/ malformed files yield an empty list.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._") or "unknown"


def load_site_mapping_urls(run_dir: Path, host: str) -> list[str]:
    """Return page + form-action URLs from Stage 4's site_mapping for this host."""
    p = Path(run_dir) / "site_mapping" / f"{_safe(host)}_results.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    urls: list[str] = []
    for page in data.get("pages", []) or []:
        u = page.get("url")
        if u:
            urls.append(str(u))
        for form in page.get("forms", []) or []:
            action = form.get("action")
            if action:
                urls.append(str(action))
    # De-dupe preserving order
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def load_site_mapping_forms(run_dir: Path, host: str) -> list[dict[str, Any]]:
    """Return the classified forms (with fields) Stage 4 already found, so a
    stage can test known input surfaces without re-parsing every page."""
    p = Path(run_dir) / "site_mapping" / f"{_safe(host)}_results.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    forms: list[dict[str, Any]] = []
    for page in data.get("pages", []) or []:
        for form in page.get("forms", []) or []:
            forms.append({"page": page.get("url"), **form})
    return forms
