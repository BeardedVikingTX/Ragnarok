"""
Ragnarök — lib/findings_io.py
Valhalla Security Labs

Shared artifact writer for the vulnerability stages (08–12). In addition to
each stage's per-host JSON, real findings (CONFIRMED / MEDIUM) are also written
grouped by CWE to:

    runs/<target>/<run>/<tool>/<CWE-xxx>.json

so a reviewer can open "all the SQLi (CWE-89) hits on this program" in one file,
per the Step-5 contract: IF vulnerability == True -> save under <tool>/<cwe>.json.
FALSE findings are never written here (they stay in the per-host audit file).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

_SAVE_STATUSES = ("CONFIRMED", "MEDIUM")


def _safe(s: str, fallback: str = "unknown") -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip()).strip("._") or fallback


def _write_json_atomic(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return path


def save_by_cwe(
    run_dir: Path,
    tool: str,
    findings: list[dict],
    *,
    statuses: tuple[str, ...] = _SAVE_STATUSES,
) -> list[str]:
    """Group real findings by CWE and write one file per CWE under <tool>/.
    Returns the list of written paths. Existing per-CWE files are merged (by
    finding_id) so re-running a host doesn't drop earlier hits for that CWE."""
    run_dir = Path(run_dir)
    tool_dir = run_dir / tool
    actionable = [f for f in findings if str(f.get("status")) in statuses]
    if not actionable:
        return []

    by_cwe: dict[str, list[dict]] = {}
    for f in actionable:
        cwe = str((f.get("classification") or {}).get("cwe") or "CWE-UNKNOWN").upper()
        by_cwe.setdefault(cwe, []).append(f)

    written: list[str] = []
    for cwe, group in by_cwe.items():
        path = tool_dir / f"{_safe(cwe)}.json"
        existing: dict[str, dict] = {}
        if path.exists():
            try:
                prior = json.loads(path.read_text(encoding="utf-8"))
                for pf in prior.get("findings", []):
                    fid = pf.get("finding_id")
                    if fid:
                        existing[fid] = pf
            except (OSError, json.JSONDecodeError):
                existing = {}
        for f in group:
            fid = f.get("finding_id") or f"{cwe}-{len(existing)}"
            existing[fid] = f

        merged = list(existing.values())
        info = (group[0].get("classification") or {})
        doc = {
            "schema_version": "1.0",
            "tool": tool,
            "cwe": cwe,
            "cwe_title": info.get("cwe_title", ""),
            "cwe_description": info.get("cwe_description", ""),
            "finding_count": len(merged),
            "findings": merged,
        }
        _write_json_atomic(path, doc)
        written.append(str(path))
    return written
