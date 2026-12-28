"""
Ragnarok — lib/program_loader.py
Valhalla Security Labs

Converts a bug bounty program's published policy (.md / .txt — pasted from
HackerOne/Bugcrowd/Intigriti/etc.) into a structured program.json and
pre-stage run manifests (scope.json + domains.json) that the rest of the
pipeline enforces against:

- in_scope / out_of_scope assets (what Stage 1 is even allowed to expand)
- per-asset restrictions (e.g. "no automated scanning on checkout flows")
- automated_tools_allowed — a hard gate, not a warning (see below)
- reward table (for the reporting stage's payout estimate)
- target_slug derivation for runs/<target_slug>/<timestamp>/

THIS IS A BEST-EFFORT PARSER, NOT A LEGAL READING OF THE POLICY. Markdown
policy docs vary wildly in structure. Every program.json this produces is
written with "human_reviewed": false, and ragnarok.py refuses to run a scope
built from one until a human sets that to true — see enforce() below.
Treat the parser's output as a draft you check against the original
document, not as ground truth.

THE automated_tools_allowed GATE:
Some programs explicitly prohibit automated scanners/bots/LLM-driven
testing entirely (not just unverified report submission — the tooling
itself). If parse_program_markdown() finds that language in a "Must Not"
/ "prohibited" section — or cannot locate a "Must Not" section at all
(silence in a policy is not permission) — automated_tools_allowed is set
False and enforce() raises. Ragnarok will not run ANY stage against that
program. There is deliberately no CLI flag to bypass this. Flipping it
requires opening the generated program.json by hand and changing the
field yourself, after rereading the policy — a conscious edit, not a
convenience switch.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import unicodedata
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from lib.schema import (
    DomainsManifest,
    RejectedHost,
    ScopeSnapshot,
    domains_input_path,
    scope_policy_path,
    write_model_atomic,
)


# -----------------------------------------------------------------------------
# Keyword signals for the automated-tooling gate
# -----------------------------------------------------------------------------

_AUTOMATION_BAN_SIGNALS = [
    "automated vulnerability scanner", "automated scanner", "automated tool",
    "automated testing", "automated scanning", "vulnerability scanners",
    r"\bbots?\b", "brute-force tool", "brute force tool",
    r"\bllms?\b", "generative ai", "mass-generate", "mass generate",
]

_MUST_NOT_HEADING_RE = re.compile(
    r"^#{1,4}\s*(must\s*not|prohibited(?:\s+actions?)?|not\s*allowed|disallowed|what\s+you\s+must\s+not\s+do)\b",
    re.IGNORECASE,
)
_MUST_HEADING_RE = re.compile(
    r"^#{1,4}\s*(must|what\s+you\s+must\s+do)\b(?!\s*not)",
    re.IGNORECASE,
)
_ANY_HEADING_RE = re.compile(r"^#{1,6}\s*\S")


# -----------------------------------------------------------------------------
# Program name & filesystem-safe slug helpers
# -----------------------------------------------------------------------------

_GENERIC_HEADINGS = {
    "introduction",
    "overview",
    "summary",
    "program highlights",
    "highlights",
    "policy",
    "program policy",
    "scope",
    "in scope",
    "in-scope",
    "out of scope",
    "out-of-scope",
    "asset scope",
    "bug scope",
    "rules",
    "program rules",
    "rules of engagement",
    "rewards",
    "rewards summary",
    "bounties",
    "safe harbor",
    "disclosure",
    "disclosure policy",
    "vulnerability disclosure policy",
    "confidentiality",
    "confidentiality & disclosure",
    "submission requirements",
    "rights and licenses",
    "about",
    "welcome",
    "background",
    "guidelines",
}

_CAMPAIGN_PREFIX_RE = re.compile(
    r"^(?:focused\s+security\s+campaign|bug\s+bounty\s+campaign|security\s+campaign|campaign)\s*[:\-–—]",
    re.IGNORECASE,
)

_POLICY_TITLE_RE = re.compile(
    r"^#{1,2}\s*(?:hackerone|bugcrowd|intigriti|yeswehack|synack)?\s*"
    r"(?:program\s+)?policy\s*[:\-–—]\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)

_GENERIC_POLICY_SUFFIX_RE = re.compile(
    r"\b(?:proposed\s+)?(?:public\s+|private\s+)?(?:launch\s+)?(?:bug\s+bounty\s+)?policy\b.*$",
    re.IGNORECASE,
)

_INTRO_ENTITY_PATTERNS = (
    re.compile(
        r"^\s*([A-Z][A-Za-z0-9&.,'/\- ]{1,64}?)\s+takes\s+the\s+security\b",
        re.MULTILINE,
    ),
    re.compile(
        r"Welcome\s+to\s+(?:the\s+)?([A-Z][A-Za-z0-9&.,'/\- ]{1,64}?)(?:'s)?\s+"
        r"(?:Bug\s+Bounty|Vulnerability\s+Disclosure|Security)\s+Program\b",
    ),
)

_GENERIC_DOMAINS_STEMS = {"domains", "domain", "scope", "targets", "target", "hosts", "urls", "list"}
_GENERIC_PARENT_DIRS = {"desktop", "downloads", "documents", "tmp", "temp", "home", "root", "ragnarok"}


def slugify(text: str, fallback: str = "target", max_len: int = 64) -> str:
    """Convert arbitrary text into a safe, lowercase ASCII directory slug."""
    if not text:
        return fallback
    norm = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-z0-9]+", "_", norm.lower()).strip("_")
    slug = re.sub(r"_+", "_", slug)[:max_len].strip("_")
    if not slug or slug in {".", ".."}:
        return fallback
    return slug


def _clean_source_stem(source_name: str) -> str:
    if not source_name:
        return ""
    stem = Path(source_name).name
    for suffix in (".program.json", ".json", ".md", ".txt"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    stem = re.sub(
        r"[_\-\s]*(?:hackerone|bugcrowd|intigriti|bbp)?[_\-\s]*(?:program|policy|scope)$",
        "",
        stem,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"[_\-]+", " ", stem).strip()
    return cleaned.title() if cleaned else ""


def extract_program_name(md_text: str, source_name: str = "") -> str:
    """
    Extract a human-readable program name from a policy markdown document,
    skipping boilerplate section headings like '# Introduction' or '# Overview'.
    """
    # 1. Optional YAML frontmatter (title / program_name / program)
    fm_match = re.match(r"^---\s*\n(.*?)\n---\s*\n", md_text, re.DOTALL)
    if fm_match:
        for key in ("program_name", "program", "title"):
            m = re.search(rf"^{key}\s*:\s*[\"']?([^\"'\n]+)[\"']?\s*$", fm_match.group(1), re.MULTILINE | re.IGNORECASE)
            if m:
                candidate = _strip_markdown_inline(m.group(1))
                if candidate and candidate.lower() not in _GENERIC_HEADINGS:
                    return candidate

    # 2. Explicit policy heading like "# HackerOne Program Policy – Valhalla Security Labs Public Launch Policy"
    pol_match = _POLICY_TITLE_RE.search(md_text)
    if pol_match:
        candidate = _strip_markdown_inline(pol_match.group(1))
        candidate = _GENERIC_POLICY_SUFFIX_RE.sub("", candidate).strip(" -–—:|")
        if candidate and candidate.lower() not in _GENERIC_HEADINGS and len(candidate) >= 2:
            return candidate

    # 3. First non-generic H1 heading (skipping campaign titles & boilerplate)
    for m in re.finditer(r"^#\s+(.+)$", md_text, re.MULTILINE):
        heading = _strip_markdown_inline(m.group(1)).strip(" -–—:")
        low = heading.lower()
        if not heading or low in _GENERIC_HEADINGS:
            continue
        if _CAMPAIGN_PREFIX_RE.match(heading):
            continue
        if re.match(r"^(?:hackerone|bugcrowd|intigriti)\s+program\s+policy\b", low):
            continue
        return heading

    # 4. Opening intro-line organization patterns (first 30 lines)
    head_block = "\n".join(md_text.splitlines()[:30])
    for pat in _INTRO_ENTITY_PATTERNS:
        m = pat.search(head_block)
        if m:
            candidate = _strip_markdown_inline(m.group(1)).strip(" -–—:,")
            if candidate and candidate.lower() not in _GENERIC_HEADINGS:
                return candidate

    # 5. Cleaned filename fallback
    from_file = _clean_source_stem(source_name)
    return from_file or "Unnamed Program"


def derive_target_slug(
    program: Optional[dict] = None,
    domains_file: Optional[Path] = None,
    override: Optional[str] = None,
) -> str:
    """
    Determine a deterministic, filesystem-safe target folder name for
    runs/<target_slug>/<timestamp>/.
    Priority: explicit --target override > program_name > domains_file context.
    """
    if override and override.strip():
        return slugify(override)

    if program:
        pname = str(program.get("program_name") or "").strip()
        if pname and pname.lower() not in _GENERIC_HEADINGS and pname.lower() != "unnamed program":
            return slugify(pname)

    if domains_file is not None:
        df = Path(domains_file)
        stem = df.stem.strip()
        if stem.lower() in _GENERIC_DOMAINS_STEMS:
            parent_name = df.resolve().parent.name
            if parent_name and parent_name.lower() not in _GENERIC_PARENT_DIRS:
                return slugify(parent_name)
        if stem:
            return slugify(stem)

    return "target"


# -----------------------------------------------------------------------------
# Host / asset normalization & classification
# -----------------------------------------------------------------------------

_NON_NETWORK_ASSET_TYPES = {
    "source code",
    "source_code",
    "code",
    "mobile",
    "android",
    "ios",
    "android: play store",
    "android: apk",
    "ios: app store",
    "hardware",
    "hardware/iot",
    "smart contract",
    "downloadable executables",
    "executable",
    "other",
}

_SHARED_CODE_HOSTS = {
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "play.google.com",
    "apps.apple.com",
    "hub.docker.com",
    "npmjs.com",
    "pypi.org",
}

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_PROSE_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@/\-])(\*\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+|"
    r"(?:https?://)?(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![A-Za-z0-9\-])",
    re.IGNORECASE,
)
_FALSE_POSITIVE_TLDS = {
    "md", "txt", "json", "yaml", "yml", "xml", "csv", "pdf", "doc", "docx",
    "exe", "apk", "ipa", "zip", "tar", "gz", "py", "js", "ts", "rb", "php",
    "html", "css", "png", "jpg", "jpeg", "svg", "log",
}


def is_valid_hostname(host: str) -> bool:
    """Validate an FQDN or IP literal (without wildcard prefix)."""
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if "." not in host:
        return False
    labels = host.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Reject numeric-only TLD (non-IP)
    if labels[-1].isdigit():
        return False
    return True


def normalize_host_token(raw: str) -> tuple[str, bool, bool]:
    """
    Normalize a raw domain/URL/wildcard token from domains.txt or a Scope table.
    Returns (base_host, is_wildcard, has_path).
    Example:
      'https://*.Example.com:8443/api' -> ('example.com', True, True)
      'mycitadel.lol.'                 -> ('mycitadel.lol', False, False)
    """
    s = (raw or "").strip()
    if not s:
        return "", False, False

    # Strip inline comments if passed raw
    if "#" in s and "://" not in s:
        s = s.split("#", 1)[0].strip()

    # Handle wildcard with scheme (e.g. https://*.example.com)
    is_wildcard = False
    has_scheme = "://" in s
    if has_scheme:
        s_clean = re.sub(r"^(https?://)\*\.", r"\1wildcard-placeholder.", s, flags=re.IGNORECASE)
        if s_clean != s:
            is_wildcard = True
        parsed = urlparse(s_clean)
        host = (parsed.hostname or "").lower().rstrip(".")
        if host.startswith("wildcard-placeholder."):
            host = host[len("wildcard-placeholder."):]
        has_path = bool(parsed.path and parsed.path not in {"", "/"})
        return host, is_wildcard, has_path

    # Bare token (no scheme)
    if s.startswith("*."):
        is_wildcard = True
        s = s[2:]
    elif s.startswith("."):
        s = s[1:]

    # Split path/query/fragment
    has_path = False
    for sep in ("/", "?", "#"):
        if sep in s:
            head, tail = s.split(sep, 1)
            if sep == "/" and tail.strip("/"):
                has_path = True
            s = head

    # Strip userinfo if present
    if "@" in s:
        s = s.rsplit("@", 1)[-1]

    # Strip port (handle IPv6 [::1]:8080 cleanly)
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    elif s.count(":") == 1:
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            s = host_part

    host = s.strip().lower().rstrip(".")
    return host, is_wildcard, has_path


def _is_network_scope_row(row: dict) -> bool:
    """
    Return True if a Scope table row represents a scannable web/network
    domain/host/IP asset rather than a source-code repo, mobile app ID, or
    shared code-hosting URL (so github.com/Org/Repo never allowlists github.com).
    """
    asset_type = str(row.get("type") or "").strip().lower()
    if asset_type in _NON_NETWORK_ASSET_TYPES:
        return False
    if any(kw in asset_type for kw in ("source", "code", "android", "ios", "mobile", "hardware", "executable")):
        return False

    raw_asset = str(row.get("asset") or "").strip()
    if not raw_asset:
        return False

    base_host, _is_wc, has_path = normalize_host_token(raw_asset)
    if not is_valid_hostname(base_host):
        return False

    # Never allowlist shared hosting platforms when a repo/store path is listed
    if base_host in _SHARED_CODE_HOSTS and has_path:
        return False

    return True


def _extract_hosts_from_prose(items: list[str]) -> list[str]:
    """Best-effort extraction of explicit hostnames/wildcards from out-of-scope prose."""
    found: list[str] = []
    seen: set[str] = set()
    for text in items:
        for m in _PROSE_DOMAIN_RE.finditer(text):
            token = m.group(1).strip()
            base, is_wc, has_path = normalize_host_token(token)
            if not is_valid_hostname(base):
                continue
            tld = base.rsplit(".", 1)[-1]
            if tld in _FALSE_POSITIVE_TLDS:
                continue
            if base in _SHARED_CODE_HOSTS and has_path:
                continue
            canonical = f"*.{base}" if is_wc else base
            if canonical not in seen:
                seen.add(canonical)
                found.append(canonical)
    return found


# -----------------------------------------------------------------------------
# Markdown table extraction (generic — finds ANY GFM table, then we pick
# the one whose header matches what a Scope table looks like)
# -----------------------------------------------------------------------------

_SEP_ROW_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")


def _split_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _find_tables(md_text: str) -> list[list[list[str]]]:
    """Returns a list of tables; each table is a list of rows; each row a list of cells."""
    lines = md_text.splitlines()
    tables: list[list[list[str]]] = []
    i = 0
    while i < len(lines) - 1:
        if lines[i].strip().startswith("|") and _SEP_ROW_RE.match(lines[i + 1]):
            header = _split_row(lines[i])
            rows = [header]
            j = i + 2
            while j < len(lines) and lines[j].strip().startswith("|"):
                rows.append(_split_row(lines[j]))
                j += 1
            tables.append(rows)
            i = j
        else:
            i += 1
    return tables


def _strip_markdown_inline(s: str) -> str:
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)            # bold
    s = re.sub(r"__([^_]+)__", r"\1", s)                # alt bold
    s = re.sub(r"`([^`]+)`", r"\1", s)                  # inline code
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)      # [text](url) -> text
    return s.strip()


def _extract_asset_cell(cell: str) -> dict:
    """
    Scope table's first column is usually:
      "**https://mycitadel.lol**<br>description text<br>**No automated
       scanning on X.**"
    Split on <br>, pull the asset identifier (first segment) and any
    restriction sentences out of the rest.
    """
    segments = [seg.strip() for seg in re.split(r"<br\s*/?>", cell) if seg.strip()]
    if not segments:
        return {"asset": "", "description": "", "restrictions": []}

    asset = _strip_markdown_inline(segments[0])
    description_parts = []
    restrictions = []
    for seg in segments[1:]:
        clean = _strip_markdown_inline(seg)
        if re.search(
            r"\bno automated\b|\bno dos\b|\bdo not\b|\bprohibited\b|\brate[\s\-]?limit\b",
            clean,
            re.IGNORECASE,
        ):
            restrictions.append(clean)
        else:
            description_parts.append(clean)

    return {
        "asset": asset,
        "description": " ".join(description_parts).strip(),
        "restrictions": restrictions,
    }


_SCOPE_HEADER_HINTS = {"asset", "assetname", "asset name", "target", "domain"}


def _parse_scope_table(md_text: str) -> list[dict]:
    for table in _find_tables(md_text):
        if len(table) < 2:
            continue
        header = [_strip_markdown_inline(h).lower().strip() for h in table[0]]
        if not any(h in _SCOPE_HEADER_HINTS for h in header):
            continue

        col_map = {}
        for idx, h in enumerate(header):
            key = re.sub(r"[^a-z]+", "_", h).strip("_")
            col_map[idx] = key or f"col{idx}"

        rows_out = []
        for row in table[1:]:
            rec = {}
            for idx, cell in enumerate(row):
                key = col_map.get(idx, f"col{idx}")
                rec[key] = cell
            asset_cell = row[0] if row else ""
            parsed_asset = _extract_asset_cell(asset_cell)
            rows_out.append({
                "asset": parsed_asset["asset"],
                "description": parsed_asset["description"],
                "restrictions": parsed_asset["restrictions"],
                "type": _strip_markdown_inline(rec.get("type", "")),
                "coverage": _strip_markdown_inline(rec.get("coverage", "")),
                "max_severity": _strip_markdown_inline(rec.get("max_severity", "")),
                "bounty": _strip_markdown_inline(rec.get("bounty", "")),
                "raw_row": row,
            })
        return rows_out
    return []


# -----------------------------------------------------------------------------
# Rewards Summary extraction
# -----------------------------------------------------------------------------

_REWARDS_HEADING_RE = re.compile(r"^#{1,3}\s*rewards\s*summary", re.IGNORECASE)
_SEVERITY_WORDS = ("low", "medium", "high", "critical")
_MONEY_RE = re.compile(r"\$[\d,]+(?:\.\d+)?")


def _severity_from_header_cell(cell: str) -> Optional[str]:
    low = cell.lower()
    for sev in _SEVERITY_WORDS:
        if re.search(rf"\b{sev}\b", low):
            return sev
    return None


def _money_from_cell(cell: str) -> Optional[int]:
    """First dollar figure in a cell, as an int, or None if there isn't one."""
    m = _MONEY_RE.search(cell)
    if not m:
        return None
    digits = re.sub(r"[^\d]", "", m.group(0).split(".", 1)[0])
    return int(digits) if digits else None


def _parse_rewards_section(md_text: str) -> dict:
    lines = md_text.splitlines()
    start = None
    for i, line in enumerate(lines):
        if _REWARDS_HEADING_RE.match(line):
            start = i + 1
            break
    if start is None:
        return {"currency_amounts_found": False, "table": []}

    block: list[str] = []
    for line in lines[start:]:
        if _ANY_HEADING_RE.match(line):
            break
        block.append(line)

    row_lines = [
        l.rstrip().rstrip("\\").rstrip()
        for l in block
        if "|" in l and not _SEP_ROW_RE.match(l)
    ]
    if not row_lines:
        return {"currency_amounts_found": False, "table": []}

    header_cells = [c.strip() for c in row_lines[0].split("|")]
    header_cells = [c for c in header_cells if c]
    severity_cols: dict[int, str] = {}
    for idx, cell in enumerate(header_cells):
        sev = _severity_from_header_cell(cell)
        if sev:
            severity_cols[idx] = sev

    table: list[dict] = []
    any_money = False

    for raw_row in row_lines[1:]:
        cells = [c.strip() for c in raw_row.split("|")]
        cells = [c for c in cells if c != ""]
        if not cells:
            continue
        asset_group = _strip_markdown_inline(cells[0])
        rec: dict[str, Any] = {"asset_group": asset_group}
        for idx, cell in enumerate(cells):
            sev = severity_cols.get(idx)
            if not sev:
                continue
            amount = _money_from_cell(cell)
            if amount is not None:
                any_money = True
            rec[sev] = {"raw": _strip_markdown_inline(cell), "amount_usd": amount}
        table.append(rec)

    return {"currency_amounts_found": any_money, "table": table}


# -----------------------------------------------------------------------------
# Must / Must Not section extraction
# -----------------------------------------------------------------------------

def _extract_bullets_under_heading(lines: list[str], heading_re: re.Pattern) -> list[str]:
    out = []
    capture = False
    for line in lines:
        if heading_re.match(line):
            capture = True
            continue
        if capture and _ANY_HEADING_RE.match(line) and not heading_re.match(line):
            capture = False
            continue
        if capture:
            m = re.match(r"^\s*(?:[\*\-]|\d+\.)\s+(.*)", line)
            if m:
                out.append(_strip_markdown_inline(m.group(1)).rstrip("."))
    return out


def _detect_automated_tools_allowed(must_not: list[str]) -> tuple[bool, list[str]]:
    """
    Fail-closed detector for automated tooling prohibitions.
    Returns (allowed, matched_phrases).

    If no 'Must Not' / 'Prohibited' bullets were found at all, returns
    (False, ['no_must_not_section_found_review_required']) — silence in a
    policy is never treated as permission.
    """
    if not must_not:
        return False, ["no_must_not_section_found_review_required"]

    matched = []
    for item in must_not:
        for pat in _AUTOMATION_BAN_SIGNALS:
            if re.search(pat, item, re.IGNORECASE):
                matched.append(item)
                break
    return (len(matched) == 0), matched


# -----------------------------------------------------------------------------
# Public parsing entry points
# -----------------------------------------------------------------------------

def _write_json_atomic(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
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


def parse_program_markdown(md_text: str, source_name: str = "") -> dict:
    lines = md_text.splitlines()

    title = extract_program_name(md_text, source_name=source_name)
    target_slug = slugify(title)

    must = _extract_bullets_under_heading(lines, _MUST_HEADING_RE)
    must_not = _extract_bullets_under_heading(lines, _MUST_NOT_HEADING_RE)
    automated_tools_allowed, automation_signals = _detect_automated_tools_allowed(must_not)

    scope_rows = _parse_scope_table(md_text)
    in_scope: list[dict] = []
    out_of_scope_table_rows: list[dict] = []
    for r in scope_rows:
        cov = str(r.get("coverage") or "").lower()
        if "out of scope" in cov or "out-of-scope" in cov:
            out_of_scope_table_rows.append(r)
        else:
            in_scope.append(r)

    out_of_scope_assets_re = re.compile(r"^#{1,4}\s*out\s*of\s*scope\s*assets\b", re.IGNORECASE)
    out_of_scope_bugs_re = re.compile(r"^#{1,4}\s*out\s*of\s*scope\s*bugs\b", re.IGNORECASE)
    out_of_scope_any_re = re.compile(r"^#{1,4}\s*out\s*of\s*scope\b", re.IGNORECASE)

    out_of_scope_assets = _extract_bullets_under_heading(lines, out_of_scope_assets_re)
    out_of_scope_bugs = _extract_bullets_under_heading(lines, out_of_scope_bugs_re)
    out_of_scope = _extract_bullets_under_heading(lines, out_of_scope_any_re)

    # Extract explicit out-of-scope hosts from table rows + Out of Scope Assets prose
    oos_hosts = _extract_hosts_from_prose(out_of_scope_assets)
    for r in out_of_scope_table_rows:
        base, is_wc, _ = normalize_host_token(r.get("asset", ""))
        if is_valid_hostname(base):
            tok = f"*.{base}" if is_wc else base
            if tok not in oos_hosts:
                oos_hosts.append(tok)

    # Extract normalized scannable in-scope hosts (excluding source-code repos & mobile apps)
    in_scope_hosts: list[str] = []
    asset_restrictions: dict[str, list[str]] = {}
    for r in in_scope:
        if not _is_network_scope_row(r):
            continue
        base, is_wc, _ = normalize_host_token(r.get("asset", ""))
        tok = f"*.{base}" if is_wc else base
        if tok not in in_scope_hosts:
            in_scope_hosts.append(tok)
        if r.get("restrictions"):
            asset_restrictions[base] = list(r["restrictions"])

    rewards = _parse_rewards_section(md_text)
    # Normalize a reward model: cash when the policy lists $ figures, otherwise a
    # default severity->points model (VDP-style programs with no bounty table).
    if rewards.get("currency_amounts_found"):
        rewards["reward_model"] = "cash"
    else:
        rewards["reward_model"] = "points"
        rewards["default_points"] = {"critical": 40, "high": 20, "medium": 10, "low": 5}

    has_safe_harbor = bool(
        re.search(r"^#{1,4}\s*safe\s*harbor\b", md_text, re.IGNORECASE | re.MULTILINE)
        or re.search(r"\bgold\s+standard\s+safe\s+harbor\b", md_text, re.IGNORECASE)
    )
    requires_research_header = None
    header_match = re.search(
        r"custom header[:\s]*`?([A-Za-z0-9\-]+)\s*:\s*<?([^`\n]+)>?`?",
        md_text,
        re.IGNORECASE,
    )
    if header_match:
        requires_research_header = header_match.group(1).strip()

    return {
        "schema_version": "2.0",
        "human_reviewed": False,
        "_WARNING": (
            "Auto-generated from a markdown policy by a best-effort parser. "
            "Re-read the original document and set human_reviewed=true "
            "yourself before this file is allowed to drive a run. Do not "
            "trust in_scope/out_of_scope or automated_tools_allowed blindly."
        ),
        "source_file": source_name,
        "program_name": title,
        "target_slug": target_slug,
        "automated_tools_allowed": automated_tools_allowed,
        "automated_tools_ban_evidence": automation_signals,
        "requires_research_header": requires_research_header,
        "safe_harbor_present": has_safe_harbor,
        "rules": {
            "must": must,
            "must_not": must_not,
        },
        "in_scope": in_scope,
        "in_scope_hosts": in_scope_hosts,
        "out_of_scope": out_of_scope,
        "out_of_scope_assets": out_of_scope_assets,
        "out_of_scope_bugs": out_of_scope_bugs,
        "out_of_scope_hosts": oos_hosts,
        "asset_restrictions": asset_restrictions,
        "rewards": rewards,
    }


def program_json_from_markdown(md_path: Path, out_path: Optional[Path] = None) -> Path:
    md_text = md_path.read_text(encoding="utf-8", errors="replace")
    data = parse_program_markdown(md_text, source_name=md_path.name)
    out_path = out_path or md_path.with_suffix(".program.json")
    return _write_json_atomic(out_path, data)


# -----------------------------------------------------------------------------
# Runtime enforcement — called from ragnarok.py before ANY stage runs
# -----------------------------------------------------------------------------

class ScopeViolation(RuntimeError):
    pass


def enforce(program: dict) -> None:
    """
    Hard gate. Raises ScopeViolation (ragnarok.py should catch this, print
    it, and exit nonzero — never continue past it, never offer a flag
    to skip it from the command line).
    """
    if not program.get("human_reviewed", False):
        raise ScopeViolation(
            f"{program.get('source_file', 'program.json')} has not been marked "
            f"human_reviewed: true. Open it, check in_scope/out_of_scope and "
            f"automated_tools_allowed against the real policy, then set that "
            f"field yourself. Refusing to run."
        )
    if program.get("automated_tools_allowed") is not True:
        evidence = program.get("automated_tools_ban_evidence") or []
        raise ScopeViolation(
            "This program's policy prohibits automated tooling or requires manual "
            f"confirmation (evidence: {evidence!r}). Ragnarok will not run any stage "
            "against it — recon, scanning, and the AI loop are all "
            "automated tools under that language. Test this program "
            "by hand, or re-check whether this restriction really applies "
            "to the assets you intend to touch."
        )


# -----------------------------------------------------------------------------
# Host matching & pre-stage manifest builders
# -----------------------------------------------------------------------------

def _host_matches_rule(candidate_base: str, rule_base: str, rule_is_wildcard: bool) -> bool:
    """
    Domain-suffix match:
      - rule 'example.com' or '*.example.com' matches 'example.com' and 'sub.example.com'.
      - never matches partial suffix collisions like 'notexample.com'.
    """
    if not candidate_base or not rule_base:
        return False
    return candidate_base == rule_base or candidate_base.endswith("." + rule_base)


def _extract_program_host_rules(program: dict) -> tuple[list[tuple[str, bool]], list[tuple[str, bool]]]:
    """
    Build normalized (base_host, is_wildcard) allow/deny lists from a program dict.
    Supports both v2.0 (pre-extracted in_scope_hosts / out_of_scope_hosts) and
    v1.0 program.json files seamlessly.
    """
    allow_rules: list[tuple[str, bool]] = []
    deny_rules: list[tuple[str, bool]] = []

    raw_allow = program.get("in_scope_hosts")
    if raw_allow is not None:
        for tok in raw_allow:
            base, is_wc, _ = normalize_host_token(str(tok))
            if is_valid_hostname(base):
                allow_rules.append((base, is_wc))
    else:
        for row in program.get("in_scope", []):
            if not isinstance(row, dict) or not _is_network_scope_row(row):
                continue
            base, is_wc, _ = normalize_host_token(str(row.get("asset") or ""))
            if is_valid_hostname(base):
                allow_rules.append((base, is_wc))

    for tok in program.get("out_of_scope_hosts") or []:
        base, is_wc, _ = normalize_host_token(str(tok))
        if is_valid_hostname(base):
            deny_rules.append((base, is_wc))

    return allow_rules, deny_rules


def filter_hosts_with_reasons(
    program: dict,
    hosts: list[str],
) -> tuple[list[str], list[RejectedHost]]:
    """
    Cross-check candidate hosts (literals, wildcards, or URLs) against a
    program's in_scope_hosts and out_of_scope_hosts.
    Out-of-scope rules always take precedence over in-scope rules.
    Returns (allowed_hosts, list[RejectedHost]).
    """
    allow_rules, deny_rules = _extract_program_host_rules(program)

    allowed: list[str] = []
    rejected: list[RejectedHost] = []

    for raw in hosts:
        base, is_wc, _ = normalize_host_token(raw)
        norm = f"*.{base}" if is_wc else base
        if not is_valid_hostname(base):
            rejected.append(RejectedHost(raw=raw, normalized=norm, reason="invalid_syntax"))
            continue

        if any(_host_matches_rule(base, d_base, d_wc) for d_base, d_wc in deny_rules):
            rejected.append(RejectedHost(raw=raw, normalized=norm, reason="explicitly_out_of_scope"))
            continue

        if any(_host_matches_rule(base, a_base, a_wc) for a_base, a_wc in allow_rules):
            allowed.append(raw)
        else:
            rejected.append(RejectedHost(raw=raw, normalized=norm, reason="not_in_scope_table"))

    return allowed, rejected


def hosts_allowed_by_program(program: dict, hosts: list[str]) -> tuple[list[str], list[str]]:
    """
    Backward-compatible wrapper returning (allowed, rejected_raw_strings).
    """
    allowed, rejected_objs = filter_hosts_with_reasons(program, hosts)
    return allowed, [r.raw for r in rejected_objs]


def build_scope_snapshot(
    program: Optional[dict] = None,
    resolved_path: Optional[Path] = None,
    target_slug: Optional[str] = None,
) -> ScopeSnapshot:
    """Build the immutable ScopeSnapshot model for run_dir/scope.json."""
    if not program:
        return ScopeSnapshot(
            enforced=False,
            target_slug=slugify(target_slug) if target_slug else "target",
        )

    allow_rules, deny_rules = _extract_program_host_rules(program)
    in_scope_hosts = [f"*.{b}" if wc else b for b, wc in allow_rules]
    out_of_scope_hosts = [f"*.{b}" if wc else b for b, wc in deny_rules]

    # Collect per-asset restrictions if not already precomputed
    restrictions = dict(program.get("asset_restrictions") or {})
    if not restrictions:
        for row in program.get("in_scope", []):
            if isinstance(row, dict) and row.get("restrictions"):
                base, _, _ = normalize_host_token(str(row.get("asset") or ""))
                if base:
                    restrictions[base] = list(row["restrictions"])

    slug = target_slug or program.get("target_slug") or derive_target_slug(program=program)
    return ScopeSnapshot(
        enforced=True,
        human_reviewed=bool(program.get("human_reviewed", False)),
        automated_tools_allowed=bool(program.get("automated_tools_allowed", False)),
        program_name=program.get("program_name"),
        target_slug=slugify(slug),
        source_file=program.get("source_file"),
        resolved_path=str(resolved_path or program.get("_resolved_path") or ""),
        requires_research_header=program.get("requires_research_header"),
        safe_harbor_present=bool(program.get("safe_harbor_present", False)),
        in_scope_hosts=in_scope_hosts,
        out_of_scope_hosts=out_of_scope_hosts,
        asset_restrictions=restrictions,
        in_scope=list(program.get("in_scope") or []),
        out_of_scope=list(program.get("out_of_scope") or []),
        rules=dict(program.get("rules") or {"must": [], "must_not": []}),
        rewards=dict(program.get("rewards") or {}),
    )


def build_domains_manifest(
    domains_file: Path,
    program: Optional[dict] = None,
    target_slug: Optional[str] = None,
) -> DomainsManifest:
    """
    Parse, normalize, deduplicate, and (if a program policy is active)
    pre-filter domains.txt BEFORE Stage 1 runs.
    """
    df = Path(domains_file).expanduser().resolve()
    raw_lines = [
        line.strip()
        for line in df.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

    wildcards: list[str] = []
    literals: list[str] = []
    invalid_entries: list[str] = []
    rejected_by_policy: list[RejectedHost] = []

    seen_wildcards: set[str] = set()
    seen_literals: set[str] = set()

    # First pass: normalize & deduplicate
    normalized_candidates: list[tuple[str, str, bool]] = []  # (raw, canonical, is_wildcard)
    for raw in raw_lines:
        base, is_wc, _ = normalize_host_token(raw)
        if not is_valid_hostname(base):
            invalid_entries.append(raw)
            continue
        canonical = f"*.{base}" if is_wc else base
        if is_wc:
            if canonical in seen_wildcards:
                continue
            seen_wildcards.add(canonical)
        else:
            if canonical in seen_literals:
                continue
            seen_literals.add(canonical)
        normalized_candidates.append((raw, canonical, is_wc))

    # Second pass: optional pre-stage policy gate
    if program:
        raw_list = [c[0] for c in normalized_candidates]
        allowed_set = set()
        allowed_raws, rejected_objs = filter_hosts_with_reasons(program, raw_list)
        allowed_set.update(allowed_raws)
        rejected_by_policy.extend(rejected_objs)
        accepted = [c for c in normalized_candidates if c[0] in allowed_set]
    else:
        accepted = normalized_candidates

    for _raw, canonical, is_wc in accepted:
        if is_wc:
            wildcards.append(canonical)
        else:
            literals.append(canonical)

    wildcards.sort()
    literals.sort()

    slug = target_slug or derive_target_slug(program=program, domains_file=df)
    return DomainsManifest(
        source_file=str(df),
        target_slug=slugify(slug),
        policy_enforced=bool(program),
        wildcards=wildcards,
        literals=literals,
        rejected_by_policy=rejected_by_policy,
        invalid_entries=invalid_entries,
        total_input=len(raw_lines),
        total_accepted=len(wildcards) + len(literals),
    )


def materialize_run_manifests(
    run_dir: Path,
    domains_file: Optional[Path] = None,
    program: Optional[dict] = None,
    target_slug: Optional[str] = None,
) -> tuple[ScopeSnapshot, Optional[DomainsManifest]]:
    """
    Atomically write run_dir/scope.json (always) and run_dir/domains.json
    (whenever domains_file is provided) before any stage executes.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    slug = target_slug or derive_target_slug(program=program, domains_file=domains_file)

    scope_snap = build_scope_snapshot(program=program, target_slug=slug)
    write_model_atomic(scope_policy_path(run_dir), scope_snap)

    domains_manifest: Optional[DomainsManifest] = None
    if domains_file is not None:
        domains_manifest = build_domains_manifest(
            domains_file=domains_file,
            program=program,
            target_slug=slug,
        )
        write_model_atomic(domains_input_path(run_dir), domains_manifest)

    return scope_snap, domains_manifest


# -----------------------------------------------------------------------------
# Program library — a reusable per-program profile under runs/<slug>/ that
# `--scope <policy.md>` writes and `--program <name>` re-runs by name.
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


def derive_domains_from_program(program: dict) -> list[str]:
    """Build the run's domain list (wildcards + literals, one token each) from a
    parsed program's in_scope_hosts, falling back to the in_scope table rows."""
    hosts: list[str] = []
    for tok in (program.get("in_scope_hosts") or []):
        base, is_wc, _ = normalize_host_token(str(tok))
        if is_valid_hostname(base):
            hosts.append(f"*.{base}" if is_wc else base)
    if not hosts:
        for row in program.get("in_scope", []):
            if isinstance(row, dict) and _is_network_scope_row(row):
                base, is_wc, _ = normalize_host_token(str(row.get("asset") or ""))
                if is_valid_hostname(base):
                    hosts.append(f"*.{base}" if is_wc else base)
    seen: set[str] = set()
    out: list[str] = []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def program_profile_path(runs_dir: Path | str, slug: str) -> Path:
    """Canonical saved-profile path: runs/<slug>/program.json."""
    return Path(runs_dir).expanduser() / slugify(slug) / "program.json"


def program_domains_path(runs_dir: Path | str, slug: str) -> Path:
    """Derived domains list path: runs/<slug>/domains.txt."""
    return Path(runs_dir).expanduser() / slugify(slug) / "domains.txt"


def save_program_profile(program: dict, runs_dir: Path | str, slug: str) -> tuple[Path, Path]:
    """Persist a parsed program as a reusable profile under runs/<slug>/.
    Writes program.json (the reviewable scope) + domains.txt (derived targets).
    Returns (program_json_path, domains_txt_path)."""
    base = Path(runs_dir).expanduser() / slugify(slug)
    base.mkdir(parents=True, exist_ok=True)
    prog_path = _write_json_atomic(base / "program.json", program)
    domains = derive_domains_from_program(program)
    domains_path = _write_text_atomic(base / "domains.txt",
                                      "\n".join(domains) + ("\n" if domains else ""))
    return prog_path, domains_path


def load_program_profile(runs_dir: Path | str, slug: str) -> Optional[dict]:
    """Load a saved program profile (runs/<slug>/program.json), or None."""
    p = program_profile_path(runs_dir, slug)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None
