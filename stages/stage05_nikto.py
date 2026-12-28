"""
Ragnarok — stages/stage05_nikto.py
Valhalla Security Labs

Stage 5: Nikto web server vulnerability & misconfiguration scanning.

Input :  live_scope.json            (from Stage 2 — array of LiveHost)
         full_scope.txt             (from Stage 1 — reconciled against Stage 2)
         httpx/dud_output.json      (optional — dead Stage 1 hosts skipped)
         ffuf/<host>.json           (optional, from Stage 4 — URL context)
         run_dir/scope.json         (optional — enforced in/out-of-scope policy)

Output:  nikto/<domain>.json        (NiktoResult — contract for Stage 6+)
         nikto/<domain>_results.json (detailed triage report: confirmed vs
                                       needs-review vs likely-false-positive
                                       vs hardening/info)
         nikto/<domain>_results.txt  (human-readable scan & triage summary)
         nikto/<domain>_raw.json     (raw Nikto JSON output)
         nikto_result.json           (stage provenance / audit trail)

Tools:   nikto (-Format json)

Execution order (strictly sequential, domain-by-domain):
  For each target domain/subdomain:
    1. Compare against scope.json (out_of_scope_hosts / in_scope_hosts) and
       Runner.guard_host() (deny_cidrs) — skip immediately if out-of-scope.
    2. Run Nikto with bounded -maxtime, profile-scaled -Pause, -Tuning,
       and Bug Bounty Program attribution headers (-Add-header).
    3. Parse Nikto JSON (supports both pre-2.5.0 object and 2.5.0+ array)
       and classify findings into potential vulnerabilities (high/medium)
       vs. hardening/informational items (low/info).
    4. CONFIRMATION PASS: Nikto's "vulnerable" verdicts are string/banner
       matches, not verified behavior. For every high/medium finding (bounded
       by nikto.confirmation.max_checks_per_host), issue ONE safe, read-only
       re-request of the flagged URL and apply a category-specific check —
       does the reflected-XSS payload actually come back unescaped? does a
       "leaked" file actually contain that file type's real content? does
       the claimed old-software CVE's banner actually match the LIVE banner?
       Each finding is bucketed as confirmed / needs_manual_review /
       likely_false_positive. Nothing here performs exploitation — only
       read-only verification requests, same spirit as the rest of the
       pipeline's "never auto-escalate past confirmation" rule.
    5. Save nikto/<domain>.json, nikto/<domain>_results.json, and
       nikto/<domain>_results.txt atomically.
    6. Send a per-domain Telegram dispatch leading with CONFIRMED count,
       not raw Nikto pattern-match count, so the headline number means
       something.
    7. Advance to the next domain until all targets are complete.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin

from lib import ai
from lib import notifier
from lib import webcheck
from lib.normalize import normalize_domain, normalize_url, url_host
from lib.runner import Runner
from lib.schema import (
    ARTIFACTS,
    NiktoFinding,
    NiktoResult,
    ScopeSnapshot,
    ffuf_path,
    nikto_path,
    scope_policy_path,
)


# -----------------------------------------------------------------------------
# Regex & triage classification rules
# -----------------------------------------------------------------------------

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

_HIGH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("remote_code_execution", re.compile(r"\b(rce|remote code execution|command injection|arbitrary code|shell upload|webshell)\b", re.I)),
    ("sql_injection", re.compile(r"\b(sql injection|sqli)\b", re.I)),
    ("xss", re.compile(r"\b(cross[- ]site scripting|xss)\b", re.I)),
    ("path_traversal", re.compile(r"\b(directory traversal|path traversal|\.\./|local file inclusion|lfi|rfi|arbitrary file read)\b", re.I)),
    ("auth_bypass", re.compile(r"\b(auth(?:entication)? bypass|default credentials|default password|unauthenticated admin|backdoor)\b", re.I)),
    ("sensitive_exposure", re.compile(r"(\.git/|\.env\b|\.htpasswd|wp-config|config\.php\.bak|database\.sql|\.sql\.gz|id_rsa|private key|credentials\.json|phpinfo\(|/server-status\b)", re.I)),
    ("dangerous_http_method", re.compile(r"\bhttp (put|delete) method\b.*\b(enabled|allowed|appears|save|delete)\b", re.I)),
)

_MEDIUM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("directory_indexing", re.compile(r"\b(directory indexing|directory listing|index of /)\b", re.I)),
    ("outdated_software", re.compile(r"\b(appears to be outdated|end of life|eol|vulnerable version)\b", re.I)),
    ("http_trace_xst", re.compile(r"\b(http trace|track method|cross[- ]site tracing|xst)\b", re.I)),
    ("cors_misconfig", re.compile(r"\b(access-control-allow-origin|wildcard cors|cors)\b", re.I)),
    ("cookie_flag", re.compile(r"\bcookie\b.*\b(without the httponly|without the secure|missing httponly|missing secure)\b", re.I)),
    ("admin_or_backup_path", re.compile(r"\b(admin(?:istrator)?|phpmyadmin|manager/html|backup|staging|debug|swagger|graphql|console|actuator)\b", re.I)),
    ("known_vuln_ref", re.compile(r"\b(vulnerable|vulnerability|exploit|overflow|disclosure of|arbitrary)\b", re.I)),
)

_LOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("missing_security_header", re.compile(r"\b(x-frame-options|x-content-type-options|strict-transport-security|content-security-policy|referrer-policy|permissions-policy|anti-clickjacking|header is not present|header is not set)\b", re.I)),
    ("banner_disclosure", re.compile(r"\b(x-powered-by|server leaks|retrieved x-powered-by|server banner|via header|uncommon header)\b", re.I)),
    ("robots_or_options", re.compile(r"\b(robots\.txt|sitemap\.xml|allowed http methods|options:)\b", re.I)),
)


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
    """
    Combine Stage 2 live hosts with any Stage 1 hosts that weren't already
    confirmed dead by Stage 2 (httpx/dud_output.json).
    Returns (target_records, reconciliation_stats).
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
            "title": lh.get("title"),
            "webserver": lh.get("webserver"),
            "tech": lh.get("tech") or [],
            "host_ip": lh.get("host_ip"),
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
            "title": None,
            "webserver": None,
            "tech": [],
            "host_ip": None,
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
# Nikto JSON parsing & vulnerability classification
# -----------------------------------------------------------------------------

def _classify_finding(finding: NiktoFinding) -> dict[str, Any]:
    """
    Classify a NiktoFinding into (severity, category, is_potential_vuln, cve_ids).
    """
    text = " ".join(
        str(x) for x in (finding.msg or "", finding.url or "", finding.references or "") if x
    )
    cves = sorted({m.group(0).upper() for m in _CVE_RE.finditer(text)})

    for category, pattern in _HIGH_PATTERNS:
        if pattern.search(text):
            return {
                "severity": "high",
                "category": category,
                "is_potential_vuln": True,
                "cve_ids": cves,
            }

    if cves:
        return {
            "severity": "high",
            "category": "cve_referenced",
            "is_potential_vuln": True,
            "cve_ids": cves,
        }

    for category, pattern in _MEDIUM_PATTERNS:
        if pattern.search(text):
            return {
                "severity": "medium",
                "category": category,
                "is_potential_vuln": True,
                "cve_ids": [],
            }

    for category, pattern in _LOW_PATTERNS:
        if pattern.search(text):
            return {
                "severity": "low",
                "category": category,
                "is_potential_vuln": False,
                "cve_ids": [],
            }

    return {
        "severity": "info",
        "category": "informational",
        "is_potential_vuln": False,
        "cve_ids": [],
    }


def _parse_nikto_json(json_path: Path) -> tuple[list[NiktoFinding], dict[str, Any]]:
    """
    Parse Nikto JSON output into deduplicated, classified NiktoFinding objects
    plus host-level metadata (banner, ip, port).

    Handles both Nikto pre-2.5.0 (top-level dict) and 2.5.0+ (top-level list).
    """
    meta: dict[str, Any] = {"banner": None, "ip": None, "port": None}
    if not json_path.exists():
        return [], meta

    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except (json.JSONDecodeError, OSError):
        return [], meta

    if isinstance(data, list):
        hosts = data
    elif isinstance(data, dict):
        hosts = [data]
    else:
        return [], meta

    findings: list[NiktoFinding] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    for h in hosts:
        if not isinstance(h, dict):
            continue
        if not meta["banner"] and h.get("banner"):
            meta["banner"] = str(h.get("banner"))
        if not meta["ip"] and h.get("ip"):
            meta["ip"] = str(h.get("ip"))
        if not meta["port"] and h.get("port"):
            meta["port"] = str(h.get("port"))

        vulns = h.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue

        for v in vulns:
            if not isinstance(v, dict):
                continue

            vid = str(v["id"]) if v.get("id") is not None else None
            method = str(v["method"]) if v.get("method") is not None else None
            url = str(v["url"]) if v.get("url") is not None else None
            msg = v.get("msg") or v.get("finding")
            msg_str = str(msg) if msg is not None else None
            refs = v.get("references")
            refs_str = str(refs) if refs is not None else None

            dedupe_key = (vid or "", method or "", url or "", msg_str or "")
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)

            raw_finding = NiktoFinding(
                id=vid,
                method=method,
                url=url,
                msg=msg_str,
                references=refs_str,
            )
            triage = _classify_finding(raw_finding)
            findings.append(
                NiktoFinding(
                    id=vid,
                    method=method,
                    url=url,
                    msg=msg_str,
                    references=refs_str,
                    severity=triage["severity"],
                    category=triage["category"],
                    is_potential_vuln=triage["is_potential_vuln"],
                    cve_ids=triage["cve_ids"],
                )
            )

    return findings, meta


def _summarize_triage(findings: list[NiktoFinding]) -> dict[str, Any]:
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    potential_vulns: list[dict[str, Any]] = []
    hardening_and_info: list[dict[str, Any]] = []
    all_cves: set[str] = set()

    for f in findings:
        d = f.model_dump()
        sev = str(d.get("severity") or "info").lower()
        if sev not in counts:
            sev = "info"
        counts[sev] += 1
        for cve in d.get("cve_ids") or []:
            all_cves.add(str(cve).upper())
        if d.get("is_potential_vuln") or sev in ("high", "medium"):
            potential_vulns.append(d)
        else:
            hardening_and_info.append(d)

    # Sort potential vulnerabilities: high before medium
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    potential_vulns.sort(key=lambda item: (order.get(str(item.get("severity")), 9), str(item.get("url") or "")))

    return {
        "severity_counts": counts,
        "potential_vulnerabilities": potential_vulns,
        "hardening_and_info": hardening_and_info,
        "cve_ids": sorted(all_cves),
    }


# -----------------------------------------------------------------------------
# Confirmation pass
#
# Nikto's "is_potential_vuln" verdict (above) is a string/banner match against
# its own canned test payloads — it never checks whether the payload actually
# did anything on THIS target. A WAF/CDN edge reflecting Nikto's literal probe
# string back in a block page produces an identical "XSS found" match to a
# genuinely vulnerable app. This pass re-requests each flagged URL exactly
# once (read-only, no exploitation, no parameter fuzzing beyond what Nikto
# already sent) and applies a category-specific check for real evidence.
#
# Every finding ends up in exactly one bucket:
#   confirmed              — live evidence directly substantiates the claim
#   needs_manual_review    — plausible, specific, but not safely auto-verifiable
#                             (e.g. SQLi/RCE/auth-bypass banner guesses) — we
#                             still capture live evidence for the human to look
#                             at, we just don't claim to have confirmed it
#   likely_false_positive  — the re-check actively contradicts the claim
#   not_checked            — bounded out by max_checks_per_host
# -----------------------------------------------------------------------------

_SENSITIVE_FILE_MARKERS: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    # (path pattern, required body marker) — order matters, first match wins
    (re.compile(r"\.git/config\b", re.I), re.compile(r"\[core\]|repositoryformatversion", re.I)),
    (re.compile(r"\.git/HEAD\b", re.I), re.compile(r"^ref:\s*refs/", re.I | re.M)),
    (re.compile(r"\.env\b", re.I), re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M)),
    (re.compile(r"wp-config", re.I), re.compile(r"DB_NAME|define\(\s*['\"]DB_", re.I)),
    (re.compile(r"\.htpasswd", re.I), re.compile(r"^[^:\s]+:\$?[A-Za-z0-9./$]+", re.M)),
    (re.compile(r"id_rsa|private[_-]?key", re.I), re.compile(r"-----BEGIN(?: RSA)? PRIVATE KEY-----", re.I)),
    (re.compile(r"credentials\.json", re.I), re.compile(r"\"(password|secret|client_secret|private_key)\"", re.I)),
    (re.compile(r"server-status", re.I), re.compile(r"Apache Server Status", re.I)),
    (re.compile(r"phpinfo", re.I), re.compile(r"phpinfo\(\)|PHP Version", re.I)),
    (re.compile(r"database\.sql|\.sql\.gz", re.I), re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
)

_LFI_TARGET_MARKER = re.compile(r"root:.*:0:0:", re.I)


def _resolve_finding_url(base_url: str, finding_url: Optional[str]) -> Optional[str]:
    if not finding_url:
        return None
    if finding_url.lower().startswith(("http://", "https://")):
        return finding_url
    return urljoin(base_url if base_url.endswith("/") else base_url + "/", finding_url.lstrip("/"))


def _live_fetch(
    url: str,
    headers: dict[str, str],
    timeout: int,
    verify_tls: bool,
) -> tuple[Optional[int], str, bool]:
    """One bounded, read-only GET. Returns (status_code, body_snippet, errored)."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = None
    if url.lower().startswith("https://") and not verify_tls:
        ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            raw = resp.read(65536)
            return int(status), raw.decode("utf-8", errors="replace"), False
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(65536)
            body = raw.decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return int(e.code), body, False
    except Exception:  # noqa: BLE001 — network errors just mean "can't confirm"
        return None, "", True


def _confirm_finding(
    finding_dict: dict[str, Any],
    base_url: str,
    live_meta: dict[str, Any],
    headers: dict[str, str],
    timeout: int,
    verify_tls: bool,
) -> tuple[str, str]:
    """Returns (confirmation_status, evidence_note)."""
    category = str(finding_dict.get("category") or "")
    url = _resolve_finding_url(base_url, finding_dict.get("url"))
    msg = str(finding_dict.get("msg") or "")

    if not url:
        return "needs_manual_review", "No URL to re-check — review msg manually."

    status, body, errored = _live_fetch(url, headers, timeout, verify_tls)

    if errored or status is None:
        return "needs_manual_review", "Live re-check failed (network error) — verify manually."

    # WAF/edge block pages are a strong false-positive signal for anything
    # that depends on a payload actually reaching the origin app.
    waf_like = status in (403, 406, 429, 503)

    if category == "xss":
        # Nikto's own literal probe string, e.g. <script>alert('Vulnerable')</script>
        probe_match = re.search(r"<script>alert\(['\"]Vulnerable['\"]\)</script>", msg)
        payload = probe_match.group(0) if probe_match else "<script>"
        if payload in body and not waf_like:
            return "confirmed", f"Payload reflected unescaped in live response (HTTP {status})."
        if waf_like:
            return "likely_false_positive", f"HTTP {status} looks like a WAF/edge block page, not the origin app."
        return "likely_false_positive", f"Payload not found unescaped in live response (HTTP {status})."

    if category == "sensitive_exposure":
        if status != 200:
            return "likely_false_positive", f"Live re-check returned HTTP {status}, not 200 — likely redirected to a generic page."
        for path_pat, body_pat in _SENSITIVE_FILE_MARKERS:
            if path_pat.search(url):
                if body_pat.search(body):
                    return "confirmed", f"Live HTTP {status} response body matches expected content for this file type."
                return "likely_false_positive", f"HTTP {status} but body doesn't match expected content for this file type (likely a generic page)."
        return "needs_manual_review", f"HTTP {status} — path matched a sensitive-file pattern Nikto flagged; review body manually."

    if category == "path_traversal":
        if _LFI_TARGET_MARKER.search(body) and not waf_like:
            return "confirmed", f"Live response contains /etc/passwd-style content (HTTP {status})."
        if waf_like:
            return "likely_false_positive", f"HTTP {status} looks like a WAF/edge block page."
        return "needs_manual_review", f"HTTP {status} — traversal target content not auto-detected; review manually (not every LFI echoes /etc/passwd)."

    if category == "cve_referenced":
        implied_version = msg
        live_banner = str(live_meta.get("banner") or "")
        # Pull out a plausible product token from the finding text to compare
        # against what's ACTUALLY running right now.
        product_match = re.search(r"\b([A-Za-z][A-Za-z0-9_.\-]{2,}(?:/[\d.]+)?)\b.*\bappears to be\b", implied_version, re.I)
        product_token = product_match.group(1) if product_match else None
        if product_token and live_banner and product_token.split("/")[0].lower() not in live_banner.lower():
            return "likely_false_positive", f"Finding implies '{product_token}' but live banner is '{live_banner}' — version mismatch, likely stale/false signature match."
        return "needs_manual_review", f"Live banner: '{live_banner or 'unknown'}'. CVE applicability needs manual confirmation — version strings alone aren't proof."

    if category in ("remote_code_execution", "sql_injection", "auth_bypass", "dangerous_http_method"):
        # Deliberately NOT auto-confirmed: safely verifying these requires
        # actual exploitation technique (payload differential, auth attempt,
        # etc.), which this stage does not perform. Capture evidence only.
        return "needs_manual_review", f"HTTP {status} captured for manual review — this category isn't auto-confirmable from a single GET."

    return "needs_manual_review", f"HTTP {status} captured — no confirmation rule defined for category '{category}'."


def _fallback_findings(base_url: str, cfg: dict) -> list[NiktoFinding]:
    """Map the read-only built-in webcheck probe into NiktoFinding objects.
    Used when nikto is missing/errored/empty so the stage still captures real,
    content-validated signal instead of nothing."""
    out: list[NiktoFinding] = []
    for item in webcheck.probe(base_url, cfg):
        msg = item["title"] + (f" — {item['evidence']}" if item.get("evidence") else "")
        out.append(NiktoFinding(
            id=None,
            method=item.get("method", "GET"),
            url=item.get("url"),
            msg=msg,
            references=None,
            severity=item["severity"],
            category=item["category"],
            is_potential_vuln=item["severity"] in ("high", "medium"),
            cve_ids=[],
            source=item["source"],
            confirmation_status=item.get("confirmation_status", "confirmed"),
            confirmation_evidence=item.get("evidence", ""),
        ))
    return out


def _ai_triage_host(
    cfg: dict, runner: Runner, *, program_name: str, host: str,
    triage: dict[str, Any], meta: dict[str, Any], run_dir: Path,
) -> str:
    """One cheap, ledger-gated AI brief summarizing this host's confirmed +
    needs-review findings. Returns a one-liner (or '' if AI is off/over budget)."""
    if not ai.triage_enabled(cfg):
        return ""
    facts = {
        "host": host,
        "banner": meta.get("banner"),
        "severity_counts": triage.get("severity_counts"),
        "confirmed": [
            {"cat": f.get("category"), "sev": f.get("severity"), "url": f.get("url"), "msg": (f.get("msg") or "")[:160]}
            for f in triage.get("confirmed", [])[:15]
        ],
        "needs_manual_review": [
            {"cat": f.get("category"), "sev": f.get("severity"), "url": f.get("url")}
            for f in triage.get("needs_manual_review", [])[:15]
        ],
        "cve_ids": triage.get("cve_ids", []),
    }
    try:
        res = ai.triage_asset(
            cfg, runner, program_name=program_name, stage="nikto",
            tool="nikto", asset=host, facts=facts, run_dir=run_dir,
        )
    except Exception:  # noqa: BLE001
        return ""
    return (res or {}).get("one_line", "") if res else ""


def _run_confirmation_pass(
    findings: list[NiktoFinding],
    base_url: str,
    live_meta: dict[str, Any],
    cfg: dict,
) -> list[NiktoFinding]:
    nikto_cfg = cfg.get("nikto", {}) or {}
    conf_cfg = nikto_cfg.get("confirmation", {}) or {}
    if not conf_cfg.get("enabled", True):
        return findings

    max_checks = int(conf_cfg.get("max_checks_per_host", 25))
    timeout = int(conf_cfg.get("timeout_seconds", 10))
    verify_tls = bool((cfg.get("http", {}) or {}).get("verify_tls", True))
    headers = dict((cfg.get("http", {}) or {}).get("headers", {}) or {})

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    to_check = [f for f in findings if f.severity in ("high", "medium")]
    to_check.sort(key=lambda f: (order.get(str(f.severity), 9), str(f.url or "")))

    checked = 0
    out: list[NiktoFinding] = []
    for f in findings:
        # Built-in webcheck findings are already content-validated. Keep their
        # own status for high/medium; low/info follow the same rule as any
        # low/info finding (hardening bucket only, not "confirmed").
        if getattr(f, "source", None) == webcheck.SOURCE:
            if f.severity not in ("high", "medium"):
                f.confirmation_status = "not_applicable"
            else:
                if not getattr(f, "confirmation_status", None):
                    f.confirmation_status = "confirmed"
                if not getattr(f, "confirmation_evidence", None):
                    f.confirmation_evidence = "Built-in read-only probe (content-validated)."
            out.append(f)
            continue
        if f.severity not in ("high", "medium"):
            f.confirmation_status = "not_applicable"
            out.append(f)
            continue
        if checked >= max_checks:
            f.confirmation_status = "not_checked"
            f.confirmation_evidence = f"Skipped — host hit the {max_checks}-request confirmation cap."
            out.append(f)
            continue
        checked += 1
        status, evidence = _confirm_finding(f.model_dump(), base_url, live_meta, headers, timeout, verify_tls)
        f.confirmation_status = status
        f.confirmation_evidence = evidence
        out.append(f)

    return out


# -----------------------------------------------------------------------------
# Command builder (policy-compliant, profile-scaled, no evasion flags)
# -----------------------------------------------------------------------------

def _profile_rate_multiplier(cfg: dict) -> float:
    prof = cfg.get("profile", {}) or {}
    active = prof.get("active", "balanced")
    return float((prof.get(active) or {}).get("rate_multiplier", 1.0))


def _nikto_cmd(
    base_url: str,
    out_json: Path,
    cfg: dict,
) -> list[str]:
    """
    Build one bounded, policy-compliant Nikto invocation for a host.

    Key flags:
      -h <url>           target URL
      -o <file>          output JSON file
      -Format json       JSON output
      -nointeractive     never block waiting for stdin
      -maxtime <dur>     cap scan duration (e.g. "10m")
      -Tuning <cats>     test categories (1-9, a-e)
      -Pause <sec>       profile-scaled delay between requests
      -timeout <sec>     per-request timeout
      -Add-header        Bug Bounty Program research/attribution headers
    """
    nikto_cfg = cfg.get("nikto", {}) or {}
    prof = cfg.get("profile", {}) or {}
    active_profile = str(prof.get("active", "balanced")).lower()
    mult = _profile_rate_multiplier(cfg)

    cmd = [
        cfg["tools"]["nikto"],
        "-h", base_url,
        "-o", str(out_json),
        "-Format", "json",
        "-nointeractive",
    ]

    maxtime = nikto_cfg.get("maxtime", "10m")
    if maxtime:
        cmd.extend(["-maxtime", str(maxtime)])

    tuning = nikto_cfg.get("tuning", "123456789")
    if tuning:
        cmd.extend(["-Tuning", str(tuning)])

    # Profile-scaled request pacing
    base_pause = float(nikto_cfg.get("pause") or 0)
    if base_pause > 0:
        eff_pause = round(base_pause / max(mult, 0.25), 2)
    elif active_profile == "stealth":
        eff_pause = 1.0
    else:
        eff_pause = 0.0

    if eff_pause > 0:
        pause_str = str(int(eff_pause)) if eff_pause.is_integer() else f"{eff_pause:.2f}"
        cmd.extend(["-Pause", pause_str])

    timeout = nikto_cfg.get("timeout", 10)
    if timeout:
        cmd.extend(["-timeout", str(timeout)])

    # BBP research / attribution headers
    headers = (cfg.get("http", {}) or {}).get("headers", {}) or {}
    for k, v in headers.items():
        if k and v:
            cmd.extend(["-Add-header", f"{k}: {v}"])

    ua = nikto_cfg.get("user_agent")
    if ua:
        cmd.extend(["-useragent", str(ua)])

    if nikto_cfg.get("follow_redirects", False):
        cmd.append("-followredirects")

    return cmd


# -----------------------------------------------------------------------------
# Human-readable text report + Per-Domain Telegram Dispatch
# -----------------------------------------------------------------------------

def _format_text_report(
    *,
    program_name: str,
    target: dict[str, Any],
    meta: dict[str, Any],
    triage: dict[str, Any],
    nikto_ok: bool,
    duration_s: float,
    ffuf_urls: int,
) -> str:
    counts = triage["severity_counts"]
    lines = [
        "========================================================================",
        f"RAGNAROK // STAGE 5 NIKTO REPORT — {target['host']}",
        "========================================================================",
        f"Program        : {program_name}",
        f"Base URL       : {target['base_url']}",
        f"Source         : {target['source']}",
        f"Stage 2 Status : {target.get('status_code') or 'unknown'} | Server: {meta.get('banner') or target.get('webserver') or 'unknown'}",
        f"Stage 4 URLs   : {ffuf_urls}",
        f"Nikto Status   : {'OK' if nikto_ok else 'PARTIAL/ERROR'} ({duration_s:.1f}s)",
        f"Captured       : {time.strftime('%Y-%m-%dT%H:%M:%S')}",
        "",
        f"RAW NIKTO MATCHES : HIGH={counts['high']} | MEDIUM={counts['medium']} | LOW={counts['low']} | INFO={counts['info']}",
        f"AFTER CONFIRMATION: CONFIRMED={len(triage.get('confirmed', []))} | "
        f"NEEDS MANUAL REVIEW={len(triage.get('needs_manual_review', []))} | "
        f"LIKELY FALSE POSITIVE={len(triage.get('likely_false_positive', []))} | "
        f"NOT CHECKED={len(triage.get('not_checked', []))}",
        "NOTE: Only CONFIRMED findings had live evidence directly substantiate",
        "the claim via one safe, read-only re-request. Nikto's raw pattern-match",
        "counts above are kept for audit purposes only — they are NOT a reliable",
        "severity signal on their own (WAF/CDN reflections are a common source",
        "of inflated HIGH counts).",
    ]
    if triage["cve_ids"]:
        lines.append(f"CVEs REFERENCED (unconfirmed): {', '.join(triage['cve_ids'])}")

    def _render_bucket(title: str, items: list[dict[str, Any]], show_evidence: bool) -> None:
        lines.extend(["", f"--- {title} ({len(items)}) ---"])
        if not items:
            lines.append("  None.")
            return
        for idx, item in enumerate(items, start=1):
            sev = str(item.get("severity", "medium")).upper()
            cat = item.get("category", "vuln")
            method = item.get("method") or "GET"
            url = item.get("url") or "/"
            msg = item.get("msg") or "(no description)"
            lines.append(f"[{idx}] [{sev}] ({cat}) {method} {url}")
            lines.append(f"    {msg}")
            if show_evidence and item.get("confirmation_evidence"):
                lines.append(f"    Evidence: {item['confirmation_evidence']}")
            if item.get("references"):
                lines.append(f"    Refs: {item['references']}")

    _render_bucket("CONFIRMED", triage.get("confirmed", []), show_evidence=True)
    _render_bucket("NEEDS MANUAL REVIEW", triage.get("needs_manual_review", []), show_evidence=True)
    _render_bucket("LIKELY FALSE POSITIVE (kept for audit, not actionable)", triage.get("likely_false_positive", []), show_evidence=True)
    if triage.get("not_checked"):
        _render_bucket("NOT CHECKED (confirmation cap reached)", triage.get("not_checked", []), show_evidence=False)

    lines.extend(["", "--- HARDENING & INFORMATIONAL (LOW / INFO — direct header observation, no re-check needed) ---"])
    if triage["hardening_and_info"]:
        for idx, item in enumerate(triage["hardening_and_info"], start=1):
            sev = str(item.get("severity", "info")).upper()
            method = item.get("method") or "GET"
            url = item.get("url") or "/"
            msg = item.get("msg") or "(no description)"
            lines.append(f"[{idx}] [{sev}] {method} {url} — {msg}")
    else:
        lines.append("  None.")

    lines.append("")
    return "\n".join(lines)


def format_nikto_domain_telegram(
    *,
    program_name: str,
    target: dict[str, Any],
    meta: dict[str, Any],
    triage: dict[str, Any],
    nikto_ok: bool,
    duration_s: float,
    index: int,
    total: int,
    ai_summary: str = "",
    fallback_used: bool = False,
) -> str:
    esc = notifier.escape_html
    counts = triage["severity_counts"]
    confirmed = triage.get("confirmed", [])
    needs_review = triage.get("needs_manual_review", [])
    false_positive = triage.get("likely_false_positive", [])
    not_checked = triage.get("not_checked", [])
    raw_pot_count = len(triage["potential_vulnerabilities"])
    total_findings = sum(counts.values())
    banner = meta.get("banner") or target.get("webserver") or "unknown"
    http_status = target.get("status_code") or "n/a"
    scan_badge = "OK" if nikto_ok else "PARTIAL"

    headline_icon = "🔴" if confirmed else ("🟡" if needs_review else "🟢")

    lines = [
        f"🛡️ <b>RAGNAROK // NIKTO AUDIT [{index}/{total}]</b>",
        f"🎯 <b>Target:</b> <code>{esc(program_name)}</code>",
        f"🌐 <b>Domain:</b> <code>{esc(target['host'])}</code>  <i>({duration_s:.1f}s • {scan_badge}"
        + (" • failsafe" if fallback_used else "") + ")</i>",
        f"📡 <b>Response:</b> HTTP <code>{esc(http_status)}</code> • Server: <code>{esc(str(banner)[:60])}</code>",
        "",
        "<b>ᚠ CONFIRMATION-FIRST TRIAGE</b>",
        f"  {headline_icon} <b>Confirmed:</b> <b>{len(confirmed)}</b>  •  "
        f"🔎 <b>Needs review:</b> {len(needs_review)}  •  "
        f"⚪ <b>Likely false positive:</b> {len(false_positive)}"
        + (f"  •  ⏭️ <b>Not checked:</b> {len(not_checked)}" if not_checked else ""),
        f"  <i>(raw Nikto pattern matches before confirmation: {raw_pot_count} • "
        f"hardening/info: {counts['low'] + counts['info']} • total: {total_findings})</i>",
    ]

    if triage["cve_ids"]:
        cve_preview = ", ".join(triage["cve_ids"][:6])
        lines.append(f"  🧬 <b>CVEs referenced (unconfirmed):</b> <code>{esc(cve_preview)}</code>")

    if confirmed:
        lines.append("")
        lines.append("<b>🔴 CONFIRMED FINDINGS</b>")
        for item in confirmed[:5]:
            sev = str(item.get("severity", "med")).upper()
            method = item.get("method") or "GET"
            path = str(item.get("url") or "/")[:40]
            msg = str(item.get("msg") or "")[:90]
            evidence = str(item.get("confirmation_evidence") or "")[:120]
            lines.append(f"  • <b>[{sev}]</b> <code>{esc(method)} {esc(path)}</code> — {esc(msg)}")
            if evidence:
                lines.append(f"    <i>Evidence: {esc(evidence)}</i>")
        if len(confirmed) > 5:
            lines.append(f"  <i>… +{len(confirmed) - 5} more confirmed in nikto/{esc(_safe_token(target['host']))}_results.json</i>")

    if needs_review:
        lines.append("")
        lines.append(f"<b>🔎 NEEDS MANUAL REVIEW</b> <i>({len(needs_review)} — not auto-confirmable, e.g. SQLi/RCE/auth-bypass signatures)</i>")
        for item in needs_review[:3]:
            sev = str(item.get("severity", "med")).upper()
            method = item.get("method") or "GET"
            path = str(item.get("url") or "/")[:40]
            lines.append(f"  • <b>[{sev}]</b> <code>{esc(method)} {esc(path)}</code>")
        if len(needs_review) > 3:
            lines.append(f"  <i>… +{len(needs_review) - 3} more — see results.json</i>")

    if not confirmed and not needs_review:
        lines.append("")
        lines.append("  ✅ <i>Nothing confirmed and nothing flagged for manual review on this host.</i>")

    if false_positive:
        lines.append("")
        lines.append(f"  ⚪ <i>{len(false_positive)} raw Nikto match(es) demoted to likely false positive after live re-check (see results.json).</i>")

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
    Run Stage 5 (Nikto) sequentially domain-by-domain.
    Returns path to nikto_result.json (stage provenance).
    """
    t_stage_start = time.time()
    run_dir = Path(run_dir)
    live_scope_path = Path(live_scope_path)
    result_path = run_dir / "nikto_result.json"
    nikto_dir = run_dir / ARTIFACTS["nikto_dir"]
    nikto_dir.mkdir(parents=True, exist_ok=True)

    # --- 1. Reconcile Stage 2 + Stage 1 targets -----------------------------
    if not live_scope_path.exists() and not (run_dir / ARTIFACTS["full_scope"]).exists():
        raise FileNotFoundError(
            f"live_scope.json not found at {live_scope_path} and full_scope.txt is missing — "
            f"run Stage 1 (scope) and Stage 2 (httpx) first"
        )

    candidates, recon_stats = _collect_targets(live_scope_path, run_dir)
    if not candidates:
        _write_json_atomic(result_path, {"hosts": 0, "reason": "empty target list", "reconciliation": recon_stats})
        runner.log_event("nikto", "all", "complete", hosts=0, reason="empty target list")
        return result_path

    scope_snap = _load_scope_snapshot(run_dir)
    program_name = (
        (scope_snap.program_name if scope_snap and scope_snap.program_name else None)
        or (scope_snap.target_slug if scope_snap and scope_snap.target_slug else None)
        or run_dir.parent.name
    )

    timeout_per_host = int((cfg.get("timeouts", {}) or {}).get("nikto", 1200))
    tg_enabled = notifier.is_configured(cfg)

    # --- 2. Pre-filter against scope.json + deny_cidrs ----------------------
    eligible: list[dict[str, Any]] = []
    blocked: list[dict[str, str]] = []

    for target in candidates:
        host = target["host"]
        ok_scope, scope_reason = _is_host_allowed(host, scope_snap)
        if not ok_scope:
            blocked.append({"host": host, "reason": scope_reason})
            runner.log_event("nikto", host, "denied", reason=scope_reason)
            continue

        safe, guard_reason = runner.guard_host(host)
        if not safe:
            blocked.append({"host": host, "reason": guard_reason})
            runner.log_event("nikto", host, "denied", reason=guard_reason)
            continue

        eligible.append(target)

    # --- 3. Sequential per-domain Nikto scan -> triage -> save -> notify ----
    processed: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    total_confirmed_vulns = 0

    for idx, target in enumerate(eligible, start=1):
        t_host = time.time()
        host = target["host"]
        base_url = target["base_url"]
        safe_host = _safe_token(host)

        out_contract_path = nikto_path(run_dir, host)
        results_json_path = nikto_dir / f"{safe_host}_results.json"
        results_txt_path = nikto_dir / f"{safe_host}_results.txt"
        raw_json_path = nikto_dir / f"{safe_host}_raw.json"

        # Idempotent skip per host
        if out_contract_path.exists() and results_json_path.exists() and not force:
            runner.log_event("nikto", host, "skip", reason="cached")
            continue

        # Run Nikto
        cmd = _nikto_cmd(base_url, raw_json_path, cfg)
        res = runner.run("nikto", host, cmd, timeout=timeout_per_host)
        if not res.ok and res.error:
            errors.append({"host": host, "error": str(res.error)})

        # Parse & classify findings (even on partial/maxtime exit)
        findings, meta = _parse_nikto_json(raw_json_path)

        # Fail-safe: if nikto is missing, errored, or produced nothing, fall
        # back to the read-only built-in probe so the stage still captures
        # real, content-validated signal rather than an empty result.
        fallback_used = False
        nikto_available = webcheck.tool_available(cfg, "nikto")
        if not findings or not nikto_available or not res.ok:
            fb = _fallback_findings(base_url, cfg)
            if fb:
                fallback_used = True
                findings.extend(fb)
                runner.log_event(
                    "nikto", host, "fallback",
                    reason=("nikto unavailable" if not nikto_available
                            else "nikto empty/errored"),
                    builtin_findings=len(fb),
                )

        triage = _summarize_triage(findings)

        # Confirmation pass: re-verify high/medium findings with one safe,
        # read-only request each, bounded by nikto.confirmation.max_checks_per_host.
        findings = _run_confirmation_pass(findings, base_url, meta, cfg)
        by_status: dict[str, list[dict[str, Any]]] = {
            "confirmed": [], "needs_manual_review": [], "likely_false_positive": [], "not_checked": [],
        }
        for f in findings:
            status = f.confirmation_status
            if status in by_status:
                by_status[status].append(f.model_dump())
        order = {"high": 0, "medium": 1}
        for bucket in by_status.values():
            bucket.sort(key=lambda d: (order.get(str(d.get("severity")), 9), str(d.get("url") or "")))
        triage["confirmed"] = by_status["confirmed"]
        triage["needs_manual_review"] = by_status["needs_manual_review"]
        triage["likely_false_positive"] = by_status["likely_false_positive"]
        triage["not_checked"] = by_status["not_checked"]

        # Per-host AI triage brief (cheap, ledger-gated) over the triaged buckets
        ai_summary = _ai_triage_host(
            cfg, runner, program_name=program_name, host=host,
            triage=triage, meta=meta, run_dir=run_dir,
        )

        ffuf_urls = _load_ffuf_context_count(run_dir, host)
        host_dur = round(time.time() - t_host, 2)

        confirmed_count = len(triage["confirmed"])
        needs_review_count = len(triage["needs_manual_review"])
        false_positive_count = len(triage["likely_false_positive"])
        pot_count = len(triage["potential_vulnerabilities"])  # raw Nikto pattern-match count, kept for audit trail
        total_confirmed_vulns += confirmed_count

        # Write Stage 6+ contract: nikto/<domain>.json
        contract_model = NiktoResult(
            host=host,
            base_url=base_url,
            findings=findings,
            scan_duration_seconds=res.duration if res.duration is not None else host_dur,
            raw_output_path=str(raw_json_path) if raw_json_path.exists() else None,
            banner=meta.get("banner"),
            severity_counts=triage["severity_counts"],
            potential_vulnerabilities_count=pot_count,
            cve_ids=triage["cve_ids"],
            ffuf_context_urls=ffuf_urls,
            confirmed_count=confirmed_count,
            needs_manual_review_count=needs_review_count,
            likely_false_positive_count=false_positive_count,
        )
        _write_json_atomic(out_contract_path, contract_model.model_dump())

        # Write detailed triage JSON: nikto/<domain>_results.json
        detailed_payload = {
            "program_name": program_name,
            "host": host,
            "base_url": base_url,
            "source": target["source"],
            "stage2_status_code": target.get("status_code"),
            "stage2_webserver": target.get("webserver"),
            "stage4_urls_known": ffuf_urls,
            "nikto_ok": res.ok,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "nikto_banner": meta.get("banner"),
            "nikto_ip": meta.get("ip") or target.get("host_ip"),
            "nikto_port": meta.get("port"),
            "duration_seconds": host_dur,
            "severity_counts": triage["severity_counts"],
            "cve_ids": triage["cve_ids"],
            "raw_potential_vulnerabilities": triage["potential_vulnerabilities"],
            "confirmed": triage["confirmed"],
            "needs_manual_review": triage["needs_manual_review"],
            "likely_false_positive": triage["likely_false_positive"],
            "not_checked": triage["not_checked"],
            "hardening_and_info": triage["hardening_and_info"],
            "raw_output_path": str(raw_json_path) if raw_json_path.exists() else None,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        _write_json_atomic(results_json_path, detailed_payload)

        # Write human-readable report: nikto/<domain>_results.txt
        report_txt = _format_text_report(
            program_name=program_name,
            target=target,
            meta=meta,
            triage=triage,
            nikto_ok=res.ok,
            duration_s=host_dur,
            ffuf_urls=ffuf_urls,
        )
        _write_text_atomic(results_txt_path, report_txt)

        processed.append({
            "host": host,
            "base_url": base_url,
            "source": target["source"],
            "nikto_ok": res.ok,
            "findings_total": len(findings),
            "raw_pattern_matches": pot_count,
            "confirmed": confirmed_count,
            "needs_manual_review": needs_review_count,
            "likely_false_positive": false_positive_count,
            "fallback_used": fallback_used,
            "ai_summary": ai_summary,
            "severity_counts": triage["severity_counts"],
            "cve_ids": triage["cve_ids"],
            "results_json": str(results_json_path),
            "results_txt": str(results_txt_path),
            "duration_seconds": host_dur,
        })
        runner.log_event(
            "nikto", host, "complete",
            findings=len(findings),
            raw_pattern_matches=pot_count,
            confirmed=confirmed_count,
            needs_manual_review=needs_review_count,
            likely_false_positive=false_positive_count,
            cves=len(triage["cve_ids"]),
            nikto_ok=res.ok,
            duration=host_dur,
        )

        # Send per-domain Telegram notification BEFORE advancing to next domain
        if tg_enabled:
            msg = format_nikto_domain_telegram(
                program_name=program_name,
                target=target,
                meta=meta,
                triage=triage,
                nikto_ok=res.ok,
                duration_s=host_dur,
                index=idx,
                total=len(eligible),
                ai_summary=ai_summary,
                fallback_used=fallback_used,
            )
            notifier.send_telegram(cfg, msg, parse_mode="HTML", runner=runner, stage="nikto")

    # --- 4. Write stage provenance -----------------------------------------
    duration_s = round(time.time() - t_stage_start, 2)
    _write_json_atomic(
        result_path,
        {
            "program_name": program_name,
            "reconciliation": recon_stats,
            "hosts_in_scope": len(eligible),
            "hosts_processed": len(processed),
            "total_confirmed_vulnerabilities": total_confirmed_vulns,
            "blocked": blocked,
            "errors": errors,
            "hosts": processed,
            "duration_seconds": duration_s,
            "generated_at": time.time(),
            "generated_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
        },
    )

    runner.log_event(
        "nikto", "all", "complete",
        hosts=len(processed),
        confirmed_vulns=total_confirmed_vulns,
        blocked=len(blocked),
        errors=len(errors),
        duration=duration_s,
    )

    return result_path
