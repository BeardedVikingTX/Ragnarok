"""
payloads/idor_patterns.py
Valhalla Security Labs

IDOR pattern + verification library for stage 11. Pure functions — no I/O,
no network, no side effects.

Unlike SQLi/XSS/SSRF pattern files (which detect response signatures), IDOR
patterns serve four distinct purposes:

  1. ID-like parameter detection  — is this param a viable IDOR surface?
  2. ID mutation generation       — what alternative values should we send?
  3. PII extraction               — did the response leak someone's data?
  4. Response differential analysis — did anything actually change?

The verification chain for a CONFIRMED IDOR is:
  baseline response vs mutated response
    → different HTTP status or body content
    → AND the mutated response contains PII that the baseline did not
    → AND that PII is not a false-positive pattern (e.g., "not found")

If any of those three conditions fails, we downgrade to MEDIUM/FALSE. The
"PII differential" is the strongest signal we can get without a second
session — it's the practical proxy for "user A got user B's data".
"""

from __future__ import annotations

import base64
import re
from typing import Optional


# =============================================================================
# 1. ID-like parameter detection
# =============================================================================

# Parameter names that strongly suggest an ID / object reference.
# Ordered by confidence — first match wins.
_ID_PARAM_NAME_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    # --- Exclusions first — these look like IDs but aren't -----------------
    (re.compile(r"^(?:page|page_?num|p|offset|limit|sort|sort_?by|"
                r"order_?by|size|per_?page|perpage|page_?size|count)$",
                re.IGNORECASE),
     "skip", "pagination_param"),

    # --- High confidence: explicit ID fields --------------------------------
    (re.compile(r"(?:^|_)id$", re.IGNORECASE), "high", "ends_with_id"),
    (re.compile(r"^(?:id|uuid|guid|oid|obj[_-]?id|object[_-]?id|"
                r"entity[_-]?id|record[_-]?id|resource[_-]?id)$",
                re.IGNORECASE),
     "high", "exact_id_name"),

    # --- High confidence: user/account/order/... prefix ---------------------
    (re.compile(r"(?:^|_)(?:user|account|acct|member|customer|client|"
                r"order|invoice|ticket|booking|reservation|transaction|"
                r"payment|receipt)(?:_?id)?$",
                re.IGNORECASE),
     "high", "business_object_name"),

    # --- High confidence: explicit UUID/GUID ---------------------------------
    (re.compile(r"(?:^|_)(?:uuid|guid)(?:$|_)", re.IGNORECASE), "high", "uuid_guid"),

    # --- Medium confidence: file/document/asset identifiers -----------------
    (re.compile(r"(?:^|_)(?:file|file_?id|doc|document|attachment|"
                r"image|img|photo|media|asset|asset_?id)(?:$|_)",
                re.IGNORECASE),
     "medium", "file_document_name"),

    # --- Medium confidence: token/key/ref — these are sometimes IDs ----------
    (re.compile(r"(?:^|_)(?:key|token|ref|reference|"
                r"share|share_?id|link|link_?id)(?:$|_)",
                re.IGNORECASE),
     "medium", "token_ref_name"),

    # --- Low confidence: bare numeric suffix ---------------------------------
    (re.compile(r"(?:^|_)(?:num|number|no|seq|seq_?no)(?:$|_)",
                re.IGNORECASE),
     "low", "number_name"),
]

# Value formats we recognize as "this looks like an ID"
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_NUMERIC_RE = re.compile(r"^-?\d{1,20}$")
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_HEX_SHORT_RE = re.compile(r"^[0-9a-fA-F]{8,31}$")


def classify_id_format(value: str) -> str:
    """
    Return the ID format of a value.

    Possible returns:
      'numeric'   — 123, 456789, -1
      'uuid'      — 550e8400-e29b-41d4-a716-446655440000
      'md5'       — 32-char hex
      'sha1'      — 40-char hex
      'sha256'    — 64-char hex
      'email'     — user@example.com
      'base64'    — base64-encoded string (may wrap a numeric/UUID)
      'hex_short' — 8–31 char hex
      'unknown'   — anything else
    """
    if not value:
        return "unknown"
    v = str(value).strip()
    if not v:
        return "unknown"
    if _NUMERIC_RE.match(v):
        return "numeric"
    if _UUID_RE.match(v):
        return "uuid"
    if _MD5_RE.match(v):
        return "md5"
    if _SHA1_RE.match(v):
        return "sha1"
    if _SHA256_RE.match(v):
        return "sha256"
    if _EMAIL_RE.match(v):
        return "email"
    # base64: only if length % 4 == 0 and contains a base64-only char or padding
    if len(v) % 4 == 0 and _BASE64_RE.match(v) and ("+" in v or "/" in v or "=" in v):
        return "base64"
    if _HEX_SHORT_RE.match(v):
        return "hex_short"
    return "unknown"


def should_test_idor_param(
    name: str,
    value: str,
    location: str = "url_query",
) -> tuple[bool, str, str]:
    """
    Decide whether a parameter is a viable IDOR surface.

    Returns (should_test, confidence, reason) where confidence is one of
    'high' / 'medium' / 'low' / 'skip'.
    """
    if not name:
        return False, "skip", "empty_name"

    # Header mutation is too risky (breaks auth), and IDOR rarely lands there
    if location == "header":
        return False, "skip", "header_location"

    # --- 1. Name-based classification ---------------------------------------
    name_conf = None
    name_reason = "no_name_match"
    for pat, conf, reason in _ID_PARAM_NAME_PATTERNS:
        if pat.search(name):
            name_conf = conf
            name_reason = reason
            break

    if name_conf == "skip":
        return False, "skip", name_reason

    # --- 2. Value format check ----------------------------------------------
    fmt = classify_id_format(str(value) if value is not None else "")
    value_is_id = fmt in ("numeric", "uuid", "md5", "sha1", "sha256", "hex_short")

    # --- 3. Combine ---------------------------------------------------------
    if name_conf == "high":
        # Name says "this is an ID." Test it even if value looks weird.
        return True, "high", f"name:{name_reason} value:{fmt}"

    if name_conf == "medium":
        if value_is_id:
            return True, "high", f"name:{name_reason} value:{fmt}"
        # Medium name but non-ID value — skip unless it's an empty/placeholder
        # that might be filled later (form fields with default empty)
        if fmt == "unknown" and value in ("", "0", "null", "none"):
            return False, "skip", f"name:{name_reason} value_empty"
        return True, "medium", f"name:{name_reason} value:{fmt}"

    if name_conf == "low":
        if value_is_id:
            return True, "medium", f"name:{name_reason} value:{fmt}"
        return False, "skip", f"name:{name_reason} value:{fmt}"

    # --- 4. No name match → only test if value strongly looks like an ID ----
    if value_is_id and fmt in ("numeric", "uuid"):
        return True, "low", f"value_only:{fmt}"

    return False, "skip", f"no_match name:{name} value:{fmt}"


# =============================================================================
# 2. ID mutation generation
# =============================================================================

def generate_id_mutations(
    original: str,
    format_type: str,
    tier: int = 0,
) -> list[str]:
    """
    Generate candidate mutated IDs for a given original value and format.

    tier=0 → cheap, high-value mutations (always sent for ID-format params)
    tier=1 → escalation mutations (sent only after tier-0 produced a signal)

    Returns a deduplicated list of mutation strings (may be empty if we can't
    meaningfully mutate this format).
    """
    mutations: list[str] = []

    if format_type == "numeric":
        try:
            n = int(original)
        except (ValueError, TypeError):
            return []

        if tier == 0:
            # Adjacent IDs (most common IDOR pattern)
            mutations.extend([str(n + 1), str(n - 1)])
            # Boundary values
            mutations.extend(["1", "0", "-1"])
        else:
            # Escalation tier
            mutations.extend([
                str(n + 10), str(n - 10),
                str(n + 100), str(n - 100),
                str(n + 1000), str(n - 1000),
                "999999999",
                "2147483647",          # INT32_MAX (some apps overflow)
                "4294967295",          # UINT32_MAX
            ])
            # Zero-padding (weak filters)
            if n < 1000000:
                mutations.append(str(n).zfill(10))
        return list(dict.fromkeys(mutations))

    if format_type == "uuid":
        if tier == 0:
            # Zero UUID — often a placeholder/default
            mutations.append("00000000-0000-0000-0000-000000000000")
        else:
            # Flip last byte
            try:
                last_byte = int(original[-2:], 16)
                mutations.append(original[:-2] + f"{last_byte ^ 0xff:02x}")
            except (ValueError, IndexError):
                pass
            # Nil + one nibble (rare placeholder)
            mutations.append("00000000-0000-0000-0000-000000000001")
            # Case variations
            mutations.append(original.upper())
            mutations.append(original.lower())
        return list(dict.fromkeys(mutations))

    if format_type in ("md5", "sha1", "sha256"):
        if tier == 0:
            # All-zero hash (placeholder)
            mutations.append("0" * len(original))
            # MD5("1") for md5, SHA1("1") for sha1, etc.
            known = {
                "md5":    "c4ca4238a0b923820dcc509a6f75849b",
                "sha1":   "356a192b7913b04c54574d18c28d46e6395428ab",
                "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
            }
            mutations.append(known[format_type])
        else:
            # Flip last char
            last = original[-1]
            new_last = "0" if last != "0" else "1"
            mutations.append(original[:-1] + new_last)
        return list(dict.fromkeys(mutations))

    if format_type == "email":
        if tier == 0:
            # Same-domain common admin addresses
            if "@" in original:
                domain = original.split("@", 1)[1]
                mutations.extend([
                    f"admin@{domain}",
                    f"administrator@{domain}",
                    f"root@{domain}",
                    f"support@{domain}",
                    f"test@{domain}",
                ])
        return list(dict.fromkeys(mutations))

    if format_type == "base64":
        try:
            decoded = base64.b64decode(original, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            return []
        inner_fmt = classify_id_format(decoded)
        if inner_fmt in ("numeric", "uuid"):
            for inner in generate_id_mutations(decoded, inner_fmt, tier=tier):
                mutations.append(base64.b64encode(inner.encode()).decode())
        return list(dict.fromkeys(mutations))

    # hex_short: treat like numeric-ish
    if format_type == "hex_short":
        if tier == 0:
            mutations.append("0" * len(original))
        else:
            try:
                n = int(original, 16)
                mutations.append(f"{n + 1:x}")
                mutations.append(f"{n - 1:x}")
            except ValueError:
                pass
        return list(dict.fromkeys(mutations))

    return []


# =============================================================================
# 3. PII extraction
# =============================================================================

# Ordered by signal strength — email + phone + SSN are the "smoking gun"
# IDOR indicators. Looser patterns (uuid, ip) may match anything.

_PII_PATTERNS: dict[str, re.Pattern] = {
    # --- High signal --------------------------------------------------------
    "email": re.compile(
        r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}"
    ),
    "phone_us": re.compile(
        r"\b(?:\+?1[\s.\-]?)?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b"
    ),
    "ssn_us": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),

    # --- Medium signal ------------------------------------------------------
    "credit_card_loose": re.compile(r"\b(?:\d[\s\-]?){13,19}\b"),
    "street_address": re.compile(
        r"\b\d{1,5}\s+(?:[A-Za-z]+\s+){1,4}"
        r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|"
        r"Drive|Dr|Court|Ct|Way|Place|Pl)\b",
        re.IGNORECASE,
    ),
    "jwt": re.compile(
        r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"
    ),
    "api_key_field": re.compile(
        r"(?:api[_\-]?key|apikey|api[_\-]?secret|access[_\-]?token|"
        r"secret[_\-]?key)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})['\"]?",
        re.IGNORECASE,
    ),

    # --- Lower signal (may have FPs) ----------------------------------------
    "uuid": re.compile(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    ),
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    ),
}

# PII categories we consider "confirmation-grade" — leaking these in a mutated
# response (when baseline didn't have them) is a strong IDOR signal.
HIGH_SIGNAL_PII = {"email", "phone_us", "ssn_us", "credit_card_loose"}


def _luhn_valid(digits: str) -> bool:
    """Luhn checksum for credit-card candidates."""
    nums = [int(d) for d in digits if d.isdigit()]
    if len(nums) < 13:
        return False
    total = 0
    for i, n in enumerate(reversed(nums)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def extract_pii(body: str, max_chars: int = 500_000) -> dict[str, list[str]]:
    """
    Scan a response body for PII-like patterns. Returns:
      {pii_kind: [match, ...]}  (each list capped at 20 matches)

    Credit-card candidates are Luhn-validated; invalid ones are dropped.
    Body is capped at `max_chars` for performance.
    """
    if not body:
        return {}
    body = body[:max_chars]

    out: dict[str, list[str]] = {}
    for kind, pat in _PII_PATTERNS.items():
        matches = pat.findall(body)
        if not matches:
            continue
        # Normalize findall() result — single-group patterns return strings,
        # multi-group return tuples. We only have one group in the api_key
        # pattern; take group(0) otherwise.
        cleaned: list[str] = []
        for m in matches:
            if isinstance(m, tuple):
                m = m[0] if m else ""
            m = str(m).strip()
            if not m:
                continue
            if kind == "credit_card_loose" and not _luhn_valid(m):
                continue
            cleaned.append(m)
            if len(cleaned) >= 20:
                break
        if cleaned:
            out[kind] = cleaned
    return out


# =============================================================================
# 4. Response differential analysis
# =============================================================================

def _normalize_for_similarity(body: str) -> str:
    """
    Strip volatile per-request values (CSRF tokens, nonces) so similarity
    comparison isn't fooled by every response having a unique token.
    """
    if not body:
        return ""
    # CSRF/nonce fields with long random values
    body = re.sub(
        r'((?:csrf|nonce|_token|authenticity_token)["\']?\s*[:=]\s*["\']?)'
        r'[A-Za-z0-9+/=_\-]{16,}',
        r'\1REDACTED',
        body, flags=re.IGNORECASE,
    )
    return body


def response_similarity(a: str, b: str) -> float:
    """
    Line-level Jaccard similarity between two response bodies. Fast enough
    for large bodies, good enough for differential detection.

    Returns a float in [0.0, 1.0]. 1.0 means identical. <0.5 means very
    different (likely different content).
    """
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0

    a_norm = _normalize_for_similarity(a)
    b_norm = _normalize_for_similarity(b)
    a_lines = set(a_norm.splitlines())
    b_lines = set(b_norm.splitlines())
    if not a_lines or not b_lines:
        return 0.0
    inter = len(a_lines & b_lines)
    union = len(a_lines | b_lines)
    return inter / union if union else 0.0


def compare_pii(
    baseline_pii: dict[str, list[str]],
    test_pii: dict[str, list[str]],
) -> dict:
    """
    Compute the PII differential between baseline and test responses.

    Returns:
      {
        "new_pii":      {kind: [values only in test]},
        "removed_pii":  {kind: [values only in baseline]},
        "different":    bool,       # any new PII appeared?
        "high_signal":  bool,       # any HIGH_SIGNAL_PII kind has new values?
        "summary":      str,
      }
    """
    new_pii: dict[str, list[str]] = {}
    removed_pii: dict[str, list[str]] = {}

    all_kinds = set(baseline_pii.keys()) | set(test_pii.keys())
    for kind in all_kinds:
        base_set = set(baseline_pii.get(kind, []))
        test_set = set(test_pii.get(kind, []))
        new_vals = test_set - base_set
        removed_vals = base_set - test_set
        if new_vals:
            new_pii[kind] = sorted(new_vals)[:10]
        if removed_vals:
            removed_pii[kind] = sorted(removed_vals)[:10]

    high_signal = any(k in HIGH_SIGNAL_PII for k in new_pii)

    parts = []
    for k, v in new_pii.items():
        parts.append(f"+{k}({len(v)})")
    for k, v in removed_pii.items():
        parts.append(f"-{k}({len(v)})")
    summary = ", ".join(parts) if parts else "no_pii_diff"

    return {
        "new_pii": new_pii,
        "removed_pii": removed_pii,
        "different": bool(new_pii),
        "high_signal": high_signal,
        "summary": summary,
    }
