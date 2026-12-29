"""
Ragnarök — lib/crt.py
Valhalla Security Labs

Shared HackerOne-style CRT (Common Response Table) rating engine for the
vulnerability stages (08–12). Pure functions, no I/O, no network.

Given a finding's vulnerability type, confidence, and severity, it produces:
  • a CRT rating  — Informational | Low | Medium | High | Critical
  • a numeric score (0.0–10.0, CVSS-flavored), e.g. "High 7.9"
  • CWE context   — title + one-line description of what the bug does
  • a reward estimate pulled from scope.json's rewards table by rating

`enrich_finding()` is the single entry point each stage calls on every finding;
it writes crt_rating / crt_score / crt_display / cwe_title into the finding's
classification block and sets estimated_reward. Deterministic — the same inputs
always yield the same score, so results are reproducible and auditable.
"""

from __future__ import annotations

from typing import Any, Optional

# Base CVSS-flavored score per severity label.
_SEVERITY_BASE = {
    "critical": 9.2,
    "high": 7.6,
    "medium": 5.2,
    "low": 3.1,
    "informational": 1.0,
    "info": 1.0,
    "none": 0.0,
}

# Confidence nudges the score up or down within/over the severity band.
_CONFIDENCE_ADJ = {
    "high": 0.6,
    "medium": 0.0,
    "low": -1.4,
    "none": -3.0,
}

# CWE reference: what the bug is and does. Kept brief and offline.
CWE_INFO: dict[str, dict[str, str]] = {
    "CWE-89": {"title": "SQL Injection",
               "description": "Untrusted input is concatenated into a SQL query, letting an attacker read or alter the database."},
    "CWE-79": {"title": "Cross-Site Scripting (XSS)",
               "description": "Untrusted input is reflected into a page unescaped, executing attacker script in a victim's browser."},
    "CWE-918": {"title": "Server-Side Request Forgery (SSRF)",
                "description": "The server can be coerced into making requests to internal or cloud-metadata endpoints the attacker can't reach directly."},
    "CWE-639": {"title": "Insecure Direct Object Reference (IDOR)",
                "description": "Authorization is keyed on a user-controlled identifier, letting one user read or change another user's objects."},
    "CWE-77": {"title": "Command Injection",
               "description": "Untrusted input reaches a command interpreter, allowing arbitrary commands to run on the server."},
    "CWE-78": {"title": "OS Command Injection",
               "description": "Untrusted input is passed to an OS shell, allowing arbitrary operating-system commands to run."},
    "CWE-94": {"title": "Code Injection",
               "description": "Untrusted input is evaluated as code by the application runtime, yielding remote code execution."},
    "CWE-917": {"title": "Expression Language Injection",
                "description": "Untrusted input is evaluated as an EL/OGNL expression, often escalating to remote code execution."},
    "CWE-1336": {"title": "Server-Side Template Injection (SSTI)",
                 "description": "Untrusted input is rendered by a server-side template engine, frequently leading to remote code execution."},
    "CWE-502": {"title": "Deserialization of Untrusted Data",
                "description": "The application deserializes attacker-controlled data, enabling object injection and often remote code execution."},
    "CWE-840": {"title": "Business Logic Errors",
                "description": "A flaw in the intended business workflow lets an attacker abuse legitimate functionality (e.g. negative quantities, stacked discounts) for unintended gain."},
    "CWE-841": {"title": "Improper Enforcement of Behavioral Workflow",
                "description": "The application does not enforce the required order of steps, letting an attacker skip or jump workflow states (e.g. reach 'paid' without paying)."},
    "CWE-472": {"title": "External Control of Assumed-Immutable Web Parameter",
                "description": "A value the server assumes it controls (price, total, role) is actually client-controlled and trusted, enabling price/privilege tampering."},
    "CWE-285": {"title": "Improper Authorization",
                "description": "The application does not correctly check that the caller is permitted to perform the requested function, allowing privileged actions by unprivileged users."},
    "CWE-862": {"title": "Missing Authorization",
                "description": "A privileged function performs no authorization check at all, so any caller — even anonymous — can invoke it (Broken Function Level Authorization)."},
    "CWE-863": {"title": "Incorrect Authorization",
                "description": "An authorization check exists but is flawed or bypassable (e.g. via HTTP method or header tampering), letting unprivileged users reach privileged functions."},
    "CWE-287": {"title": "Improper Authentication",
                "description": "The application does not correctly prove a caller's identity, allowing authentication bypass (e.g. accepting an unsigned or expired token)."},
    "CWE-347": {"title": "Improper Verification of Cryptographic Signature",
                "description": "The application does not properly verify a token's signature (alg:none, unchecked signature, algorithm confusion, or a weak secret), allowing token forgery."},
    "CWE-601": {"title": "Open Redirect",
                "description": "An attacker-controlled redirect target is accepted (e.g. an OAuth redirect_uri), enabling token/credential theft or phishing."},
    "CWE-352": {"title": "Cross-Site Request Forgery",
                "description": "A state-changing or auth flow lacks an unpredictable anti-CSRF token (e.g. a missing OAuth 'state'), letting an attacker forge requests."},
    "CWE-384": {"title": "Session Fixation",
                "description": "The application reuses a pre-authentication session identifier after login, letting an attacker fixate and hijack a victim's session."},
    "CWE-613": {"title": "Insufficient Session Expiration",
                "description": "Tokens or sessions remain valid past their intended lifetime (e.g. the server accepts an expired JWT)."},
}

# Default CWE per stage/crt_category family (fallback when a finding lacks one).
_CATEGORY_DEFAULT_CWE = {
    "sql_injection": "CWE-89", "xss_reflected": "CWE-79", "xss_stored": "CWE-79",
    "xss_dom": "CWE-79", "ssrf": "CWE-918", "idor": "CWE-639",
    "rce": "CWE-78", "rce_ssti": "CWE-1336", "rce_el": "CWE-917",
    "rce_deserialization": "CWE-502",
    "price_tampering": "CWE-472", "parameter_tampering": "CWE-472",
    "workflow_bypass": "CWE-841", "quantity_tampering": "CWE-840",
    "discount_abuse": "CWE-840", "role_tampering": "CWE-639",
    "business_logic": "CWE-840", "parameter_pollution": "CWE-840",
    "bfla": "CWE-862", "bfla_missing_authz": "CWE-862",
    "bfla_privileged_function": "CWE-862", "bfla_method_bypass": "CWE-863",
    "bfla_header_bypass": "CWE-863", "bfla_path_bypass": "CWE-863",
    "broken_function_level_authorization": "CWE-862",
    "oauth_open_redirect": "CWE-601", "oauth_missing_state": "CWE-352",
    "oauth_pkce_missing": "CWE-287", "oauth_implicit_leak": "CWE-287",
    "oauth_scope_escalation": "CWE-285", "session_fixation": "CWE-384",
    "jwt_alg_none": "CWE-347", "jwt_sig_not_verified": "CWE-347",
    "jwt_weak_secret": "CWE-347", "jwt_alg_confusion": "CWE-347",
    "jwt_expired_accepted": "CWE-613", "auth_bypass": "CWE-287",
}


def _norm_sev(severity: Optional[str]) -> str:
    s = str(severity or "none").strip().lower()
    return s if s in _SEVERITY_BASE else "none"


def rating_for_score(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 0.1:
        return "Low"
    return "Informational"


def score(
    severity: Optional[str],
    confidence: Optional[str] = "medium",
    *,
    signal_bonus: float = 0.0,
) -> tuple[str, float]:
    """Return (rating, numeric_score) for a finding. Deterministic.
    signal_bonus (0.0–1.0) nudges the score up for especially strong evidence
    (e.g. confirmed PII leak, raw SQL error, cloud-metadata reflection)."""
    base = _SEVERITY_BASE[_norm_sev(severity)]
    adj = _CONFIDENCE_ADJ.get(str(confidence or "medium").strip().lower(), 0.0)
    val = base + adj + max(0.0, min(float(signal_bonus), 1.0))
    val = round(max(0.0, min(val, 10.0)), 1)
    return rating_for_score(val), val


def cwe_info(cwe: Optional[str]) -> dict[str, str]:
    return CWE_INFO.get(str(cwe or "").upper(), {"title": "", "description": ""})


def estimate_reward(scope_snap: Optional[dict], rating: str) -> dict:
    """Reward estimate from scope.json's rewards table, keyed by CRT rating.
    Mirrors the stages' prior severity-keyed lookup but driven by the CRT
    rating so the money figure matches the headline rating."""
    if not scope_snap:
        return {"available": False, "reason": "no scope policy attached"}
    sev_key = rating.strip().lower()
    if sev_key in ("informational", "info", "none"):
        return {"available": False, "reason": "rating not financial"}
    rewards = scope_snap.get("rewards", {}) or {}
    table = rewards.get("table", []) or []
    if not table:
        return {"available": False, "reason": "no reward table in scope.json"}
    if not rewards.get("currency_amounts_found", False):
        return {"available": False, "currency": None,
                "notes": "Program offers reputation/swag, not cash"}
    amounts: list[int] = []
    for row in table:
        cell = row.get(sev_key)
        if isinstance(cell, dict) and cell.get("amount_usd") is not None:
            amounts.append(int(cell["amount_usd"]))
    if not amounts:
        return {"available": False, "reason": f"no {sev_key} reward listed"}
    return {"available": True, "currency": "USD", "rating": rating,
            "min": min(amounts), "max": max(amounts)}


def _signal_bonus_from_finding(finding: dict) -> float:
    """Small, evidence-based bump: strongest indicators earn up to +0.8."""
    ev = (finding.get("evidence") or {})
    inds = [str(i).lower() for i in (ev.get("indicators") or [])]
    bonus = 0.0
    strong = ("sql_error", "cloud_metadata", "file_content", "pii_high_signal",
              "full_payload_verbatim", "command_output", "math_eval", "time_delay")
    if any(any(s in i for s in strong) for i in inds):
        bonus += 0.6
    pii = (ev.get("pii_diff") or {})
    if pii.get("high_signal"):
        bonus += 0.2
    return min(bonus, 0.8)


def enrich_finding(finding: dict, scope_snap: Optional[dict]) -> dict:
    """Attach CRT rating/score, CWE context, and reward to a finding in place.
    Returns the finding. Call this on every finding before writing artifacts."""
    cls = finding.setdefault("classification", {})
    severity = cls.get("severity")
    confidence = cls.get("confidence", "medium")

    # Resolve a CWE if the stage didn't set one.
    cwe = cls.get("cwe") or _CATEGORY_DEFAULT_CWE.get(str(cls.get("crt_category") or "").lower())
    if cwe:
        cls["cwe"] = cwe
    info = cwe_info(cwe)
    if info["title"]:
        cls["cwe_title"] = info["title"]
        cls["cwe_description"] = info["description"]

    rating, val = score(severity, confidence, signal_bonus=_signal_bonus_from_finding(finding))
    cls["crt_rating"] = rating
    cls["crt_score"] = val
    cls["crt_display"] = f"{rating} {val}"

    finding["estimated_reward"] = estimate_reward(scope_snap, rating)
    return finding
