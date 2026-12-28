"""
payloads/xss_patterns.py
Valhalla Security Labs

XSS pattern library + DOM-XSS surface scanner for stage 10.

Pure functions, no I/O. Mirrors sqli_patterns.py / ssrf_patterns.py contract.

Provides:
  - HTML encoding variants for the "did the app escape it?" check
  - URL encoding variants
  - WAF/blocking signatures (payload stripped or replaced)
  - DOM-XSS static source + sink detectors
"""

from __future__ import annotations

import re
from typing import Iterable, Optional


# -----------------------------------------------------------------------------
# Encoding detection — variants of a payload char that indicate the app
# escaped it. If ANY variant is present in the response body (and the raw
# char is not), we treat the reflection as encoded → not exploitable.
# -----------------------------------------------------------------------------

HTML_ENCODE_MAP = {
    "<": ("&lt;", "&#60;", "&#x3c;", "&#x3C;", "&#060;"),
    ">": ("&gt;", "&#62;", "&#x3e;", "&#x3E;", "&#062;"),
    '"': ("&quot;", "&#34;", "&#x22;", "&#x22;", "&#034;"),
    "'": ("&#39;", "&#x27;", "&#x27;", "&apos;", "&#039;"),
    "&": ("&amp;", "&#38;", "&#x26;", "&#038;"),
}

URL_ENCODE_MAP = {
    "<": ("%3C", "%3c"),
    ">": ("%3E", "%3e"),
    '"': ("%22",),
    "'": ("%27",),
    "&": ("%26",),
    " ": ("%20", "%09", "%0a", "%0d", "+"),
}

CSS_ENCODE_PATTERNS = (
    re.compile(r"\\0*3[cC]"),     # \3C = <
    re.compile(r"\\0*3[eE]"),     # \3E = >
    re.compile(r"\\0*22"),        # \22 = "
    re.compile(r"\\0*27"),        # \27 = '
)


# -----------------------------------------------------------------------------
# WAF / sanitizer indicator strings — if any of these appears in the response
# *and* the payload didn't reflect verbatim, the app almost certainly
# stripped or replaced it.
# -----------------------------------------------------------------------------

WAF_INDICATOR_PATTERNS = [
    re.compile(r"\[removed\]", re.IGNORECASE),
    re.compile(r"\[blocked\]", re.IGNORECASE),
    re.compile(r"\[filtered\]", re.IGNORECASE),
    re.compile(r"\[sanitized\]", re.IGNORECASE),
    re.compile(r"request\s+(?:blocked|rejected|denied)", re.IGNORECASE),
    re.compile(r"attack\s+(?:detected|prevented)", re.IGNORECASE),
    re.compile(r"invalid\s+characters?", re.IGNORECASE),
    re.compile(r"script\s+not\s+allowed", re.IGNORECASE),
    re.compile(r"unsafe\s+input", re.IGNORECASE),
    re.compile(r"xss\s+(?:detected|filtered|blocked)", re.IGNORECASE),
]


def detect_html_encoding(body: str, needle: str) -> list[str]:
    """
    Given `needle` (a payload trigger portion, e.g. "<script>"), return a
    list of HTML-encoded marker strings that appear in `body`. Empty list
    means no HTML encoding detected for that needle.
    """
    found: list[str] = []
    for ch, variants in HTML_ENCODE_MAP.items():
        if ch in needle:
            for variant in variants:
                if variant in body:
                    found.append(f"html_enc:{variant}")
                    break
    return found


def detect_url_encoding(body: str, needle: str) -> list[str]:
    """Same as detect_html_encoding, but for URL-encoded forms."""
    found: list[str] = []
    for ch, variants in URL_ENCODE_MAP.items():
        if ch in needle:
            for variant in variants:
                if variant in body:
                    found.append(f"url_enc:{variant}")
                    break
    return found


def detect_css_encoding(body: str) -> list[str]:
    """Detect CSS unicode-escape patterns (rare but seen in legacy filters)."""
    found: list[str] = []
    for pat in CSS_ENCODE_PATTERNS:
        m = pat.search(body)
        if m:
            found.append(f"css_enc:{m.group(0)}")
    return found


def detect_waf_indicators(body: str) -> list[str]:
    """Return any WAF/sanitizer indicator strings found in the body."""
    return [f"waf:{pat.pattern}" for pat in WAF_INDICATOR_PATTERNS if pat.search(body)]


def is_any_encoding_present(body: str, trigger: str) -> bool:
    """True if any encoding variant of `trigger` appears in body."""
    return bool(
        detect_html_encoding(body, trigger)
        or detect_url_encoding(body, trigger)
        or detect_css_encoding(body)
    )


# -----------------------------------------------------------------------------
# DOM-based XSS surface scanner — static, no browser required.
#
# Detects (source × sink) combinations in a page's inline JavaScript. When
# both are present, we flag the page as a *DOM-XSS candidate* — it's not
# confirmed exploitation (that needs a browser), but it's a real signal
# worth a manual look.
# -----------------------------------------------------------------------------

DOM_SOURCE_PATTERNS = {
    "location.hash":     re.compile(r"\blocation\s*\.\s*hash\b"),
    "location.search":   re.compile(r"\blocation\s*\.\s*search\b"),
    "location.href":     re.compile(r"\blocation\s*\.\s*href\b"),
    "location.pathname": re.compile(r"\blocation\s*\.\s*pathname\b"),
    "document.URL":      re.compile(r"\bdocument\s*\.\s*URL\b"),
    "document.referrer": re.compile(r"\bdocument\s*\.\s*referrer\b"),
    "window.name":       re.compile(r"\bwindow\s*\.\s*name\b"),
    "document.cookie":   re.compile(r"\bdocument\s*\.\s*cookie\b"),
    "postMessage":       re.compile(r"\b(?:window\s*\.\s*)?addEventListener\s*\(\s*['\"]message['\"]"),
}

DOM_SINK_PATTERNS = {
    "innerHTML":       re.compile(r"\.\s*innerHTML\s*="),
    "outerHTML":       re.compile(r"\.\s*outerHTML\s*="),
    "document.write":  re.compile(r"\bdocument\s*\.\s*write(?:ln)?\s*\("),
    "eval":            re.compile(r"\beval\s*\("),
    "setTimeout(str)": re.compile(r"\bsetTimeout\s*\(\s*['\"]"),
    "setInterval(str)": re.compile(r"\bsetInterval\s*\(\s*['\"]"),
    "new Function":    re.compile(r"\bnew\s+Function\s*\("),
    "insertAdjacentHTML": re.compile(r"\.\s*insertAdjacentHTML\s*\("),
    "setAttribute(handler)": re.compile(r"\.\s*setAttribute\s*\(\s*['\"]on\w+['\"]"),
    "jQuery.html":     re.compile(r"\$\([^)]+\)\s*\.\s*html\s*\("),
    "jQuery.append":   re.compile(r"\$\([^)]+\)\s*\.\s*append\s*\("),
    "Vue v-html":      re.compile(r"\bv-html\s*="),
    "React dangerouslySetInnerHTML": re.compile(r"\bdangerouslySetInnerHTML\b"),
    "srcdoc":          re.compile(r"\bsrcdoc\s*="),
}


def scan_dom_xss_surface(html: str) -> dict:
    """
    Static scan of a page's HTML/inline-JS for DOM-XSS source/sink pairs.
    Returns:
      {
        sources: list[str],   # source names found
        sinks:   list[str],   # sink names found
        potential: bool,      # True iff at least one source AND one sink
      }
    Not a confirmation — just a signal that a manual look is warranted.
    """
    if not html:
        return {"sources": [], "sinks": [], "potential": False}

    sources = [name for name, pat in DOM_SOURCE_PATTERNS.items() if pat.search(html)]
    sinks = [name for name, pat in DOM_SINK_PATTERNS.items() if pat.search(html)]

    return {
        "sources": sources,
        "sinks": sinks,
        "potential": bool(sources and sinks),
    }
