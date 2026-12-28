"""
payloads/rce_patterns.py
Valhalla Security Labs

RCE detection signature library.

Pure functions — no I/O, no network, no side effects. Mirrors the contract
of sqli_patterns.py: each matcher scans a response body for a specific
class of indicator and returns the detected kind or None.

Categories:
  1. Command errors       — "command not found" (shell ran, command missing)
  2. Shell syntax errors  — "syntax error" (shell parsed, syntax failed)
  3. Command outputs      — id, uname, hostname, ver, ipconfig, ...
  4. SSTI engine errors   — Jinja2, Twig, FreeMarker, Velocity, Thymeleaf,
                             Mako, ERB, Handlebars, Nunjucks, Smarty
  5. Java EL errors       — SpEL, OGNL, JEXL, MVEL, Commons JEXL
  6. Deserialization      — Java, PHP, Python pickle, YAML, jsonpickle
"""

from __future__ import annotations

import re
from typing import Optional


# =============================================================================
# 1. Command errors — "the command reached the shell but the binary is missing"
# =============================================================================

COMMAND_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "unix_shell": [
        re.compile(rb"sh:\s*\d*:?\s*[^:\n]+:\s*not found", re.IGNORECASE),
        re.compile(rb"bash:\s*[^:\n]+:\s*command not found", re.IGNORECASE),
        re.compile(rb"/bin/sh:\s*[^:\n]+:\s*not found", re.IGNORECASE),
        re.compile(rb"command not found", re.IGNORECASE),
        re.compile(rb"sh: \d+: [^:\n]+: not found", re.IGNORECASE),
    ],
    "windows_cmd": [
        re.compile(
            rb"'[^']+' is not recognized as an internal or external command",
            re.IGNORECASE,
        ),
        re.compile(
            rb"is not recognized as an internal or external command", re.IGNORECASE
        ),
        re.compile(rb"The system cannot find the file specified", re.IGNORECASE),
        re.compile(rb"The system cannot find the path specified", re.IGNORECASE),
    ],
    "powershell": [
        re.compile(
            rb"The term '[^']+' is not recognized as the name of a cmdlet",
            re.IGNORECASE,
        ),
        re.compile(
            rb"is not recognized as the name of a cmdlet", re.IGNORECASE
        ),
        re.compile(rb"CommandNotFoundException", re.IGNORECASE),
    ],
}


# =============================================================================
# 2. Shell syntax errors — "shell parsed the input but syntax failed"
# =============================================================================

SHELL_SYNTAX_ERROR_PATTERNS: list[re.Pattern] = [
    re.compile(rb"syntax error near unexpected token", re.IGNORECASE),
    re.compile(rb"syntax error: unexpected end of file", re.IGNORECASE),
    re.compile(rb"sh: \d+: syntax error:", re.IGNORECASE),
    re.compile(rb"bash: syntax error:", re.IGNORECASE),
    re.compile(rb"unexpected EOF while looking for matching", re.IGNORECASE),
    re.compile(rb"parse error near `", re.IGNORECASE),
]


# =============================================================================
# 3. Command outputs — what a successful read-only command produces
# =============================================================================

COMMAND_OUTPUT_PATTERNS: dict[str, list[re.Pattern]] = {
    "id_linux": [
        re.compile(rb"uid=\d+\([^)]+\)\s+gid=\d+"),
        re.compile(rb"uid=\d+\([^)]+\)\s+groups="),
    ],
    "uname_linux": [
        re.compile(rb"Linux\s+[A-Za-z0-9-]+\s+\d+\.\d+\.\d+"),
        re.compile(rb"Linux\s+\S+\s+\d+\.\d+\.\d+-\S+"),
    ],
    "uname_darwin": [
        re.compile(rb"Darwin\s+[A-Za-z0-9-]+\s+\d+\.\d+\.\d+"),
    ],
    "uname_bsd": [
        re.compile(rb"FreeBSD\s+[A-Za-z0-9-]+\s+\d+\.\d+"),
        re.compile(rb"OpenBSD\s+[A-Za-z0-9-]+\s+\d+\.\d+"),
    ],
    "windows_ver": [
        re.compile(rb"Microsoft Windows \[Version \d+\.\d+\.\d+"),
        re.compile(rb"Microsoft Windows \[Version \d+\.\d+"),
        re.compile(rb"Windows\s+(?:NT|10|11|Server)\s+\d+\.\d+"),
    ],
    "date_linux": [
        re.compile(
            rb"^[A-Z][a-z]{2} [A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} "
            rb"[A-Z]{2,5} \d{4}$",
            re.MULTILINE,
        ),
    ],
    "date_win": [
        re.compile(
            rb"^[A-Z][a-z]{2}\s+\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}\s+[AP]M$",
            re.MULTILINE,
        ),
    ],
    "ifconfig_win": [
        re.compile(rb"Windows IP Configuration"),
        re.compile(rb"Ethernet adapter [^:]+:"),
    ],
    "ip_a_linux": [
        re.compile(rb"inet \d+\.\d+\.\d+\.\d+/\d+"),
        re.compile(rb"link/ether [0-9a-f:]{17}"),
    ],
    "env_path_linux": [
        re.compile(rb"PATH=/[A-Za-z0-9/:_-]+:"),
    ],
    "ps_aux_linux": [
        re.compile(rb"USER\s+PID\s+%CPU"),
        re.compile(rb"root\s+\d+\s+0\.\d+\s+0\.\d+"),
    ],
}


# =============================================================================
# 4. SSTI errors — template engine error signatures
# =============================================================================

SSTI_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "jinja2": [
        re.compile(rb"jinja2\.exceptions\.\w+", re.IGNORECASE),
        re.compile(rb"TemplateSyntaxError", re.IGNORECASE),
        re.compile(rb"UndefinedError", re.IGNORECASE),
        re.compile(rb"jinja2\.runtime\.\w+", re.IGNORECASE),
    ],
    "twig": [
        re.compile(rb"Twig\\Error\\\w+", re.IGNORECASE),
        re.compile(rb"Twig_Error_\w+", re.IGNORECASE),
        re.compile(rb"Twig\\Environment", re.IGNORECASE),
    ],
    "freemarker": [
        re.compile(rb"freemarker\.core\.\w+Exception", re.IGNORECASE),
        re.compile(rb"FreeMarker template error", re.IGNORECASE),
    ],
    "velocity": [
        re.compile(rb"org\.apache\.velocity\.\w+Exception", re.IGNORECASE),
        re.compile(rb"VelocityEngine", re.IGNORECASE),
    ],
    "mako": [
        re.compile(rb"mako\.exceptions\.\w+", re.IGNORECASE),
        re.compile(rb"mako\.template\.\w+", re.IGNORECASE),
    ],
    "erb": [
        re.compile(rb"ERB\s+error", re.IGNORECASE),
        re.compile(rb"Erubis", re.IGNORECASE),
    ],
    "thymeleaf": [
        re.compile(rb"org\.thymeleaf\.exceptions\.\w+", re.IGNORECASE),
        re.compile(rb"TemplateProcessingException", re.IGNORECASE),
    ],
    "handlebars": [
        re.compile(rb"Handlebars\.\w+", re.IGNORECASE),
        re.compile(rb"handlebars\.runtime", re.IGNORECASE),
    ],
    "nunjucks": [
        re.compile(rb"Template render error", re.IGNORECASE),
        re.compile(rb"nunjucks\.\w+", re.IGNORECASE),
    ],
    "smarty": [
        re.compile(rb"Smarty\s+error", re.IGNORECASE),
        re.compile(rb"SmartyException", re.IGNORECASE),
    ],
}


# =============================================================================
# 5. Java Expression Language errors
# =============================================================================

JAVA_EL_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "spel": [
        re.compile(rb"SpelEvaluationException", re.IGNORECASE),
        re.compile(rb"org\.springframework\.expression\.\w+", re.IGNORECASE),
        re.compile(rb"SpelParseException", re.IGNORECASE),
    ],
    "ognl": [
        re.compile(rb"OgnlException", re.IGNORECASE),
        re.compile(rb"ognl\.\w+Exception", re.IGNORECASE),
    ],
    "jexl": [
        re.compile(rb"JexlException", re.IGNORECASE),
        re.compile(rb"org\.apache\.commons\.jexl\.\w+", re.IGNORECASE),
    ],
    "mvel": [
        re.compile(rb"org\.mvel2\.\w+Exception", re.IGNORECASE),
    ],
}


# =============================================================================
# 6. Deserialization error patterns
# =============================================================================

DESERIALIZATION_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "java_serialization": [
        re.compile(rb"java\.io\.InvalidClassException", re.IGNORECASE),
        re.compile(rb"java\.io\.StreamCorruptedException", re.IGNORECASE),
        re.compile(rb"java\.io\.ObjectStreamClass", re.IGNORECASE),
        re.compile(rb"ObjectInputStream", re.IGNORECASE),
        re.compile(rb"ClassNotFoundException", re.IGNORECASE),
    ],
    "php_serialization": [
        re.compile(rb"unserialize\(\)", re.IGNORECASE),
        re.compile(rb"__PHP_Incomplete_Class", re.IGNORECASE),
    ],
    "python_pickle": [
        re.compile(rb"pickle\.loads", re.IGNORECASE),
        re.compile(rb"UnpicklingError", re.IGNORECASE),
        re.compile(rb"__reduce__", re.IGNORECASE),
    ],
    "yaml": [
        re.compile(rb"yaml\.\w+Error", re.IGNORECASE),
        re.compile(rb"YAML\s+syntax", re.IGNORECASE),
    ],
    "json_pickle": [
        re.compile(rb"jsonpickle", re.IGNORECASE),
    ],
}


# =============================================================================
# Matchers
# =============================================================================

def _scan_dict(patterns: dict[str, list[re.Pattern]], body: bytes) -> Optional[str]:
    if not body:
        return None
    for kind, pats in patterns.items():
        for pat in pats:
            if pat.search(body):
                return kind
    return None


def match_command_error(body: bytes) -> Optional[str]:
    """Return the shell family (unix_shell / windows_cmd / powershell) or None."""
    return _scan_dict(COMMAND_ERROR_PATTERNS, body)


def match_shell_syntax_error(body: bytes) -> Optional[str]:
    """Return a truncated match string if a shell syntax error was found."""
    if not body:
        return None
    for pat in SHELL_SYNTAX_ERROR_PATTERNS:
        m = pat.search(body)
        if m:
            return m.group(0).decode("utf-8", errors="replace")[:60]
    return None


def match_command_output(body: bytes, command_kind: str) -> bool:
    """Check for a specific command output kind (e.g. 'id_linux')."""
    for kind, pats in COMMAND_OUTPUT_PATTERNS.items():
        if command_kind == kind or command_kind in kind:
            for pat in pats:
                if pat.search(body):
                    return True
    return False


def match_any_command_output(body: bytes) -> Optional[str]:
    """Return the first command-output kind found, or None."""
    return _scan_dict(COMMAND_OUTPUT_PATTERNS, body)


def match_ssti_error(body: bytes) -> Optional[str]:
    """Return the SSTI engine name (jinja2 / twig / freemarker / ...) or None."""
    return _scan_dict(SSTI_ERROR_PATTERNS, body)


def match_java_el_error(body: bytes) -> Optional[str]:
    """Return the EL engine name (spel / ognl / jexl / mvel) or None."""
    return _scan_dict(JAVA_EL_ERROR_PATTERNS, body)


def match_deserialization_error(body: bytes) -> Optional[str]:
    """Return the deserialization framework or None."""
    return _scan_dict(DESERIALIZATION_ERROR_PATTERNS, body)


def is_reflected(body: bytes, nonce: str) -> bool:
    """True if the nonce appears verbatim in the response body."""
    if not body or not nonce:
        return False
    return nonce.encode("utf-8") in body


def any_rce_indicator(body: bytes) -> list[str]:
    """Return every RCE indicator found in the body as a list of labels.

    Ordering: strongest first (command output → command error → syntax →
    SSTI → EL → deser). The stage uses this to pick the strongest signal
    when multiple apply.
    """
    indicators: list[str] = []
    if (output := match_any_command_output(body)):
        indicators.append(f"command_output:{output}")
    if (cmd_err := match_command_error(body)):
        indicators.append(f"command_error:{cmd_err}")
    if (syntax := match_shell_syntax_error(body)):
        indicators.append(f"shell_syntax:{syntax}")
    if (ssti := match_ssti_error(body)):
        indicators.append(f"ssti_error:{ssti}")
    if (el := match_java_el_error(body)):
        indicators.append(f"el_error:{el}")
    if (deser := match_deserialization_error(body)):
        indicators.append(f"deser_error:{deser}")
    return indicators
