"""
Ragnarok — lib/notifier.py
Valhalla Security Labs

Stdlib-only Telegram notification dispatcher shared across all pipeline stages.

Design goals:
  - Zero external dependencies (uses urllib.request + html.escape).
  - Uses Telegram HTML parse_mode by default so underscores in hostnames,
    target slugs, and filenames never break formatting; falls back to plain
    text automatically if Telegram rejects markup.
  - Splits oversized dispatches cleanly on line boundaries using
    config.yaml's telegram.max_message_chars (default 3500, safely under
    Telegram's 4096-char ceiling).
  - NEVER crashes or aborts a pipeline stage on a notification failure. A
    broken Telegram token/chat is a side-channel problem, not a scan failure;
    `telegram.required: true` only escalates the log, it never raises.
"""

from __future__ import annotations

import html
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional


def escape_html(value: Any) -> str:
    """Escape dynamic text for safe Telegram HTML rendering."""
    return html.escape(str(value if value is not None else ""), quote=False)


_TOKEN_PLACEHOLDERS = {
    "", "changeme", "your_bot_token", "your-bot-token", "yourtoken", "token",
    "none", "null", "<bot_token>", "<token>", "xxxx", "xxxxxx", "0",
    "${values.telegram.bot_token}",
}
_CHAT_PLACEHOLDERS = {
    "", "changeme", "your_chat_id", "none", "null", "<chat_id>", "0",
    "${values.telegram.chat_id}",
}


def _clean(value: Any) -> str:
    """Trim whitespace/newlines — a trailing newline in a pasted bot_token is the
    single most common cause of Telegram HTTP 404 (the /bot<token> path 404s)."""
    return str(value if value is not None else "").strip()


def is_configured(cfg: dict) -> bool:
    """Return True if Telegram notifications are enabled and real credentials
    exist. Whitespace is trimmed and obvious placeholders are rejected so a
    half-filled config does not look configured (and then 404 at send time)."""
    tg = (cfg or {}).get("telegram", {}) or {}
    enabled = tg.get("enabled", "auto")
    if enabled is False or str(enabled).strip().lower() == "false":
        return False
    token = _clean(tg.get("bot_token"))
    chat_id = _clean(tg.get("chat_id"))
    if token.lower() in _TOKEN_PLACEHOLDERS or chat_id.lower() in _CHAT_PLACEHOLDERS:
        return False
    return bool(token and chat_id)


def _diagnose(detail: str) -> str:
    """Map a Telegram error string to a human hint about the likely cause."""
    d = (detail or "").lower()
    if "404" in d or "not found" in d and "chat" not in d:
        return ("Telegram returned 404 — the bot_token is invalid, revoked, or has a stray "
                "space/newline. Re-copy it from @BotFather (format: <digits>:<35-char-string>).")
    if "chat not found" in d or "400" in d:
        return ("Telegram rejected the chat_id — message the bot once (or add it to the group) "
                "and confirm the numeric chat_id.")
    if "401" in d or "unauthorized" in d:
        return "Telegram returned 401 — the bot_token is not authorized (wrong or revoked token)."
    if "403" in d or "forbidden" in d:
        return "Telegram returned 403 — the bot was blocked or removed from the chat."
    return "Telegram notification could not be delivered (network or API error)."


def _chunk_message(text: str, max_chars: int) -> list[str]:
    """Split a long message into chunks <= max_chars on newline boundaries."""
    limit = max(500, min(int(max_chars or 3500), 4000))
    if len(text) <= limit:
        return [text]

    chunks: list[str] = []
    current: list[str] = []
    cur_len = 0

    for line in text.splitlines(keepends=True):
        if len(line) > limit:
            if current:
                chunks.append("".join(current).rstrip())
                current = []
                cur_len = 0
            for i in range(0, len(line), limit):
                chunks.append(line[i : i + limit].rstrip())
            continue

        if cur_len + len(line) > limit and current:
            chunks.append("".join(current).rstrip())
            current = [line]
            cur_len = len(line)
        else:
            current.append(line)
            cur_len += len(line)

    if current:
        chunks.append("".join(current).rstrip())
    return [c for c in chunks if c]


def _post_telegram(
    token: str,
    chat_id: str,
    text: str,
    parse_mode: Optional[str],
    timeout: int,
) -> tuple[bool, str]:
    url = f"https://api.telegram.org/bot{token.strip()}/sendMessage"
    payload: dict[str, Any] = {
        "chat_id": str(chat_id),
        "text": text,
        "disable_web_page_preview": "true",
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode

    data = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        parsed = json.loads(body) if body else {}
        return bool(parsed.get("ok", True)), body[:200]
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            pass
        return False, f"HTTP {e.code}: {err_body or e.reason}"
    except Exception as e:  # noqa: BLE001
        return False, repr(e)


def send_telegram(
    cfg: dict,
    text: str,
    *,
    parse_mode: str = "HTML",
    runner: Any = None,
    stage: str = "telegram",
) -> bool:
    """
    Send a (possibly multi-part) Telegram message using merged runtime cfg.
    Returns True if all chunks delivered, False if skipped or failed.
    """
    if not is_configured(cfg):
        return False

    tg = (cfg or {}).get("telegram", {}) or {}
    token = _clean(tg.get("bot_token"))
    chat_id = _clean(tg.get("chat_id"))
    timeout = int(tg.get("request_timeout_seconds", 10))
    max_chars = int(tg.get("max_message_chars", 3500))
    required = bool(tg.get("required", False))

    chunks = _chunk_message(text, max_chars)
    all_ok = True

    for idx, chunk in enumerate(chunks, start=1):
        prefix = f"<i>[{idx}/{len(chunks)}]</i>\n" if len(chunks) > 1 and parse_mode == "HTML" else ""
        ok, detail = _post_telegram(token, chat_id, prefix + chunk, parse_mode, timeout)

        # Automatic plain-text fallback if Telegram rejects HTML/Markdown entities
        if not ok and parse_mode:
            ok_plain, detail_plain = _post_telegram(token, chat_id, chunk, None, timeout)
            if ok_plain:
                ok, detail = True, detail_plain

        if not ok:
            all_ok = False
            hint = _diagnose(detail)
            # A notification channel must NEVER abort a security scan that has
            # already done its work. `required` only escalates the log — it does
            # not raise, and it does not fail the stage.
            if runner is not None:
                runner.log_event(
                    stage, "telegram",
                    "notify_required_failed" if required else "notify_error",
                    part=idx, error=detail, hint=hint, required=required,
                )
        elif runner is not None:
            runner.log_event(stage, "telegram", "notify_ok", part=idx, total_parts=len(chunks))

    return all_ok
