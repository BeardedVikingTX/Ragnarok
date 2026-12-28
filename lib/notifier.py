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
  - Never crashes a pipeline stage on network failure (unless
    telegram.required is explicitly True).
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


def is_configured(cfg: dict) -> bool:
    """Return True if Telegram notifications are enabled and credentials exist."""
    tg = (cfg or {}).get("telegram", {}) or {}
    enabled = tg.get("enabled", "auto")
    if enabled is False or str(enabled).strip().lower() == "false":
        return False
    return bool(tg.get("bot_token") and tg.get("chat_id"))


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
    url = f"https://api.telegram.org/bot{token}/sendMessage"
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
    token = str(tg["bot_token"])
    chat_id = str(tg["chat_id"])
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
            if runner is not None:
                runner.log_event(stage, "telegram", "notify_error", part=idx, error=detail)
            if required:
                raise RuntimeError(f"Telegram notification failed (required=true): {detail}")
        elif runner is not None:
            runner.log_event(stage, "telegram", "notify_ok", part=idx, total_parts=len(chunks))

    return all_ok
