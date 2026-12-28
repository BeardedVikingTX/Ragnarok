"""
Ragnarok — lib/ledger.py
Valhalla Security Labs

Local, thread-safe, atomic API spend ledger for Anthropic usage tracking.

Anthropic does not expose a programmatic account-balance endpoint, so Ragnarok
tracks an estimated remaining USD balance locally in:
    ${RAGNAROK_CONFIG_DIR:-~/.config/ragnarok}/ledger.json

Balance tiers map directly to config.yaml [ai.balance]:
    balance <= disable_threshold     -> "disabled"
    balance <  warn_threshold        -> "critical"
    balance <  full_mode_threshold   -> "warn"
    balance >= full_mode_threshold   -> "full"

Reconcile periodically against the Anthropic Console via:
    python3 ragnarok.py --set-balance <actual_usd>
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

try:
    import fcntl

    _HAS_FCNTL = True
except ImportError:  # pragma: no cover — non-POSIX fallback
    _HAS_FCNTL = False


# -----------------------------------------------------------------------------
# Constants & defaults
# -----------------------------------------------------------------------------

SCHEMA_VERSION = 1
DEFAULT_APP_CONFIG_DIR = "~/.config/ragnarok"
DEFAULT_LEDGER_FILENAME = "ledger.json"

DEFAULT_INPUT_PER_MTOK = 2.00
DEFAULT_OUTPUT_PER_MTOK = 10.00

DEFAULT_FULL_MODE_THRESHOLD = 10.00
DEFAULT_WARN_THRESHOLD = 5.00
DEFAULT_DISABLE_THRESHOLD = 0.00

# Cap stored ledger history so long-running installs never bloat ledger.json.
MAX_HISTORY_ENTRIES = 250

_THREAD_LOCK = threading.RLock()


# -----------------------------------------------------------------------------
# Internal helpers
# -----------------------------------------------------------------------------

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def ledger_path(cfg: Optional[dict[str, Any]] = None) -> Path:
    """Resolve the local ledger.json path from env + config.yaml [paths_bootstrap]."""
    bootstrap = (cfg or {}).get("paths_bootstrap") or {}
    env_dir = os.environ.get("RAGNAROK_CONFIG_DIR")
    raw_dir = env_dir if env_dir else bootstrap.get("app_config_dir", DEFAULT_APP_CONFIG_DIR)
    filename = bootstrap.get("ledger_filename", DEFAULT_LEDGER_FILENAME)
    return Path(raw_dir).expanduser().resolve() / filename


def _empty_state() -> dict[str, Any]:
    now = _utc_now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "balance_usd": 0.0,
        "total_spent_usd": 0.0,
        "total_input_tokens": 0,
        "total_output_tokens": 0,
        "total_calls": 0,
        "last_reconciled_at": None,
        "last_reconciled_usd": None,
        "updated_at": now,
        "history": [],
    }


def _ensure_parent_dir(path: Path) -> None:
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass


@contextmanager
def _locked_ledger(path: Path) -> Iterator[None]:
    """Acquire an in-process RLock and a cross-process advisory file lock."""
    _ensure_parent_dir(path)
    lock_file = path.with_name(f".{path.name}.lock")
    with _THREAD_LOCK:
        if not _HAS_FCNTL:
            yield
            return
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _read_state_unlocked(path: Path) -> dict[str, Any]:
    if not path.exists():
        return _empty_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return _empty_state()
    except (OSError, json.JSONDecodeError):
        return _empty_state()

    state = _empty_state()
    state.update(raw)
    # Coerce core numeric fields defensively in case the file was hand-edited.
    try:
        bal = float(state.get("balance_usd", 0.0))
        state["balance_usd"] = bal if math.isfinite(bal) and bal >= 0.0 else 0.0
    except (TypeError, ValueError):
        state["balance_usd"] = 0.0

    try:
        spent = float(state.get("total_spent_usd", 0.0))
        state["total_spent_usd"] = spent if math.isfinite(spent) and spent >= 0.0 else 0.0
    except (TypeError, ValueError):
        state["total_spent_usd"] = 0.0

    for int_key in ("total_input_tokens", "total_output_tokens", "total_calls"):
        try:
            state[int_key] = max(0, int(state.get(int_key, 0)))
        except (TypeError, ValueError):
            state[int_key] = 0

    if not isinstance(state.get("history"), list):
        state["history"] = []
    return state


def _write_state_atomic_unlocked(path: Path, state: dict[str, Any]) -> None:
    _ensure_parent_dir(path)
    state["schema_version"] = SCHEMA_VERSION
    state["updated_at"] = _utc_now_iso()

    if len(state.get("history", [])) > MAX_HISTORY_ENTRIES:
        state["history"] = state["history"][-MAX_HISTORY_ENTRIES:]

    payload = json.dumps(state, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _balance_thresholds(cfg: Optional[dict[str, Any]]) -> tuple[float, float, float]:
    """Return (disable_threshold, warn_threshold, full_mode_threshold)."""
    ai_cfg = (cfg or {}).get("ai") or {}
    bal_cfg = ai_cfg.get("balance") or {}

    def _num(key: str, default: float) -> float:
        try:
            val = float(bal_cfg.get(key, default))
            return val if math.isfinite(val) else default
        except (TypeError, ValueError):
            return default

    disable_t = _num("disable_threshold", DEFAULT_DISABLE_THRESHOLD)
    warn_t = _num("warn_threshold", DEFAULT_WARN_THRESHOLD)
    full_t = _num("full_mode_threshold", DEFAULT_FULL_MODE_THRESHOLD)
    return disable_t, warn_t, full_t


# -----------------------------------------------------------------------------
# Public API (consumed by ragnarok.py and stages)
# -----------------------------------------------------------------------------

def calculate_cost(
    input_tokens: int,
    output_tokens: int,
    input_per_mtok: float = DEFAULT_INPUT_PER_MTOK,
    output_per_mtok: float = DEFAULT_OUTPUT_PER_MTOK,
) -> float:
    """Compute USD cost for a single API call from token counts and $/MTok rates."""
    in_tok = max(0, int(input_tokens or 0))
    out_tok = max(0, int(output_tokens or 0))
    in_rate = max(0.0, float(input_per_mtok))
    out_rate = max(0.0, float(output_per_mtok))
    cost = (in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate
    return round(cost, 8)


def set_balance(cfg: Optional[dict[str, Any]], amount_usd: float) -> float:
    """Seed or reconcile the local ledger balance (USD) and persist atomically."""
    try:
        amount = float(amount_usd)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid balance amount: {amount_usd!r}") from exc
    if not math.isfinite(amount) or amount < 0.0:
        raise ValueError(f"Balance must be a finite non-negative number, got {amount_usd!r}")

    amount = round(amount, 6)
    path = ledger_path(cfg)
    with _locked_ledger(path):
        state = _read_state_unlocked(path)
        previous = state["balance_usd"]
        now = _utc_now_iso()
        state["balance_usd"] = amount
        state["last_reconciled_at"] = now
        state["last_reconciled_usd"] = amount
        state["history"].append(
            {
                "ts": now,
                "event": "reconcile",
                "previous_balance_usd": previous,
                "new_balance_usd": amount,
            }
        )
        _write_state_atomic_unlocked(path, state)
        return amount


def record_spend(
    cfg: Optional[dict[str, Any]],
    input_tokens: int,
    output_tokens: int,
    input_per_mtok: Optional[float] = None,
    output_per_mtok: Optional[float] = None,
    *,
    model: Optional[str] = None,
    stage: Optional[str] = None,
    note: Optional[str] = None,
) -> float:
    """Record token usage, deduct estimated USD cost from the ledger, and return cost."""
    pricing = ((cfg or {}).get("ai") or {}).get("pricing") or {}
    in_rate = (
        DEFAULT_INPUT_PER_MTOK
        if input_per_mtok is None and "input_per_mtok" not in pricing
        else (input_per_mtok if input_per_mtok is not None else pricing["input_per_mtok"])
    )
    out_rate = (
        DEFAULT_OUTPUT_PER_MTOK
        if output_per_mtok is None and "output_per_mtok" not in pricing
        else (output_per_mtok if output_per_mtok is not None else pricing["output_per_mtok"])
    )

    in_tok = max(0, int(input_tokens or 0))
    out_tok = max(0, int(output_tokens or 0))
    cost = calculate_cost(in_tok, out_tok, float(in_rate), float(out_rate))

    path = ledger_path(cfg)
    with _locked_ledger(path):
        state = _read_state_unlocked(path)
        new_balance = max(0.0, round(state["balance_usd"] - cost, 8))
        state["balance_usd"] = new_balance
        state["total_spent_usd"] = round(state["total_spent_usd"] + cost, 8)
        state["total_input_tokens"] += in_tok
        state["total_output_tokens"] += out_tok
        state["total_calls"] += 1

        entry: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "event": "spend",
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cost_usd": cost,
            "remaining_usd": new_balance,
        }
        if model:
            entry["model"] = model
        if stage:
            entry["stage"] = stage
        if note:
            entry["note"] = note
        state["history"].append(entry)

        _write_state_atomic_unlocked(path, state)
    return cost


def remaining(cfg: Optional[dict[str, Any]] = None) -> float:
    """Return the current estimated remaining USD balance."""
    path = ledger_path(cfg)
    with _locked_ledger(path):
        state = _read_state_unlocked(path)
        return float(state["balance_usd"])


def tier(cfg: Optional[dict[str, Any]] = None) -> str:
    """
    Classify the current balance into one of the four Ragnarok tiers:
      - "disabled": balance <= disable_threshold
      - "critical": disable_threshold < balance < warn_threshold
      - "warn":     warn_threshold <= balance < full_mode_threshold
      - "full":     balance >= full_mode_threshold
    """
    bal = remaining(cfg)
    disable_t, warn_t, full_t = _balance_thresholds(cfg)
    if bal <= disable_t:
        return "disabled"
    if bal < warn_t:
        return "critical"
    if bal < full_t:
        return "warn"
    return "full"


def can_afford(cfg: Optional[dict[str, Any]] = None, estimated_cost_usd: float = 0.0) -> bool:
    """Return True if AI is not disabled by balance and can cover estimated_cost_usd."""
    if tier(cfg) == "disabled":
        return False
    return remaining(cfg) >= max(0.0, float(estimated_cost_usd))


def summary(cfg: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Return a diagnostic snapshot of the ledger state for logging/status panels."""
    path = ledger_path(cfg)
    with _locked_ledger(path):
        state = _read_state_unlocked(path)
    bal = float(state["balance_usd"])
    disable_t, warn_t, full_t = _balance_thresholds(cfg)
    if bal <= disable_t:
        cur_tier = "disabled"
    elif bal < warn_t:
        cur_tier = "critical"
    elif bal < full_t:
        cur_tier = "warn"
    else:
        cur_tier = "full"

    return {
        "path": str(path),
        "balance_usd": bal,
        "tier": cur_tier,
        "total_spent_usd": state["total_spent_usd"],
        "total_input_tokens": state["total_input_tokens"],
        "total_output_tokens": state["total_output_tokens"],
        "total_calls": state["total_calls"],
        "last_reconciled_at": state["last_reconciled_at"],
        "last_reconciled_usd": state["last_reconciled_usd"],
        "updated_at": state["updated_at"],
    }
