"""
Ragnarök — lib/values_store.py
Valhalla Security Labs

Local, atomic, chmod-600 secrets & runtime-values store — hardened.

Keeps every secret and personal-identity field OUT of the committed
config.yaml by reading/writing them in:
    ${RAGNAROK_CONFIG_DIR:-~/.config/ragnarok}/values.yaml   (preferred)
    ${RAGNAROK_CONFIG_DIR:-~/.config/ragnarok}/values.json   (fallback)

==============================  SECURITY MODEL  ==============================

Three pluggable at-rest backends (config: `values_store.backend`, or env
RAGNAROK_SECRET_BACKEND — env wins):

  • "plaintext"  (DEFAULT) — values file written chmod 600 in a chmod 700
        directory, atomic fsync+replace, advisory file-locked. This is the
        same posture as aws-cli / gh / docker credential files. Chosen as the
        default because Ragnarök is built for *unattended overnight runs* — a
        passphrase prompt would defeat that. Secrets never touch config.yaml,
        never touch the repo, never hit events.jsonl / ragnarok.log (Runner
        redacts), and are masked on every --show-config.

  • "keyring"    (OPTIONAL, recommended) — secret-classified values are stored
        in the OS keychain via the `keyring` package; the values file keeps
        only a non-sensitive `keyring:<dotted.path>` reference. Unlocked by
        your OS login, so unattended runs still work. Requires: pip install keyring

  • "encrypted"  (OPTIONAL) — secret-classified values are Fernet-encrypted at
        rest (stored as `enc:<token>`). The key comes from, in order:
          1. $RAGNAROK_SECRET_KEY            (urlsafe base64, 32 bytes — best)
          2. ${config_dir}/secret.key        (auto-generated, chmod 600)
        Requires: pip install cryptography
        NOTE: a key file sitting next to the ciphertext only protects you if
        the two are separated in backups/sync. For real at-rest protection,
        provide the key via the env var. Honest tradeoff, stated plainly.

Hardening applied to ALL backends:
  • Self-healing permissions: on every access the values file + key file are
    re-chmod'd to 600 (dir 700) if found looser, with a stderr warning.
  • Git-exposure guard: if the resolved config dir sits inside a git work tree,
    a loud warning fires (secrets must never be committable).
  • Secret hygiene: set operations trim whitespace + stray surrounding quotes
    and run a light format sanity check (Anthropic / Telegram shapes).
  • Non-secret config knobs (ports, timeouts, *_enabled, …) are never treated
    as secrets, encrypted, or masked — they stay readable.

Public API (unchanged — ragnarok.py and stages depend on these):
    app_config_dir, is_ephemeral_config_dir, values_file_in_use,
    load_values, get_path, bootstrap_from_example, set_many, set_path,
    delete_path, merge_values_into_config, redact_scalar, redact_tree
Plus new, additive helpers:
    backend_in_use, storage_status, clean_secret_value, validate_secret
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

import yaml

try:
    import fcntl

    _HAS_FCNTL = True
except ImportError:  # pragma: no cover — non-POSIX fallback
    _HAS_FCNTL = False

# Optional backends — import-guarded so the module has ZERO new hard deps.
try:
    import keyring as _keyring  # type: ignore

    _HAS_KEYRING = True
except Exception:  # noqa: BLE001 — any import/runtime error disables the backend
    _HAS_KEYRING = False

try:
    from cryptography.fernet import Fernet as _Fernet  # type: ignore

    _HAS_FERNET = True
except Exception:  # noqa: BLE001
    _HAS_FERNET = False


# -----------------------------------------------------------------------------
# Constants & defaults
# -----------------------------------------------------------------------------

DEFAULT_APP_CONFIG_DIR = "~/.config/ragnarok"
DEFAULT_VALUES_YAML = "values.yaml"
DEFAULT_VALUES_JSON = "values.json"

ENV_CONFIG_DIR = "RAGNAROK_CONFIG_DIR"
ENV_BACKEND = "RAGNAROK_SECRET_BACKEND"
ENV_SECRET_KEY = "RAGNAROK_SECRET_KEY"

KEYRING_SERVICE = "ragnarok"
KEY_FILENAME = "secret.key"

_VALID_BACKENDS = ("plaintext", "keyring", "encrypted")

# Sentinels written INTO the values file in place of real secret scalars.
_ENC_PREFIX = "enc:"
_KEYRING_PREFIX = "keyring:"

_PLACEHOLDER_RE = re.compile(r"\$\{values\.([A-Za-z0-9_.-]+)\}")

_SENSITIVE_KEY_MARKERS = (
    "api_key", "apikey", "password", "passwd", "secret", "bot_token",
    "access_token", "refresh_token", "bearer", "token", "cookie",
    "authorization", "private_key",
)

_NON_SECRET_KEY_SUFFIXES = (
    "_env", "_parameter", "_url", "_path", "_dir", "_regex", "_prefix",
    "_name", "_refresh", "_timeout", "_seconds", "_minutes", "_count",
    "_limit", "_per_call", "_per_run", "_port", "_enabled", "_verified",
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"sk-ant-[A-Za-z0-9\-_]+"),
    re.compile(r"\b[0-9]{6,}:[A-Za-z0-9_\-]{30,}\b"),
)

# Light, non-fatal format validators keyed by the dotted path's leaf.
_FORMAT_HINTS = {
    "api_key": (re.compile(r"^sk-ant-"), "expected an Anthropic key starting 'sk-ant-'"),
    "bot_token": (re.compile(r"^\d{6,}:[A-Za-z0-9_\-]{30,}$"), "expected a Telegram token like '123456789:AA...'"),
}

_THREAD_LOCK = threading.RLock()
_WARNED_ONCE: set[str] = set()


def _warn_once(key: str, msg: str) -> None:
    """Emit a stderr warning at most once per process per key (avoids spam)."""
    if key in _WARNED_ONCE:
        return
    _WARNED_ONCE.add(key)
    print(f"[!] {msg}", file=sys.stderr)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# -----------------------------------------------------------------------------
# Path, backend & permission helpers
# -----------------------------------------------------------------------------

def app_config_dir(cfg: Optional[dict[str, Any]] = None) -> Path:
    """Resolve the Ragnarök local config directory (non-empty RAGNAROK_CONFIG_DIR overrides config.yaml)."""
    bootstrap = (cfg or {}).get("paths_bootstrap") or {}
    env_dir = (os.environ.get(ENV_CONFIG_DIR) or "").strip()
    raw_dir = env_dir if env_dir else bootstrap.get("app_config_dir", DEFAULT_APP_CONFIG_DIR)
    return Path(raw_dir).expanduser().resolve()


def backend_in_use(cfg: Optional[dict[str, Any]] = None) -> str:
    """Resolve the active at-rest backend. env RAGNAROK_SECRET_BACKEND wins over config."""
    env_val = (os.environ.get(ENV_BACKEND) or "").strip().lower()
    if env_val in _VALID_BACKENDS:
        return env_val
    cfg_val = str(((cfg or {}).get("values_store") or {}).get("backend", "plaintext")).strip().lower()
    return cfg_val if cfg_val in _VALID_BACKENDS else "plaintext"


def is_ephemeral_config_dir(cfg: Optional[dict[str, Any]] = None) -> bool:
    """True if the resolved config directory lives under /tmp or the OS temp dir."""
    resolved = app_config_dir(cfg)
    temp_roots = {Path("/tmp").resolve(), Path(tempfile.gettempdir()).resolve()}
    return any(resolved == root or root in resolved.parents for root in temp_roots)


def _is_inside_git_worktree(path: Path) -> bool:
    """True if `path` (a dir) sits inside a git working tree — secrets would be committable."""
    cur = path if path.is_dir() else path.parent
    for ancestor in [cur, *cur.parents]:
        if (ancestor / ".git").exists():
            return True
    return False


def _yaml_path(cfg: Optional[dict[str, Any]] = None) -> Path:
    bootstrap = (cfg or {}).get("paths_bootstrap") or {}
    return app_config_dir(cfg) / bootstrap.get("values_filename_yaml", DEFAULT_VALUES_YAML)


def _json_path(cfg: Optional[dict[str, Any]] = None) -> Path:
    bootstrap = (cfg or {}).get("paths_bootstrap") or {}
    return app_config_dir(cfg) / bootstrap.get("values_filename_json", DEFAULT_VALUES_JSON)


def values_file_in_use(cfg: Optional[dict[str, Any]] = None) -> Optional[Path]:
    """Return the active values.yaml (preferred) or values.json path, or None if neither exists."""
    yp = _yaml_path(cfg)
    if yp.exists():
        return yp
    jp = _json_path(cfg)
    if jp.exists():
        return jp
    return None


def _ensure_dir(directory: Path) -> None:
    if not directory.exists():
        directory.mkdir(parents=True, exist_ok=True)
    try:
        mode = directory.stat().st_mode & 0o777
        if mode & 0o077:
            os.chmod(directory, 0o700)
            _warn_once(f"dirmode:{directory}",
                       f"Tightened permissions on {directory} to 700 (was {oct(mode)}).")
    except OSError:
        pass


def _enforce_file_mode(path: Path) -> None:
    """Self-heal: a secrets file must be 0600. Fix + warn if looser."""
    try:
        if not path.exists():
            return
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            os.chmod(path, 0o600)
            _warn_once(f"filemode:{path}",
                       f"SECURITY: {path} was {oct(mode)} (group/other-readable). "
                       f"Re-secured to 600 — rotate any secret that may have leaked.")
    except OSError:
        pass


def _git_exposure_guard(cfg: Optional[dict[str, Any]]) -> None:
    d = app_config_dir(cfg)
    if _is_inside_git_worktree(d):
        _warn_once(f"git:{d}",
                   f"SECURITY: secrets directory {d} is inside a git working tree. "
                   f"Secrets must never be committable — move it outside the repo or "
                   f"set {ENV_CONFIG_DIR} to a path under your home config dir.")


def _warn_if_ephemeral(cfg: Optional[dict[str, Any]]) -> None:
    if is_ephemeral_config_dir(cfg):
        env_val = os.environ.get(ENV_CONFIG_DIR, "")
        hint = f" (unset {ENV_CONFIG_DIR} to persist under ~/.config/ragnarok)" if env_val else ""
        _warn_once("ephemeral",
                   f"Warning: writing values to temporary directory {app_config_dir(cfg)}{hint}.")


@contextmanager
def _locked_values(target_path: Path) -> Iterator[None]:
    """Acquire an in-process RLock and a cross-process advisory file lock."""
    _ensure_dir(target_path.parent)
    lock_file = target_path.with_name(f".{target_path.name}.lock")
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


# -----------------------------------------------------------------------------
# Secret classification & hygiene
# -----------------------------------------------------------------------------

def _is_sensitive_key(key: str) -> bool:
    low = key.lower()
    if low.endswith(_NON_SECRET_KEY_SUFFIXES):
        return False
    return any(marker in low for marker in _SENSITIVE_KEY_MARKERS)


def clean_secret_value(value: Any) -> Any:
    """Trim whitespace and a single layer of matching surrounding quotes.
    Non-strings pass through untouched."""
    if not isinstance(value, str):
        return value
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1].strip()
    return v


def validate_secret(dotted_key: str, value: Any) -> tuple[bool, str]:
    """Light, non-fatal format sanity check. Returns (looks_ok, note)."""
    if not isinstance(value, str) or not value:
        return False, "empty value"
    leaf = dotted_key.split(".")[-1].lower()
    hint = _FORMAT_HINTS.get(leaf)
    if hint and not hint[0].search(value):
        return False, hint[1]
    return True, ""


# -----------------------------------------------------------------------------
# Encryption backend (optional — Fernet)
# -----------------------------------------------------------------------------

def _fernet(cfg: Optional[dict[str, Any]]):
    """Build a Fernet from env key or an auto-generated chmod-600 key file."""
    if not _HAS_FERNET:
        raise RuntimeError(
            "Secret backend 'encrypted' needs the 'cryptography' package. "
            "Install it (pip install cryptography --break-system-packages) or "
            f"switch values_store.backend to 'plaintext'/'keyring'."
        )
    env_key = (os.environ.get(ENV_SECRET_KEY) or "").strip()
    if env_key:
        return _Fernet(env_key.encode("utf-8"))

    key_path = app_config_dir(cfg) / KEY_FILENAME
    _ensure_dir(key_path.parent)
    if key_path.exists():
        _enforce_file_mode(key_path)
        key = key_path.read_bytes().strip()
    else:
        key = _Fernet.generate_key()
        fd, tmp = tempfile.mkstemp(prefix=f".{KEY_FILENAME}.", dir=str(key_path.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, key_path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _warn_once("keyfile",
                   f"Generated encryption key at {key_path} (chmod 600). For real at-rest "
                   f"protection, instead export {ENV_SECRET_KEY} and delete this file.")
    return _Fernet(key)


# -----------------------------------------------------------------------------
# Backend-aware secret (de)materialization
#   On DISK:   secrets are stored as sentinels ("enc:..." / "keyring:dotted")
#   IN MEMORY: load_values() returns fully materialized plaintext for the run
# -----------------------------------------------------------------------------

def _encode_secret(backend: str, dotted_key: str, value: str, cfg) -> str:
    if backend == "encrypted":
        token = _fernet(cfg).encrypt(value.encode("utf-8")).decode("ascii")
        return _ENC_PREFIX + token
    if backend == "keyring":
        if not _HAS_KEYRING:
            raise RuntimeError(
                "Secret backend 'keyring' needs the 'keyring' package. "
                "Install it (pip install keyring --break-system-packages) or "
                "switch values_store.backend to 'plaintext'/'encrypted'."
            )
        _keyring.set_password(KEYRING_SERVICE, dotted_key, value)
        return _KEYRING_PREFIX + dotted_key
    return value  # plaintext


def _decode_secret(value: Any, cfg) -> Any:
    if not isinstance(value, str):
        return value
    if value.startswith(_ENC_PREFIX):
        try:
            return _fernet(cfg).decrypt(value[len(_ENC_PREFIX):].encode("ascii")).decode("utf-8")
        except Exception as e:  # noqa: BLE001
            _warn_once(f"decrypt:{value[:16]}", f"Could not decrypt a stored secret: {e!r}")
            return ""
    if value.startswith(_KEYRING_PREFIX):
        if not _HAS_KEYRING:
            _warn_once("keyring_missing",
                       "A keyring-backed secret was found but the 'keyring' package isn't installed.")
            return ""
        dotted = value[len(_KEYRING_PREFIX):]
        try:
            return _keyring.get_password(KEYRING_SERVICE, dotted) or ""
        except Exception as e:  # noqa: BLE001
            _warn_once(f"keyring:{dotted}", f"Could not read keyring secret {dotted!r}: {e!r}")
            return ""
    return value


def _walk_materialize(node: Any, cfg) -> Any:
    """Recursively replace on-disk secret sentinels with real plaintext."""
    if isinstance(node, dict):
        return {k: _walk_materialize(v, cfg) for k, v in node.items()}
    if isinstance(node, list):
        return [_walk_materialize(v, cfg) for v in node]
    return _decode_secret(node, cfg)


# -----------------------------------------------------------------------------
# Raw file I/O (sentinels preserved — never materialized here)
# -----------------------------------------------------------------------------

def _read_values_unlocked(path: Path) -> dict[str, Any]:
    _enforce_file_mode(path)
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    try:
        data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_text_atomic_unlocked(path: Path, payload: str) -> None:
    _ensure_dir(path.parent)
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


def _write_values_atomic_unlocked(path: Path, data: dict[str, Any]) -> None:
    if path.suffix.lower() == ".json":
        payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    else:
        payload = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    _write_text_atomic_unlocked(path, payload)


# -----------------------------------------------------------------------------
# Dotted-path & merge helpers
# -----------------------------------------------------------------------------

def _get_dotted(tree: dict[str, Any], dotted_key: str) -> tuple[bool, Any]:
    cur: Any = tree
    for part in dotted_key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def _set_dotted(tree: dict[str, Any], dotted_key: str, value: Any) -> None:
    parts = [p for p in dotted_key.split(".") if p]
    if not parts:
        raise ValueError(f"Invalid empty key path: {dotted_key!r}")
    cur = tree
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _delete_dotted(tree: dict[str, Any], dotted_key: str) -> bool:
    parts = [p for p in dotted_key.split(".") if p]
    if not parts:
        return False
    cur: Any = tree
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            return False
        cur = cur[part]
    if isinstance(cur, dict) and parts[-1] in cur:
        del cur[parts[-1]]
        return True
    return False


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_merge(base[k], v)
        elif v is not None:
            base[k] = copy.deepcopy(v)
    return base


def _resolve_placeholders(node: Any, values: dict[str, Any]) -> Any:
    if isinstance(node, dict):
        return {k: _resolve_placeholders(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve_placeholders(item, values) for item in node]
    if isinstance(node, str) and "${values." in node:
        full_match = _PLACEHOLDER_RE.fullmatch(node.strip())
        if full_match:
            found, val = _get_dotted(values, full_match.group(1))
            return copy.deepcopy(val) if found else ""

        def _repl(match: re.Match[str]) -> str:
            found, val = _get_dotted(values, match.group(1))
            return str(val) if (found and val is not None) else ""

        return _PLACEHOLDER_RE.sub(_repl, node)
    return node


# -----------------------------------------------------------------------------
# Public API (consumed by ragnarok.py and stages)
# -----------------------------------------------------------------------------

def load_values(cfg: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Load the user's local values file and MATERIALIZE secrets (decrypt /
    fetch-from-keyring) so callers always see plaintext. Returns {} if absent."""
    _git_exposure_guard(cfg)
    path = values_file_in_use(cfg)
    if path is None:
        return {}
    with _locked_values(path):
        raw = _read_values_unlocked(path)
    return _walk_materialize(raw, cfg)


def get_path(cfg: Optional[dict[str, Any]], dotted_key: str, default: Any = None) -> Any:
    """Read a single dotted-path key (materialized) from the local values file."""
    found, val = _get_dotted(load_values(cfg), dotted_key)
    return val if found else default


def bootstrap_from_example(
    cfg: Optional[dict[str, Any]],
    example_path: Path,
    fmt: str = "yaml",
) -> tuple[bool, Path]:
    """Create the local values file from values.yaml.example (chmod 600) if none
    exists yet. Returns (created, path). The template holds no real secrets."""
    _git_exposure_guard(cfg)
    existing = values_file_in_use(cfg)
    if existing is not None:
        _enforce_file_mode(existing)
        return False, existing

    example = Path(example_path).expanduser().resolve()
    if not example.exists():
        raise FileNotFoundError(f"Values template not found: {example}")

    target = _json_path(cfg) if fmt.lower() == "json" else _yaml_path(cfg)
    _warn_if_ephemeral(cfg)
    with _locked_values(target):
        if target.exists():
            _enforce_file_mode(target)
            return False, target
        raw_text = example.read_text(encoding="utf-8")
        if fmt.lower() == "json":
            parsed = yaml.safe_load(raw_text) or {}
            _write_values_atomic_unlocked(target, parsed if isinstance(parsed, dict) else {})
        else:
            _write_text_atomic_unlocked(target, raw_text)  # preserve example comments
        return True, target


def set_many(cfg: Optional[dict[str, Any]], updates: dict[str, Any]) -> Path:
    """Atomically set one or more dotted-path keys (chmod 600). Secret-classified
    keys are cleaned, format-checked, and stored per the active backend."""
    _warn_if_ephemeral(cfg)
    _git_exposure_guard(cfg)
    backend = backend_in_use(cfg)
    target = values_file_in_use(cfg) or _yaml_path(cfg)

    with _locked_values(target):
        data = _read_values_unlocked(target)  # sentinels preserved
        for dotted_key, val in updates.items():
            if _is_sensitive_key(dotted_key.split(".")[-1]) and isinstance(val, str):
                val = clean_secret_value(val)
                ok, note = validate_secret(dotted_key, val)
                if not ok and note != "empty value":
                    _warn_once(f"fmt:{dotted_key}",
                               f"Note: {dotted_key} {note} — stored as given.")
                stored = _encode_secret(backend, dotted_key, val, cfg)
                _set_dotted(data, dotted_key, stored)
            else:
                _set_dotted(data, dotted_key, val)
        _write_values_atomic_unlocked(target, data)
    return target


def set_path(cfg: Optional[dict[str, Any]], dotted_key: str, value: Any) -> Path:
    """Atomically set a single dotted-path key in the local values file (chmod 600)."""
    return set_many(cfg, {dotted_key: value})


def delete_path(cfg: Optional[dict[str, Any]], dotted_key: str) -> tuple[bool, Optional[Path]]:
    """Atomically remove a dotted-path key from the local values file (and from
    the OS keyring if that backend holds it)."""
    target = values_file_in_use(cfg)
    if target is None:
        return False, None
    with _locked_values(target):
        data = _read_values_unlocked(target)
        found, existing = _get_dotted(data, dotted_key)
        removed = _delete_dotted(data, dotted_key)
        if removed:
            _write_values_atomic_unlocked(target, data)
            if (found and isinstance(existing, str)
                    and existing.startswith(_KEYRING_PREFIX) and _HAS_KEYRING):
                try:
                    _keyring.delete_password(KEYRING_SERVICE, existing[len(_KEYRING_PREFIX):])
                except Exception:  # noqa: BLE001
                    pass
        return removed, target


def merge_values_into_config(
    cfg: dict[str, Any],
    values: Optional[dict[str, Any]],
) -> dict[str, Any]:
    """Return a deep-copied config with local values merged in and any
    ${values.<path>} tokens resolved, without mutating the caller's dict.
    `values` is expected to already be materialized (from load_values)."""
    merged = copy.deepcopy(cfg or {})
    vals = values or {}

    merged = _resolve_placeholders(merged, vals)
    _deep_merge(merged, vals)

    # --set-zap-auth -> values.zap_auth.{username,password} -> zap.authentication
    zap_auth = vals.get("zap_auth")
    if isinstance(zap_auth, dict):
        zap_sec = merged.setdefault("zap", {})
        if isinstance(zap_sec, dict):
            auth_sec = zap_sec.setdefault("authentication", {})
            if isinstance(auth_sec, dict):
                if zap_auth.get("username") and not auth_sec.get("username"):
                    auth_sec["username"] = zap_auth["username"]
                if zap_auth.get("password") and not auth_sec.get("password"):
                    auth_sec["password"] = zap_auth["password"]

    # --set-mobsf-api -> values.mobsf.api_key -> apk.mobsf.api_key
    mobsf = vals.get("mobsf")
    if isinstance(mobsf, dict) and mobsf.get("api_key"):
        apk_sec = merged.setdefault("apk", {})
        if isinstance(apk_sec, dict):
            mobsf_sec = apk_sec.setdefault("mobsf", {})
            if isinstance(mobsf_sec, dict) and not mobsf_sec.get("api_key"):
                mobsf_sec["api_key"] = mobsf["api_key"]

    return merged


# -----------------------------------------------------------------------------
# Diagnostics
# -----------------------------------------------------------------------------

def storage_status(cfg: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Non-secret snapshot of the storage posture for --show-values-path / status."""
    path = values_file_in_use(cfg)
    mode = None
    if path is not None:
        try:
            mode = oct(path.stat().st_mode & 0o777)
        except OSError:
            mode = None
    backend = backend_in_use(cfg)
    return {
        "backend": backend,
        "backend_available": (
            True if backend == "plaintext"
            else _HAS_KEYRING if backend == "keyring"
            else _HAS_FERNET
        ),
        "config_dir": str(app_config_dir(cfg)),
        "values_file": str(path) if path else None,
        "file_mode": mode,
        "inside_git_worktree": _is_inside_git_worktree(app_config_dir(cfg)),
        "ephemeral": is_ephemeral_config_dir(cfg),
        "env_secret_key_set": bool((os.environ.get(ENV_SECRET_KEY) or "").strip()),
        "checked_at": _utc_now_iso(),
    }


# -----------------------------------------------------------------------------
# Redaction helpers
# -----------------------------------------------------------------------------

def redact_scalar(value: Any) -> str:
    """Mask a secret scalar for safe terminal or log display."""
    if value is None:
        return "<empty>"
    s = str(value)
    if not s:
        return "<empty>"
    if len(s) <= 8:
        return "***"
    return f"{s[:4]}...{s[-4:]}"


def _redact_string_patterns(text: str) -> str:
    out = text
    for pat in _SECRET_VALUE_PATTERNS:
        out = pat.sub(lambda m: redact_scalar(m.group(0)), out)
    return out


def redact_tree(obj: Any) -> Any:
    """Return a deep copy of a config/values structure with all string secrets redacted."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            if _is_sensitive_key(k_str) and isinstance(v, str) and v:
                out[k] = redact_scalar(v)
            else:
                out[k] = redact_tree(v)
        return out
    if isinstance(obj, list):
        return [redact_tree(item) for item in obj]
    if isinstance(obj, str):
        return _redact_string_patterns(obj)
    return copy.deepcopy(obj)
