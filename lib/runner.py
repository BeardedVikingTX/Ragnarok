"""
Ragnarök — lib/runner.py
Valhalla Security Labs

The subprocess wrapper every stage calls. Responsibilities:

1. Execute external tools with hard timeouts, never hang.
2. Retry transient failures (connection reset, 429/too-many-requests, temporary
   DNS, network-unreachable) with exponential backoff + jitter — "try hard
   before giving up" — WITHOUT retrying genuine timeouts by default (a 30-min
   nmap timeout must not become 90 minutes). See `runner.*` in config.yaml.
3. Precision rate limiting: a profile-scaled minimum interval between launches,
   global and optionally per-host, so traffic mimics real human pacing and
   respects a program's rules of engagement.
4. Consistent User-Agent / header plumbing for every stage (static UA or a
   rotating pool), including the active bug-bounty research header.
5. Log every invocation to events.jsonl (machine) + ragnarok.log (human), with
   automatic secret redaction honoring logging.redact_secrets / redact_patterns.
6. Enforce safety rails (deny_cidrs + enforced run_dir/scope.json policy) on any
   host before a stage touches it, plus a thread-safe consecutive-error breaker.
7. Provide a consistent RunResult object and surface redacted stderr tails in
   both logs on failure or timeout.
8. Optional bounded parallelism for per-host loops (opt-in; sequential default).

Design notes:
- One Runner instance per run, shared across all stages (thread-safe).
- Runner is *not* responsible for parsing tool output into JSON — stages do
  that. Runner guarantees "the process ran safely, here's what came back, here's
  the redacted audit trail, and transient hiccups were retried."
- Safety rail on deny_cidrs (and enforced scope.json when present) is checked in
  `guard_host()`, which `run()` invokes automatically whenever `safe_check=True`
  and `host != "all"`. Safety is NEVER retried or rate-bypassed.

Backward compatibility: the public surface (Runner(run_dir, cfg, quiet),
.run(...), .run_per_host(...), .guard_host(), .resolve_host(), .log_event(),
.redact_text/.redact_obj, .reset_circuit_breaker, RunResult) is preserved. New
behavior is additive and defaulted.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional


# -----------------------------------------------------------------------------
# Built-in fallback secret redaction patterns (augmented by config.yaml)
# -----------------------------------------------------------------------------

_DEFAULT_REDACT_PATTERNS = (
    r"sk-ant-[A-Za-z0-9\-_]+",
    r"\b[0-9]{6,}:[A-Za-z0-9_\-]{30,}\b",
    r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s\"']+",
    r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*",
    r"(?i)((?:api[_-]?key|token|password|passwd|secret)\s*[=:]\s*)[^\s\"'&;]+",
)

_SENSITIVE_CONFIG_PATHS = (
    ("ai", "api_key"),
    ("telegram", "bot_token"),
    ("mail", "password"),
)

# Fallback UA if config carries none.
_FALLBACK_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

# Transient-failure signals in a tool's stderr → safe to retry (idempotent recon).
_TRANSIENT_STDERR_RE = re.compile(
    r"(connection reset|connection timed out|temporarily unavailable|"
    r"temporary failure in name resolution|network is unreachable|"
    r"no route to host|connection refused|timed out|"
    r"too many requests|rate.?limit|try again|"
    r"\b(?:429|502|503|504)\b|service unavailable|bad gateway|gateway time-?out)",
    re.IGNORECASE,
)
_RATE_LIMIT_RE = re.compile(r"(too many requests|rate.?limit|\b429\b)", re.IGNORECASE)


# -----------------------------------------------------------------------------
# Result object
# -----------------------------------------------------------------------------

@dataclass
class RunResult:
    """What every Runner.run() returns. Stages check `.ok` and read `.stdout`."""
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    missing_tool: bool = False
    dry_run: bool = False
    error: Optional[str] = None
    cmd: list[str] = field(default_factory=list)
    # --- additive fields (safe for positional construction; appended last) ---
    attempts: int = 1
    rate_limited: bool = False


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------

def _decode_stream(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _compact_tail(text: str, max_chars: int = 300) -> str:
    """Collapse a multi-line stderr tail into a single clean log line."""
    if not text:
        return ""
    tail = text[-max_chars:]
    compact = re.sub(r"\s+", " ", tail).strip()
    return compact


def _normalize_host_only(host: str) -> str:
    """Extract lowercase bare hostname or IP from a URL, host:port, or host."""
    h = (host or "").strip()
    if not h:
        return ""
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in h:
        h = h.rsplit("@", 1)[-1]
    if h.startswith("[") and "]" in h:
        h = h[1 : h.index("]")]
    elif h.count(":") == 1:
        host_part, port_part = h.rsplit(":", 1)
        if port_part.isdigit():
            h = host_part
    if h.startswith("*."):
        h = h[2:]
    return h.strip().lower().rstrip(".")


def _host_matches_rule(candidate: str, rule: str) -> bool:
    r = _normalize_host_only(rule)
    if not candidate or not r:
        return False
    return candidate == r or candidate.endswith("." + r)


def _write_text_atomic(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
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


# -----------------------------------------------------------------------------
# Runner
# -----------------------------------------------------------------------------

class Runner:
    def __init__(self, run_dir: Path, config: dict, quiet: bool = False):
        self.run_dir = Path(run_dir)
        self.config = config or {}
        self.quiet = quiet
        self.run_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()

        # Log sinks & redaction settings
        log_cfg = self.config.get("logging", {}) or {}
        self.event_log = self.run_dir / log_cfg.get("event_log", "events.jsonl")
        self.human_log = self.run_dir / log_cfg.get("human_log", "ragnarok.log")
        self.redact_secrets = bool(log_cfg.get("redact_secrets", True))
        self._redact_regexes: list[re.Pattern] = []
        self._literal_secrets: list[str] = []
        self._compile_redactors(log_cfg)

        # Safety rails
        safety = self.config.get("safety", {}) or {}
        self.dry_run = bool(safety.get("dry_run", False))
        self.deny_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in safety.get("deny_cidrs", []) or []:
            try:
                self.deny_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                self._log_human("WARN", f"Invalid deny_cidr in config: {cidr!r} — skipped")
        self.max_consecutive_errors = int(safety.get("max_consecutive_errors", 25))
        self._consecutive_errors = 0

        # --- Profile (scales rate limits) --------------------------------------
        prof = self.config.get("profile", {}) or {}
        active = str(prof.get("active", "balanced"))
        active_prof = prof.get(active) if isinstance(prof.get(active), dict) else {}
        try:
            self.rate_multiplier = float((active_prof or {}).get("rate_multiplier", 1.0)) or 1.0
        except (TypeError, ValueError):
            self.rate_multiplier = 1.0

        # --- Rate limiting ------------------------------------------------------
        rate = self.config.get("rate", {}) or {}
        try:
            self._global_min_interval = max(0.0, float(rate.get("global_min_interval_seconds", 0.0)))
        except (TypeError, ValueError):
            self._global_min_interval = 0.0
        try:
            self._max_workers = max(1, int(rate.get("global_max_concurrent_hosts", 1)))
        except (TypeError, ValueError):
            self._max_workers = 1
        self._rl_lock = threading.Lock()
        self._last_global = 0.0
        self._last_host: dict[str, float] = {}

        # --- Retry policy -------------------------------------------------------
        rc = self.config.get("runner", {}) or {}
        self._default_retries = max(0, int(rc.get("retries", 2)))
        self._retry_on_timeout = bool(rc.get("retry_on_timeout", False))
        self._retry_base = max(0.0, float(rc.get("retry_backoff_seconds", 2.0)))
        self._retry_max = max(0.0, float(rc.get("retry_backoff_max_seconds", 30.0)))
        self._retry_jitter = max(0.0, float(rc.get("retry_jitter_seconds", 0.5)))

        # --- User-Agent / headers ----------------------------------------------
        http = self.config.get("http", {}) or {}
        headers = http.get("headers", {}) or {}
        self._static_headers = {str(k): str(v) for k, v in headers.items()}
        self._ua_static = str(http.get("user_agent") or headers.get("User-Agent") or _FALLBACK_UA)
        rot = http.get("user_agent_rotation", {}) or {}
        self._ua_rotate = bool(rot.get("enabled", False))
        self._ua_strategy = str(rot.get("strategy", "per_host"))
        self._ua_pool = [str(a) for a in (rot.get("agents") or []) if str(a).strip()]

        # --- Per-host authenticated sessions (lib/session.py) ------------------
        # Researcher-supplied Cookie / Authorization / CSRF headers, keyed by
        # host. Injected into request_headers(host) so EVERY stage inherits the
        # right logged-in session for the host it is touching (never broadcast).
        try:
            from lib.session import SessionStore
            self._session = SessionStore.load(self.config)
        except Exception:  # noqa: BLE001 — auth must never block a run from starting
            from lib.session import SessionStore
            self._session = SessionStore({}, source="load_error")

        # Run metadata (written once at init so we always know what ran)
        self._write_run_header()

        # Announce session status (host NAMES only — never the secret values)
        if self._session.enabled:
            self.log_event("auth", "sessions", "loaded",
                           count=len(self._session.hosts()), hosts=self._session.hosts())
            warn = self._session.perms_warning()
            if warn:
                self.log_event("auth", "sessions", "perms_warning", hint=warn)

    # ------------------------------------------------------------------
    # Secret redaction
    # ------------------------------------------------------------------

    def _compile_redactors(self, log_cfg: dict) -> None:
        if not self.redact_secrets:
            return

        patterns = list(_DEFAULT_REDACT_PATTERNS)
        for p in log_cfg.get("redact_patterns", []) or []:
            if isinstance(p, str) and p.strip() and p not in patterns:
                patterns.append(p)

        for pat in patterns:
            try:
                self._redact_regexes.append(re.compile(pat))
            except re.error:
                self._log_human("WARN", f"Invalid redact_pattern in config: {pat!r} — skipped")

        # Also harvest known literal secrets present in the merged runtime config
        for path in _SENSITIVE_CONFIG_PATHS:
            cur: Any = self.config
            for key in path:
                if isinstance(cur, dict) and key in cur:
                    cur = cur[key]
                else:
                    cur = None
                    break
            if isinstance(cur, str) and len(cur) >= 6 and not cur.startswith("${"):
                if cur not in self._literal_secrets:
                    self._literal_secrets.append(cur)

    def redact_text(self, text: str) -> str:
        """Scrub secrets from a string before writing to logs."""
        if not self.redact_secrets or not text:
            return text
        out = text
        for literal in self._literal_secrets:
            if literal in out:
                out = out.replace(literal, "[REDACTED]")
        for rx in self._redact_regexes:
            if rx.groups >= 1:
                out = rx.sub(r"\1[REDACTED]", out)
            else:
                out = rx.sub("[REDACTED]", out)
        return out

    def redact_obj(self, value: Any) -> Any:
        """Recursively redact strings inside dicts/lists/tuples for JSONL logs."""
        if not self.redact_secrets:
            return value
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, list):
            return [self.redact_obj(v) for v in value]
        if isinstance(value, tuple):
            return [self.redact_obj(v) for v in value]
        if isinstance(value, dict):
            return {k: self.redact_obj(v) for k, v in value.items()}
        return value

    # ------------------------------------------------------------------
    # User-Agent / header plumbing (used by stages when building commands)
    # ------------------------------------------------------------------

    def user_agent(self, host: Optional[str] = None) -> str:
        """Pick a User-Agent. With rotation enabled: 'per_host' is deterministic
        (same host → same UA within a run), 'per_request' is random. Otherwise
        the static http.user_agent is returned."""
        if self._ua_rotate and self._ua_pool:
            if self._ua_strategy == "per_request" or not host:
                return random.choice(self._ua_pool)
            idx = zlib.crc32(host.encode("utf-8", "ignore")) % len(self._ua_pool)
            return self._ua_pool[idx]
        return self._ua_static

    def request_headers(self, host: Optional[str] = None,
                        extra: Optional[dict] = None) -> dict[str, str]:
        """Full header set for an HTTP request to `host`: configured static
        headers (which already include the active BBP research header, injected
        by ragnarok.py) + the chosen User-Agent + any per-call extras."""
        headers = dict(self._static_headers)
        headers["User-Agent"] = self.user_agent(host)
        # Per-host authenticated session (Cookie / Authorization / CSRF). Scoped
        # strictly to `host` — headers_for() returns {} for any other host, so a
        # session is never broadcast across targets. A per-call `extra` still wins.
        sess = self._session.headers_for(host)
        if sess:
            headers.update(sess)
        if extra:
            headers.update({str(k): str(v) for k, v in extra.items()})
        return headers

    def session_headers(self, host: Optional[str] = None) -> dict[str, str]:
        """The authenticated-session headers for `host` only ({} if none). Stages
        that build their own header dict merge this in per host to become
        authenticated: base_headers = {**base_headers, **runner.session_headers(host)}."""
        return self._session.headers_for(host)

    def has_session(self, host: Optional[str] = None) -> bool:
        return self._session.has_session(host)

    @property
    def session(self):
        """The SessionStore (for redaction / preflight helpers)."""
        return self._session

    def header_cli_args(self, host: Optional[str] = None, flag: str = "-H",
                        extra: Optional[dict] = None) -> list[str]:
        """Flatten request_headers() into CLI args, e.g.
        ['-H', 'User-Agent: ...', '-H', 'Accept: ...'] for httpx/ffuf/nuclei."""
        args: list[str] = []
        for k, v in self.request_headers(host, extra).items():
            args += [flag, f"{k}: {v}"]
        return args

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _now(self) -> float:
        return time.time()

    def _iso(self) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())

    def _log_human(self, level: str, msg: str) -> None:
        safe_msg = self.redact_text(msg)
        line = f"[{self._iso()}] {level:5s} {safe_msg}"
        with self._lock:
            with self.human_log.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            if not self.quiet:
                print(line)

    def log_event(self, stage: str, host: str, status: str, **extra: Any) -> None:
        """Append one machine-readable, redacted event to events.jsonl."""
        rec = {
            "ts": self._now(),
            "iso": self._iso(),
            "stage": stage,
            "host": host,
            "status": status,
            **self.redact_obj(extra),
        }
        with self._lock:
            with self.event_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")

    def _write_run_header(self) -> None:
        header = {
            "ts": self._now(),
            "iso": self._iso(),
            "event": "run_start",
            "run_dir": str(self.run_dir),
            "dry_run": self.dry_run,
            "redact_secrets": self.redact_secrets,
            "rate_multiplier": self.rate_multiplier,
            "global_min_interval": self._global_min_interval,
            "default_retries": self._default_retries,
            "ua_rotation": self._ua_rotate,
            "config_keys": sorted(self.config.keys()),
        }
        with self._lock:
            with self.event_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(header, default=str) + "\n")

    # ------------------------------------------------------------------
    # Rate limiting (profile-scaled min interval, global + per-host)
    # ------------------------------------------------------------------

    def _rate_sleep(self, host: str, min_interval: float) -> None:
        """Block until enough time has elapsed since the last launch. Intervals
        are scaled by the active profile's rate_multiplier (stealth → slower,
        aggressive → faster). Serialized so parallel workers still pace out."""
        g = self._global_min_interval / self.rate_multiplier if self._global_min_interval else 0.0
        h = (min_interval / self.rate_multiplier) if (min_interval and host and host != "all") else 0.0
        if g <= 0.0 and h <= 0.0:
            return
        with self._rl_lock:
            now = time.monotonic()
            wait = 0.0
            if g > 0.0:
                wait = max(wait, g - (now - self._last_global))
            if h > 0.0:
                wait = max(wait, h - (now - self._last_host.get(host, 0.0)))
            if wait > 0.0:
                time.sleep(wait)
            stamp = time.monotonic()
            self._last_global = stamp
            if h > 0.0:
                self._last_host[host] = stamp

    # ------------------------------------------------------------------
    # Transient-failure classification (for retry)
    # ------------------------------------------------------------------

    def _classify(self, returncode: int, stderr: str, timed_out: bool,
                  missing_tool: bool) -> tuple[bool, bool]:
        """Return (is_transient, is_rate_limited)."""
        if missing_tool or returncode in (126, 127):
            return False, False            # tool missing / permission → never retry
        rate_limited = bool(stderr and _RATE_LIMIT_RE.search(stderr))
        if timed_out:
            return self._retry_on_timeout, rate_limited
        if stderr and _TRANSIENT_STDERR_RE.search(stderr):
            return True, rate_limited
        return False, rate_limited

    def _backoff(self, attempt: int, rate_limited: bool) -> float:
        base = min(self._retry_max, self._retry_base * (2 ** max(0, attempt - 1)))
        if rate_limited:
            base = min(self._retry_max, base * 2.0)   # back off harder on 429s
        return base + random.uniform(0.0, self._retry_jitter)

    # ------------------------------------------------------------------
    # Safety rail: deny_cidrs + enforced scope.json
    # ------------------------------------------------------------------

    def _load_scope_policy(self) -> Optional[dict]:
        if not self._scope_path_exists():
            return None
        try:
            mtime = self._scope_path.stat().st_mtime
            if self._scope_mtime != mtime:
                self._scope_policy = json.loads(self._scope_path.read_text(encoding="utf-8"))
                self._scope_mtime = mtime
            return self._scope_policy
        except (OSError, json.JSONDecodeError):
            return None

    # scope.json state (kept as attributes; initialized lazily)
    _scope_path = None  # type: ignore[assignment]
    _scope_mtime: Optional[float] = None
    _scope_policy: Optional[dict] = None

    def _scope_path_exists(self) -> bool:
        if self._scope_path is None:
            self._scope_path = self.run_dir / "scope.json"
        return self._scope_path.exists()

    def resolve_host(self, host: str) -> list[str]:
        """Resolve a hostname to IPs. Returns [] on failure. Never raises."""
        try:
            h = _normalize_host_only(host)
            if not h:
                return []
            try:
                ipaddress.ip_address(h)
                return [h]
            except ValueError:
                pass
            infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
            ips: list[str] = []
            for _family, _, _, _, sockaddr in infos:
                ip = sockaddr[0]
                if ip not in ips:
                    ips.append(ip)
            return ips
        except (socket.gaierror, UnicodeError, OSError):
            return []

    def guard_host(self, host: str) -> tuple[bool, str]:
        """
        Check whether a host is safe and in-scope to scan.

        UNSAFE if:
          1. run_dir/scope.json has enforced=true and the host matches
             out_of_scope_hosts or falls outside in_scope_hosts.
          2. Any resolved IP falls inside a configured deny_cidr.
        A host that doesn't resolve (and passes scope policy) is allowed through
        so the stage can report a clearer DNS/connection error.
        """
        norm_host = _normalize_host_only(host)

        policy = self._load_scope_policy()
        if policy and policy.get("enforced") is True and norm_host:
            oos = policy.get("out_of_scope_hosts") or []
            if any(_host_matches_rule(norm_host, rule) for rule in oos):
                return False, f"{norm_host} explicitly out-of-scope in scope.json"
            in_scope = policy.get("in_scope_hosts") or []
            if in_scope and not any(_host_matches_rule(norm_host, rule) for rule in in_scope):
                return False, f"{norm_host} not listed in scope.json in_scope_hosts"

        if not self.deny_networks:
            return True, "ok"

        ips = self.resolve_host(host)
        if not ips:
            return True, "unresolved (allowed through; stage will handle)"

        for ip_str in ips:
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            for net in self.deny_networks:
                if ip in net:
                    return False, f"{ip_str} in denied {net}"

        return True, "ok"

    # ------------------------------------------------------------------
    # Consecutive-error circuit breaker
    # ------------------------------------------------------------------

    def _record_outcome(self, ok: bool) -> None:
        with self._lock:
            if ok:
                self._consecutive_errors = 0
                return
            self._consecutive_errors += 1
            count = self._consecutive_errors

        if count >= self.max_consecutive_errors:
            self._log_human(
                "ERROR",
                f"Circuit breaker: {count} consecutive errors. "
                f"Aborting further calls in this Runner.",
            )
            raise RuntimeError(f"Circuit breaker tripped after {count} consecutive errors")

    def reset_circuit_breaker(self) -> None:
        with self._lock:
            self._consecutive_errors = 0

    # ------------------------------------------------------------------
    # The main entry point
    # ------------------------------------------------------------------

    def run(
        self,
        stage: str,
        host: str,
        cmd: list[str] | str,
        timeout: int,
        stdout_path: Optional[Path] = None,
        cwd: Optional[Path] = None,
        env: Optional[dict] = None,
        safe_check: bool = True,
        retries: Optional[int] = None,
        min_interval: float = 0.0,
    ) -> RunResult:
        """
        Execute a subprocess with timeout, retry, rate limiting, redacted
        logging, and safety rails.

        New (all optional, defaulted — existing call sites are unchanged):
          retries : override the configured transient-retry count for this call.
          min_interval : per-host minimum seconds between launches (profile-scaled)
                         for pacing a chatty per-host loop.
        """
        # --- 1. Normalize command ------------------------------------------
        argv = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)

        # --- 2. Safety rail (never retried / never rate-bypassed) ----------
        if safe_check and host != "all":
            safe, reason = self.guard_host(host)
            if not safe:
                self.log_event(stage, host, "denied", reason=reason, cmd=argv)
                self._log_human("BLOCK", f"[{stage}] {host} — {reason}")
                return RunResult(ok=False, returncode=-1, stdout="", stderr="",
                                 duration=0.0, error=f"denied:{reason}", cmd=argv)

        if not argv:
            self.log_event(stage, host, "error", error="empty command")
            return RunResult(ok=False, returncode=-1, stdout="", stderr="",
                             duration=0.0, error="empty command", cmd=[])

        # --- 3. Dry-run short circuit --------------------------------------
        if self.dry_run:
            self.log_event(stage, host, "dry_run", cmd=argv)
            self._log_human("DRY", f"[{stage}] {host} — would run: {shlex.join(argv)}")
            return RunResult(ok=True, returncode=0, stdout="", stderr="",
                             duration=0.0, dry_run=True, cmd=argv)

        tool_name = argv[0]
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)

        max_attempts = 1 + (self._default_retries if retries is None else max(0, int(retries)))

        attempt = 0
        stdout = stderr = ""
        returncode = 1
        timed_out = missing_tool = False
        rate_limited = False
        loop_start = self._now()

        while True:
            attempt += 1
            self._rate_sleep(host, min_interval)
            t0 = self._now()
            timed_out = missing_tool = False
            try:
                proc = subprocess.run(
                    argv, cwd=str(cwd) if cwd else None, env=merged_env,
                    capture_output=True, text=True, timeout=timeout,
                )
                returncode = proc.returncode
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
            except subprocess.TimeoutExpired as e:
                timed_out = True
                returncode = 124
                stdout = _decode_stream(e.stdout)
                stderr = (_decode_stream(e.stderr) + f"\n[runner] killed after {timeout}s").strip()
            except FileNotFoundError:
                missing_tool = True
                returncode = 127
                stdout = ""
                stderr = f"tool not found: {tool_name}"
            except PermissionError as e:
                returncode = 126
                stdout = ""
                stderr = f"permission denied: {e}"
            except Exception as e:  # noqa: BLE001 — log and return, never crash a stage
                returncode = 1
                stdout = ""
                stderr = f"unexpected error: {e!r}"

            ok = (returncode == 0) and not timed_out and not missing_tool
            transient, rl = self._classify(returncode, stderr, timed_out, missing_tool)
            rate_limited = rate_limited or rl

            if ok or not transient or attempt >= max_attempts:
                break

            wait = self._backoff(attempt, rl)
            self.log_event(stage, host, "retry", attempt=attempt, max_attempts=max_attempts,
                           returncode=returncode, rate_limited=rl, backoff=round(wait, 2),
                           stderr_tail=_compact_tail(stderr, 160))
            self._log_human("RETRY",
                            f"[{stage}] {host} — transient failure (rc={returncode}), "
                            f"attempt {attempt}/{max_attempts}, retrying in {wait:.1f}s")
            time.sleep(wait)

        duration = round(self._now() - loop_start, 2)

        # --- Persist stdout atomically if requested (final attempt) --------
        if stdout_path is not None and stdout:
            try:
                _write_text_atomic(Path(stdout_path), stdout)
            except OSError as e:
                stderr = (stderr + f"\n[runner] could not write stdout to {stdout_path}: {e}").strip()

        ok = (returncode == 0) and not timed_out and not missing_tool
        result = RunResult(
            ok=ok, returncode=returncode, stdout=stdout, stderr=stderr, duration=duration,
            timed_out=timed_out, missing_tool=missing_tool,
            error=(None if ok else ("timeout" if timed_out else "missing_tool"
                   if missing_tool else f"exit {returncode}")),
            cmd=argv, attempts=attempt, rate_limited=rate_limited,
        )

        status = ("ok" if ok else ("timeout" if timed_out else "missing_tool"
                  if missing_tool else "error"))
        self.log_event(stage, host, status, cmd=argv, returncode=returncode,
                       duration=duration, attempts=attempt, rate_limited=rate_limited,
                       stderr_tail=stderr[-500:] if stderr else "", stdout_bytes=len(stdout))
        if not ok:
            tail_preview = _compact_tail(stderr, max_chars=240)
            tail_suffix = f" | stderr: {tail_preview}" if tail_preview else ""
            self._log_human(status.upper(),
                            f"[{stage}] {host} — {result.error} ({duration}s, rc={returncode}, "
                            f"attempts={attempt}){tail_suffix}")

        self._record_outcome(ok)
        return result

    # ------------------------------------------------------------------
    # Convenience: per-host loop helper (sequential default; opt-in parallel)
    # ------------------------------------------------------------------

    def run_per_host(
        self,
        stage: str,
        hosts: list[str],
        cmd_builder: Callable[[str], list[str] | str],
        timeout: int,
        out_path_builder: Optional[Callable[[str], Optional[Path]]] = None,
        stop_on_error: bool = False,
        *,
        retries: Optional[int] = None,
        min_interval: float = 0.0,
        parallel: bool = False,
        max_workers: Optional[int] = None,
    ) -> list[tuple[str, RunResult]]:
        """
        Run a per-host command for each host, logging each. Results are returned
        in input order regardless of execution order.

        parallel=True fans out across a bounded ThreadPool (max_workers, default
        config rate.global_max_concurrent_hosts). The rate limiter still paces
        launches, and stop_on_error is ignored in parallel mode (all submitted
        hosts complete). Sequential mode is unchanged from before.
        """
        def _build(host: str):
            """Return (cmd, out) or raise."""
            cmd = cmd_builder(host)
            out = out_path_builder(host) if out_path_builder else None
            return cmd, out

        def _builder_error(host: str, e: Exception) -> RunResult:
            self.log_event(stage, host, "error", error=f"builder: {e!r}")
            self._log_human("ERROR", f"[{stage}] {host} — builder failed: {e!r}")
            self._record_outcome(False)
            return RunResult(ok=False, returncode=-1, stdout="", stderr=str(e),
                             duration=0.0, error=f"builder: {e!r}", cmd=[])

        workers = max_workers or self._max_workers
        if parallel and workers > 1 and len(hosts) > 1:
            results_map: dict[str, RunResult] = {}
            with ThreadPoolExecutor(max_workers=workers) as ex:
                fut_to_host = {}
                for host in hosts:
                    try:
                        cmd, out = _build(host)
                    except Exception as e:  # noqa: BLE001
                        results_map[host] = _builder_error(host, e)
                        continue
                    fut = ex.submit(self.run, stage, host, cmd, timeout, out,
                                    retries=retries, min_interval=min_interval)
                    fut_to_host[fut] = host
                for fut in as_completed(fut_to_host):
                    host = fut_to_host[fut]
                    try:
                        results_map[host] = fut.result()
                    except Exception as e:  # noqa: BLE001 — e.g. circuit breaker tripped
                        self._log_human("ERROR", f"[{stage}] {host} — aborted: {e!r}")
                        results_map[host] = RunResult(ok=False, returncode=-1, stdout="",
                                                      stderr=str(e), duration=0.0,
                                                      error=repr(e), cmd=[])
            return [(h, results_map[h]) for h in hosts if h in results_map]

        # --- Sequential (default) ---
        results: list[tuple[str, RunResult]] = []
        for host in hosts:
            try:
                cmd, out = _build(host)
            except Exception as e:  # noqa: BLE001
                results.append((host, _builder_error(host, e)))
                if stop_on_error:
                    break
                continue
            res = self.run(stage, host, cmd, timeout, stdout_path=out,
                           retries=retries, min_interval=min_interval)
            results.append((host, res))
            if not res.ok and stop_on_error:
                break
        return results
