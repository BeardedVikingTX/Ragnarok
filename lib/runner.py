"""
Ragnarok — lib/runner.py
Valhalla Security Labs

The subprocess wrapper every stage calls. Responsibilities:

1. Execute external tools with hard timeouts, never hang.
2. Log every invocation to events.jsonl (machine) + ragnarok.log (human),
   with automatic secret redaction honoring config.yaml's logging.redact_secrets
   and logging.redact_patterns.
3. Enforce safety rails (deny_cidrs + enforced run_dir/scope.json policy)
   on any host before a stage touches it.
4. Enforce consecutive-error circuit breaking (thread-safe).
5. Provide a consistent RunResult object and surface redacted stderr tails
   in both events.jsonl and ragnarok.log on failure or timeout.

Design notes:
- One Runner instance per run, shared across all stages.
- Runner is *not* responsible for parsing tool output into JSON — stages do
  that. Runner guarantees "the process ran safely, here's what came back,
  and here's the redacted audit trail."
- Safety rail on deny_cidrs (and enforced scope.json when present) is checked
  in `guard_host()`, which `run()` invokes automatically whenever
  `safe_check=True` and `host != "all"`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import time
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
                self._log_human(
                    "WARN", f"Invalid deny_cidr in config: {cidr!r} — skipped"
                )
        self.max_consecutive_errors = int(safety.get("max_consecutive_errors", 25))
        self._consecutive_errors = 0

        # Lazy-cached scope.json defense-in-depth policy (auto-reloads on mtime change)
        self._scope_path = self.run_dir / "scope.json"
        self._scope_mtime: Optional[float] = None
        self._scope_policy: Optional[dict] = None

        # Run metadata (written once at init so we always know what ran)
        self._write_run_header()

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
            "config_keys": sorted(self.config.keys()),
        }
        with self._lock:
            with self.event_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(header, default=str) + "\n")

    # ------------------------------------------------------------------
    # Safety rail: deny_cidrs + enforced scope.json
    # ------------------------------------------------------------------

    def _load_scope_policy(self) -> Optional[dict]:
        """Lazily load run_dir/scope.json if present and reload if modified."""
        if not self._scope_path.exists():
            return None
        try:
            mtime = self._scope_path.stat().st_mtime
            if self._scope_mtime != mtime:
                self._scope_policy = json.loads(
                    self._scope_path.read_text(encoding="utf-8")
                )
                self._scope_mtime = mtime
            return self._scope_policy
        except (OSError, json.JSONDecodeError):
            return None

    def resolve_host(self, host: str) -> list[str]:
        """Resolve a hostname to IPs. Returns [] on failure. Never raises."""
        try:
            h = _normalize_host_only(host)
            if not h:
                return []

            # If it's already an IP, return as-is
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

        Returns (safe, reason). A host is UNSAFE if:
          1. run_dir/scope.json has enforced=true and the host matches
             out_of_scope_hosts or falls outside in_scope_hosts.
          2. Any of its resolved IPs falls inside a configured deny_cidr.

        A host that doesn't resolve (and passes scope policy) is allowed
        through so the stage can report a clearer DNS/connection error.
        """
        norm_host = _normalize_host_only(host)

        # 1. Defense-in-depth scope.json check (if enforced for this run)
        policy = self._load_scope_policy()
        if policy and policy.get("enforced") is True and norm_host:
            oos = policy.get("out_of_scope_hosts") or []
            if any(_host_matches_rule(norm_host, rule) for rule in oos):
                return False, f"{norm_host} explicitly out-of-scope in scope.json"

            in_scope = policy.get("in_scope_hosts") or []
            if in_scope and not any(_host_matches_rule(norm_host, rule) for rule in in_scope):
                return False, f"{norm_host} not listed in scope.json in_scope_hosts"

        # 2. deny_cidrs check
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
            raise RuntimeError(
                f"Circuit breaker tripped after {count} consecutive errors"
            )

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
    ) -> RunResult:
        """
        Execute a subprocess with timeout, redacted logging, and safety rails.

        Parameters
        ----------
        stage : str
            Stage name ("scope", "httpx", "nmap", ...) for log correlation.
        host : str
            Host this invocation is for, or "all" for stage-wide commands
            (e.g. subfinder expanding a wildcard, httpx reading a file).
        cmd : list[str] | str
            Command. Strings are shlex-split (no shell=True, no injection).
        timeout : int
            Hard timeout in seconds. Process is killed on expiry.
        stdout_path : Path, optional
            If given, stdout is written atomically here in addition to being
            returned. Stages use this for large outputs.
        cwd : Path, optional
            Working directory for the subprocess.
        env : dict, optional
            Extra environment variables merged over os.environ.
        safe_check : bool
            If True (default) and host != "all", run guard_host first.
            A denied host raises no exception — it returns RunResult with
            ok=False and error="denied:<reason>".
        """
        # --- 1. Normalize command ------------------------------------------
        if isinstance(cmd, str):
            argv = shlex.split(cmd)
        else:
            argv = list(cmd)

        # --- 2. Safety rail ------------------------------------------------
        if safe_check and host != "all":
            safe, reason = self.guard_host(host)
            if not safe:
                self.log_event(stage, host, "denied", reason=reason, cmd=argv)
                self._log_human("BLOCK", f"[{stage}] {host} — {reason}")
                return RunResult(
                    ok=False,
                    returncode=-1,
                    stdout="",
                    stderr="",
                    duration=0.0,
                    error=f"denied:{reason}",
                    cmd=argv,
                )

        if not argv:
            self.log_event(stage, host, "error", error="empty command")
            return RunResult(
                ok=False,
                returncode=-1,
                stdout="",
                stderr="",
                duration=0.0,
                error="empty command",
                cmd=[],
            )

        # --- 3. Dry-run short circuit --------------------------------------
        if self.dry_run:
            self.log_event(stage, host, "dry_run", cmd=argv)
            self._log_human(
                "DRY",
                f"[{stage}] {host} — would run: {shlex.join(argv)}",
            )
            return RunResult(
                ok=True,
                returncode=0,
                stdout="",
                stderr="",
                duration=0.0,
                dry_run=True,
                cmd=argv,
            )

        tool_name = argv[0]

        # --- 4. Execute ----------------------------------------------------
        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)

        t0 = self._now()
        timed_out = False
        missing_tool = False
        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd) if cwd else None,
                env=merged_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            returncode = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
        except subprocess.TimeoutExpired as e:
            timed_out = True
            returncode = 124
            stdout = _decode_stream(e.stdout)
            stderr = _decode_stream(e.stderr)
            stderr = (stderr + f"\n[runner] killed after {timeout}s").strip()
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

        duration = round(self._now() - t0, 2)

        # --- 5. Persist stdout atomically if requested ---------------------
        if stdout_path is not None and stdout:
            try:
                _write_text_atomic(Path(stdout_path), stdout)
            except OSError as e:
                stderr = (stderr + f"\n[runner] could not write stdout to {stdout_path}: {e}").strip()

        # --- 6. Build result -----------------------------------------------
        ok = (returncode == 0) and not timed_out and not missing_tool
        result = RunResult(
            ok=ok,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            duration=duration,
            timed_out=timed_out,
            missing_tool=missing_tool,
            error=(
                None
                if ok
                else (
                    "timeout"
                    if timed_out
                    else "missing_tool"
                    if missing_tool
                    else f"exit {returncode}"
                )
            ),
            cmd=argv,
        )

        # --- 7. Log (redacted) ---------------------------------------------
        status = (
            "ok"
            if ok
            else (
                "timeout"
                if timed_out
                else "missing_tool"
                if missing_tool
                else "error"
            )
        )
        stderr_tail = stderr[-500:] if stderr else ""
        self.log_event(
            stage,
            host,
            status,
            cmd=argv,
            returncode=returncode,
            duration=duration,
            stderr_tail=stderr_tail,
            stdout_bytes=len(stdout),
        )
        if not ok:
            tail_preview = _compact_tail(stderr, max_chars=240)
            tail_suffix = f" | stderr: {tail_preview}" if tail_preview else ""
            self._log_human(
                status.upper(),
                f"[{stage}] {host} — {result.error} ({duration}s, rc={returncode}){tail_suffix}",
            )

        # --- 8. Circuit breaker --------------------------------------------
        self._record_outcome(ok)

        return result

    # ------------------------------------------------------------------
    # Convenience: per-host loop helper
    # ------------------------------------------------------------------

    def run_per_host(
        self,
        stage: str,
        hosts: list[str],
        cmd_builder: Callable[[str], list[str] | str],
        timeout: int,
        out_path_builder: Optional[Callable[[str], Optional[Path]]] = None,
        stop_on_error: bool = False,
    ) -> list[tuple[str, RunResult]]:
        """
        Run a per-host command for each host in order, logging each.

        - cmd_builder(host) returns the command for that host.
        - out_path_builder(host) returns where to save stdout (or None).
        - If stop_on_error is True, the first failure aborts the loop.
        - Circuit breaker (max_consecutive_errors) still applies.
        """
        results: list[tuple[str, RunResult]] = []
        for host in hosts:
            try:
                cmd = cmd_builder(host)
                out = out_path_builder(host) if out_path_builder else None
            except Exception as e:  # noqa: BLE001
                self.log_event(stage, host, "error", error=f"builder: {e!r}")
                self._log_human("ERROR", f"[{stage}] {host} — builder failed: {e!r}")
                results.append(
                    (
                        host,
                        RunResult(
                            ok=False,
                            returncode=-1,
                            stdout="",
                            stderr=str(e),
                            duration=0.0,
                            error=f"builder: {e!r}",
                            cmd=[],
                        ),
                    )
                )
                self._record_outcome(False)
                if stop_on_error:
                    break
                continue

            res = self.run(stage, host, cmd, timeout, stdout_path=out)
            results.append((host, res))
            if not res.ok and stop_on_error:
                break
        return results
