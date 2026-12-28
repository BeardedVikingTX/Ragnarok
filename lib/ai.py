"""
Ragnarök — lib/ai.py
Valhalla Security Labs

Optional AI (Claude) recon-triage helper + local "intel memory bank".

WHY THIS SHAPE — the Anthropic API is STATELESS. A model call retains nothing
between calls; telling it to "remember this for later" does nothing. So:

  1. Stages hand us a COMPACT, pre-distilled facts dict for one asset+tool
     (open ports, services, OS guess, WAF, tech, IPs, geo, status codes) —
     never raw nmap XML / httpx JSON (token-expensive and noisy).
  2. We ask Claude for a STRUCTURED JSON assessment (no prose).
  3. We persist that assessment to runs/<run>/intel/<asset>.json — THAT file is
     the "memory bank". Later assets/stages load prior intel and pass it back in
     as context. The continuity is ours to manage, not the model's.

Everything here is best-effort and fail-open: if AI is disabled, no key is set,
the ledger balance is exhausted, the per-run call budget is hit, the `anthropic`
package is missing, or the call errors — analyze_asset() returns None and the
pipeline proceeds exactly as if AI were off. It NEVER raises into a stage.

Scope discipline: this helper summarizes and prioritizes AUTHORIZED, in-scope
recon. It does not generate exploits or payloads — it triages what the scanners
already found so a human can act faster.

Public API:
    is_enabled(cfg) -> bool
    analyze_asset(cfg, runner, *, program_name, stage, tool, asset, facts,
                  run_dir, prior=None) -> Optional[dict]
    load_prior_intel(run_dir, asset) -> dict
    intel_path(run_dir, asset) -> Path
    build_messages(...) -> (system, user)       # exposed for inspection/testing
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from lib import ledger


# -----------------------------------------------------------------------------
# The assessment schema we ask Claude to return (JSON only).
# -----------------------------------------------------------------------------

_SCHEMA_KEYS = (
    "one_line",              # <=120 char human summary of this asset
    "os_guess",              # best guess at server OS, or "unknown"
    "waf_or_firewall",       # detected WAF/firewall/CDN, or "none observed"
    "services",              # list[str] notable services (e.g. "nginx 1.25", "OpenSSH 9.6")
    "open_ports",            # list[int]
    "tech",                  # list[str] web tech/frameworks
    "ip_geo",                # short str: country / ASN / org, or "unknown"
    "notable",               # list[str] anything interesting a hunter should see
    "attack_surface",        # list[str] exposed entry points worth auditing (authorized)
    "recommended_next_tests",# list[str] which later Ragnarök stages/checks look worthwhile
    "confidence",            # float 0..1 — how grounded the above is in the facts given
)

_SYSTEM_PROMPT = (
    "You are a senior reconnaissance analyst embedded in Ragnarök, an AUTHORIZED, "
    "in-scope automated bug-bounty assessment tool. You are given distilled recon "
    "facts for a single in-scope asset produced by one tool. Your job is triage: "
    "summarize what the asset is and where the interesting, in-scope attack surface "
    "lies so a human hunter can prioritize.\n\n"
    "Rules:\n"
    "- Respond with a SINGLE JSON object and nothing else. No markdown, no prose.\n"
    "- Ground every statement strictly in the facts provided. Do NOT invent ports, "
    "services, versions, or vulnerabilities that aren't in the input. Unknown → say so.\n"
    "- Do NOT produce exploits, payloads, or step-by-step attack instructions. Triage "
    "and prioritization only.\n"
    "- Keep lists terse and machine-usable.\n"
    f"- Use exactly these keys: {', '.join(_SCHEMA_KEYS)}."
)


# -----------------------------------------------------------------------------
# Enablement
# -----------------------------------------------------------------------------

def is_enabled(cfg: Optional[dict]) -> bool:
    """True only if AI is on, a key is resolvable, and the ledger isn't disabled."""
    ai = (cfg or {}).get("ai", {}) or {}
    mode = str(ai.get("enabled", "auto")).strip().lower()
    if mode == "false":
        return False
    api_key = ai.get("api_key") or os.environ.get(ai.get("api_key_env", "ANTHROPIC_API_KEY"))
    if not api_key:
        return False
    try:
        if ledger.tier(cfg) == "disabled":
            return False
    except Exception:  # noqa: BLE001 — ledger issues must never break the pipeline
        return False
    return True


# -----------------------------------------------------------------------------
# Intel "memory bank" persistence
# -----------------------------------------------------------------------------

def _safe_token(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._") or "unknown"


def intel_path(run_dir: Path | str, asset: str) -> Path:
    return Path(run_dir) / "intel" / f"{_safe_token(asset)}.json"


def _feed_path(run_dir: Path | str) -> Path:
    return Path(run_dir) / "intel" / "_feed.jsonl"


def _calls_path(run_dir: Path | str) -> Path:
    return Path(run_dir) / "intel" / "_calls.json"


def load_prior_intel(run_dir: Path | str, asset: str) -> dict:
    """Load the accumulated intel (memory bank) for one asset, or {}."""
    p = intel_path(run_dir, asset)
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _save_intel(run_dir: Path | str, *, program_name: str, asset: str,
                stage: str, tool: str, assessment: dict) -> None:
    data = load_prior_intel(run_dir, asset)
    data.setdefault("asset", asset)
    data.setdefault("program", program_name)
    data.setdefault("stages", {})
    data["stages"].setdefault(stage, {})[tool] = assessment
    data["updated_iso"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    _write_json_atomic(intel_path(run_dir, asset), data)

    # Append a one-line chronological feed entry (the running "memory bank" log).
    feed = _feed_path(run_dir)
    feed.parent.mkdir(parents=True, exist_ok=True)
    with feed.open("a", encoding="utf-8") as f:
        f.write(json.dumps({
            "ts": time.time(),
            "asset": asset,
            "stage": stage,
            "tool": tool,
            "one_line": assessment.get("one_line", ""),
            "confidence": assessment.get("confidence"),
        }, default=str) + "\n")


# -----------------------------------------------------------------------------
# Per-run call budget (honors ai.max_calls_per_run)
# -----------------------------------------------------------------------------

def _budget_remaining(cfg: dict, run_dir: Path | str) -> int:
    cap = int(((cfg or {}).get("ai", {}) or {}).get("max_calls_per_run", 200))
    p = _calls_path(run_dir)
    used = 0
    if p.exists():
        try:
            used = int(json.loads(p.read_text(encoding="utf-8")).get("count", 0))
        except (OSError, json.JSONDecodeError, ValueError):
            used = 0
    return max(0, cap - used)


def _bump_calls(run_dir: Path | str) -> None:
    p = _calls_path(run_dir)
    used = 0
    if p.exists():
        try:
            used = int(json.loads(p.read_text(encoding="utf-8")).get("count", 0))
        except (OSError, json.JSONDecodeError, ValueError):
            used = 0
    _write_json_atomic(p, {"count": used + 1, "updated_iso": time.strftime("%Y-%m-%dT%H:%M:%S")})


# -----------------------------------------------------------------------------
# Prompt building + compaction
# -----------------------------------------------------------------------------

def _compact(facts: Any, max_chars: int = 6000) -> str:
    """Serialize distilled facts compactly and hard-cap the size so a single
    noisy asset can't blow the token budget."""
    try:
        s = json.dumps(facts, separators=(",", ":"), default=str, sort_keys=True)
    except (TypeError, ValueError):
        s = str(facts)
    if len(s) > max_chars:
        s = s[:max_chars] + f"...[truncated {len(s) - max_chars} chars]"
    return s


def build_messages(*, program_name: str, stage: str, tool: str, asset: str,
                   facts: Any, prior: Optional[dict] = None) -> tuple[str, str]:
    """Return (system_prompt, user_prompt). Exposed for inspection/testing."""
    parts = [
        f"Program: {program_name}",
        f"Stage: {stage}   Tool: {tool}   Asset: {asset}",
        "",
        "Distilled recon facts (authoritative — base your JSON only on these):",
        _compact(facts),
    ]
    if prior and prior.get("stages"):
        parts += [
            "",
            "Prior intel already gathered for this asset (for continuity — do not repeat, "
            "refine):",
            _compact({k: v for k, v in prior.get("stages", {}).items()}, max_chars=2500),
        ]
    parts += [
        "",
        f"Return ONLY the JSON object with keys: {', '.join(_SCHEMA_KEYS)}.",
    ]
    return _SYSTEM_PROMPT, "\n".join(parts)


def _parse_json_response(text: str) -> dict:
    """Extract the JSON object from the model's reply; fall back to {notes:text}."""
    if not text:
        return {}
    t = text.strip()
    # Strip ``` fences if the model added them despite instructions.
    if t.startswith("```"):
        t = re.sub(r"^```[a-zA-Z]*\n?", "", t).rsplit("```", 1)[0].strip()
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    # Last resort: grab the first {...} span.
    m = re.search(r"\{.*\}", t, re.DOTALL)
    if m:
        try:
            obj = json.loads(m.group(0))
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return {"one_line": t[:200], "notes": "model did not return valid JSON", "confidence": 0.0}


# -----------------------------------------------------------------------------
# The actual Anthropic call (isolated so everything around it is testable)
# -----------------------------------------------------------------------------

def _call_anthropic(cfg: dict, system: str, user: str, *,
                    model: Optional[str] = None,
                    max_tokens: Optional[int] = None) -> tuple[Optional[str], int, int]:
    """Return (text, input_tokens, output_tokens). (None, 0, 0) on any failure.
    Isolated + import-guarded so the module loads without `anthropic` and tests
    can monkeypatch this one function. `model`/`max_tokens` override the config
    defaults (used by triage_asset to force a cheap model + tiny output)."""
    ai = (cfg or {}).get("ai", {}) or {}
    api_key = ai.get("api_key") or os.environ.get(ai.get("api_key_env", "ANTHROPIC_API_KEY"))
    if not api_key:
        return None, 0, 0
    try:
        import anthropic  # noqa: local import — optional dependency
    except ImportError:
        return None, 0, 0

    model = model or ai.get("model", "claude-sonnet-5-6")
    max_tokens = int(max_tokens or ai.get("max_tokens_per_call", 1024))
    timeout = float(ai.get("request_timeout_seconds", 60))
    attempts = max(1, int(ai.get("retry_attempts", 2)) + 1)

    last_err: Optional[Exception] = None
    for _ in range(attempts):
        try:
            client = anthropic.Anthropic(api_key=api_key, timeout=timeout)
            resp = client.messages.create(
                model=model,
                max_tokens=max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            text = "".join(
                getattr(block, "text", "") for block in (resp.content or [])
            )
            usage = getattr(resp, "usage", None)
            in_tok = getattr(usage, "input_tokens", 0) if usage else 0
            out_tok = getattr(usage, "output_tokens", 0) if usage else 0
            return text, int(in_tok or 0), int(out_tok or 0)
        except Exception as e:  # noqa: BLE001 — surfaced as a clean no-op to the stage
            last_err = e
            time.sleep(1.0)
    if last_err is not None:
        # Non-fatal: caller treats None as "AI unavailable this call".
        pass
    return None, 0, 0


# -----------------------------------------------------------------------------
# Public entry point
# -----------------------------------------------------------------------------

def analyze_asset(
    cfg: dict,
    runner: Any,
    *,
    program_name: str,
    stage: str,
    tool: str,
    asset: str,
    facts: Any,
    run_dir: Path | str,
    prior: Optional[dict] = None,
    model: Optional[str] = None,
    max_tokens: Optional[int] = None,
    in_rate: Optional[float] = None,
    out_rate: Optional[float] = None,
) -> Optional[dict]:
    """
    Triage one asset's distilled recon facts with Claude and persist the result
    to the run's intel memory bank. Returns the parsed assessment dict, or None
    if AI is unavailable/over-budget/failed (the pipeline proceeds regardless).

    model/max_tokens/in_rate/out_rate override the config defaults for this one
    call — triage_asset() uses them to force the cheap model + small output.
    """
    if not is_enabled(cfg):
        return None

    run_dir = Path(run_dir)
    if _budget_remaining(cfg, run_dir) <= 0:
        if runner is not None:
            runner.log_event(stage, asset, "ai_skip", reason="max_calls_per_run reached")
        return None

    # Pre-flight cost estimate vs ledger, so we don't start a call we can't afford.
    ai = (cfg or {}).get("ai", {}) or {}
    pricing = ai.get("pricing", {}) or {}
    system, user = build_messages(
        program_name=program_name, stage=stage, tool=tool, asset=asset,
        facts=facts, prior=prior if prior is not None else load_prior_intel(run_dir, asset),
    )
    rate_in = float(in_rate if in_rate is not None else pricing.get("input_per_mtok", 2.00))
    rate_out = float(out_rate if out_rate is not None else pricing.get("output_per_mtok", 10.00))
    est_in = (len(system) + len(user)) // 4
    est_out = int(max_tokens or ai.get("max_tokens_per_call", 1024))
    est_cost = ledger.calculate_cost(est_in, est_out, rate_in, rate_out)
    try:
        if not ledger.can_afford(cfg, est_cost):
            if runner is not None:
                runner.log_event(stage, asset, "ai_skip", reason="insufficient ledger balance",
                                 est_cost=est_cost)
            return None
    except Exception:  # noqa: BLE001
        return None

    text, in_tok, out_tok = _call_anthropic(cfg, system, user, model=model, max_tokens=max_tokens)
    if text is None:
        if runner is not None:
            runner.log_event(stage, asset, "ai_skip", reason="call unavailable/failed")
        return None

    # Record real spend + budget tick.
    try:
        cost = ledger.record_spend(
            cfg, in_tok, out_tok, rate_in, rate_out,
            model=(model or ai.get("model")), stage=stage, note=f"{tool}:{asset}",
        )
    except Exception:  # noqa: BLE001
        cost = 0.0
    _bump_calls(run_dir)

    assessment = _parse_json_response(text)
    assessment["_meta"] = {
        "tool": tool,
        "stage": stage,
        "model": ai.get("model"),
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "cost_usd": cost,
        "analyzed_iso": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    _save_intel(run_dir, program_name=program_name, asset=asset,
                stage=stage, tool=tool, assessment=assessment)

    if runner is not None:
        runner.log_event(stage, asset, "ai_analyzed", tool=tool,
                         input_tokens=in_tok, output_tokens=out_tok, cost_usd=cost,
                         confidence=assessment.get("confidence"))
    return assessment


# -----------------------------------------------------------------------------
# Cheap per-tool triage — the low-cost path stages call after each tool.
# -----------------------------------------------------------------------------

def triage_enabled(cfg: Optional[dict]) -> bool:
    """True if AI is on AND per-tool triage isn't explicitly disabled."""
    if not is_enabled(cfg):
        return False
    tri = ((cfg or {}).get("ai", {}) or {}).get("triage", {}) or {}
    return str(tri.get("enabled", True)).strip().lower() != "false"


def triage_asset(
    cfg: dict,
    runner: Any,
    *,
    program_name: str,
    stage: str,
    tool: str,
    asset: str,
    facts: Any,
    run_dir: Path | str,
    prior: Optional[dict] = None,
) -> Optional[dict]:
    """
    The low-cost per-tool entry point. Forces the configured cheap triage model
    and a small output cap (ai.triage.*), so chatty per-tool analysis stays
    affordable on a thin ledger. No-ops exactly like analyze_asset when off.
    """
    if not triage_enabled(cfg):
        return None
    ai = (cfg or {}).get("ai", {}) or {}
    tri = ai.get("triage", {}) or {}
    pricing = ai.get("pricing", {}) or {}
    return analyze_asset(
        cfg, runner,
        program_name=program_name, stage=stage, tool=tool, asset=asset,
        facts=facts, run_dir=run_dir, prior=prior,
        model=tri.get("model") or ai.get("model"),
        max_tokens=int(tri.get("max_tokens", 400)),
        # Pricing override is optional; default to the global (conservative) rates
        # so a thin ledger drains no slower than reality.
        in_rate=tri.get("input_per_mtok", pricing.get("input_per_mtok")),
        out_rate=tri.get("output_per_mtok", pricing.get("output_per_mtok")),
    )
