# Contributing to Ragnarök ⚔

First off — thank you. Ragnarök is a source-available project and contributions are
genuinely welcome, especially new stage implementations, payload libraries, platform
support, and documentation.

Before you start, please read this whole file, plus [LICENSE.md](LICENSE.md) and
[SECURITY.md](SECURITY.md). By contributing, you agree to the contributor terms in
Section 5 of the LICENSE.

---

## Ground Rules (read first)

- **Authorized use only.** Ragnarök is offensive tooling. Never submit a Contribution
  that was developed or tested against a system you do not own or have written
  authorization to test. Never include real target data, real credentials, or real
  API keys in code, tests, fixtures, issues, or PRs.
- **No secrets in commits.** See [SECURITY.md](SECURITY.md) §3. Secrets live only in
  `~/.config/ragnarok/`, never in the repo.
- **Be excellent to each other.** Harassment, discrimination, or bad-faith behavior
  isn't tolerated. Disagree about code, not about people.

## Development Setup

```bash
git clone https://github.com/BeardedVikingTX/Ragnarok.git
cd Ragnarok

# Use a virtualenv
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# External tooling (Kali / Debian)
sudo apt update
sudo apt install -y subfinder amass dnsx httpx-toolkit nmap ffuf katana nikto nuclei zaproxy seclists
```

- **Python:** 3.10+ (CI targets the latest stable 3.x).
- Verify your environment before coding:
  ```bash
  python3 -c "import rich, pydantic, yaml; print('deps OK')"
  python3 -m pytest -q
  ```

## Branches, Commits & Pull Requests

- Branch from `main`: `feat/<short-topic>`, `fix/<short-topic>`, or `docs/<short-topic>`.
- Keep PRs focused — one logical change per PR.
- **Commit messages:** use a short, imperative summary with an optional type prefix:
  ```
  feat(stage09): add canary-based blind SSRF detection
  fix(runner): retry httpx on transient connection reset
  docs(readme): clarify scope-gating behavior
  ```
- Open a PR against `main` with: what it changes, why, how you tested it, and any new
  config keys or dependencies. Link related issues.
- All PRs must pass CI (tests + lint) and get at least one maintainer review.

## Code Standards

- Match the existing style: typed where practical, Pydantic models for any new artifact
  shape (see `lib/schema.py`), config-driven (no magic numbers — add a key to
  `config.yaml` instead of hardcoding).
- Every external command goes through the central runner (`lib/runner.py`) so it
  inherits logging, safety rails, rate limiting, retries, and provenance. **Do not call
  `subprocess` directly from a stage.**
- Respect the safety rails: honor `safety.deny_cidrs`, the circuit breaker, and the
  destructive-payload filter. Never weaken a safety control to make a feature work.
- Add/extend tests under `tests/` for any new normalization, schema, or parsing logic.

## Adding a New Stage

Stages live in `stages/stageNN_<name>.py` and run in **canonical, dependency-respecting
order**. A new stage should:

1. Declare its dependencies (what prior artifacts it reads) and fail **loudly** if a
   dependency is missing — never silently skip.
2. Read inputs from, and write outputs to, the run directory as **per-host, per-stage
   artifacts** (never one mega-file).
3. Emit an `events.jsonl` record for every command and a `<stage>_result.json` summary.
4. Honor the active program's scope/rules gate — if the program forbids this bug class
   (e.g. XSS out of scope) or forbids automated scanning, the stage must **self-disable**.
5. Carry the configured bug-bounty-platform research header on all HTTP traffic.

## Contributing a Payload Library

**Every test case must include a `verification` block** — success indicators,
confidence weights, and a suggested severity — so the auditing stages can classify
findings automatically. Payloads without verification metadata are noise and will be
rejected.

- Keep payloads **non-destructive** by default. Anything destructive
  (`DROP`, `DELETE`, `EXEC`, `xp_cmdshell`, etc.) must be gated behind
  `allow_destructive` and clearly flagged.
- Map findings to CWE and to HackerOne's Common Reporting Taxonomy (CRT) where possible.
- Cite your source/technique in a comment or metadata field.

## What We'd Love Help With

- New stage implementations and hardening (SSRF, XSS, IDOR, RCE, BFLA, OAuth, APK/mobile).
- Payload library expansions (with verification metadata).
- Smarter retry/self-adjust logic and precision rate limiting.
- Report generator and run-diff engine.
- Platform support (macOS, WSL, non-Kali Debian).
- Documentation and examples.

## Reporting Bugs & Requesting Features

- **Security vulnerabilities in Ragnarök itself:** do **not** file a public issue — see
  [SECURITY.md](SECURITY.md).
- **Regular bugs / features:** open a GitHub issue with clear steps, expected vs actual
  behavior, your OS/Python/tool versions, and (for bugs) a minimal repro that does
  **not** reference a real target.

---

_⚔ Skál — and may your findings be plenty ⚔_
