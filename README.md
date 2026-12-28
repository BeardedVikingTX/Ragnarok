<div align="center">

<img src="images/ragnarok_banner1.png" alt="Ragnarök — Valhalla Security Labs" width="100%" />

# ⚔ Ragnarök

**Automated Bug Bounty Pipeline & Reconnaissance Orchestrator**

*Forged in Kali Linux by [Valhalla Security Labs](https://valhallasecuritylabs.com)*

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=linux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/License-Source--Available-E8B339?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](LICENSE.md)
[![Status](https://img.shields.io/badge/Status-Active%20Development-3DDC84?style=for-the-badge&logo=statuspage&logoColor=white)](#-roadmap)

[![GitHub](https://img.shields.io/badge/GitHub-BeardedVikingTX-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/BeardedVikingTX)
[![Web](https://img.shields.io/badge/Web-valhallasecuritylabs.com-FF3B5C?style=for-the-badge&logo=googlechrome&logoColor=white)](https://valhallasecuritylabs.com)

*"Skál — and may your findings be plenty"*

</div>

---

> ### ⚠️ AUTHORIZATION REQUIRED — READ THIS FIRST
> Ragnarök performs **active scanning** — real HTTP requests, port scans, and payload
> injection. **Only run it against systems you own or have explicit, current, written
> authorization to test.** Many bug bounty programs restrict or outright forbid
> automated scanning, LLM/AI assistance, or testing of checkout/payment flows — Ragnarök
> ships scope-gating to help you honor those rules, but the final responsibility is
> **yours**. Unauthorized testing is illegal in nearly every jurisdiction. See
> [Authorization & Legal](#️-authorization--legal) and [LICENSE.md](LICENSE.md).

---

## 📖 What is Ragnarök?

**Ragnarök** is an end-to-end automated bug bounty pipeline for Kali Linux. It
orchestrates the entire **reconnaissance → discovery → vulnerability auditing →
reporting** workflow into a single command, with policy/scope gating, per-stage
artifacts, full provenance, precision rate limiting, resilient retry logic, live HUD
telemetry, Telegram alerts, optional AI assistance, and a Viking-themed terminal
experience that makes long recon sessions feel like less of a slog.

There are two ways to launch — pick whichever fits:

```bash
# A) Ad-hoc: point it at a plain list of targets
python3 ragnarok.py --domains ~/Desktop/HackerOne/YourProgram/domains.txt

# B) Program library: parse a policy once, then run it by name forever after
python3 ragnarok.py --scope ~/Desktop/HackerOne/YourProgram/scope.md   # parse + save (then review)
python3 ragnarok.py --program YourProgram                              # run by name
```

Either way, one command runs the pipeline in canonical order — from subdomain
enumeration through multi-class vulnerability auditing — and drops structured JSON
artifacts into a timestamped run directory, with full "how / where / what / results"
reproduction detail for every confirmed finding.

---

## 🧭 How It Flows (and what's saved where)

```
            ┌─────────────────────────── you ───────────────────────────┐
            │                                                            │
   --scope policy.md                                              --domains list.txt
            │                                                            │
            ▼                                                            │
  parse policy  ─►  runs/<program>/program.json   (reviewable scope: in/out of scope,
            │                                       rewards, automated_tools_allowed)
            │        runs/<program>/domains.txt    (targets derived from the scope)
            │                                                            │
   [ human review:  set "human_reviewed": true ]                        │
            │                                                            │
   --program <name> ───────────────┬────────────────────────────────────┘
                                    ▼
                    runs/<program>/<YYYYMMDD_HHMMSS>/   ← one run, timestamped
                    runs/<program>/latest ─► newest run (symlink)
                                    │
     scope.json  (enforced snapshot)│   domains.json (normalized + policy-filtered)
                                    ▼
      scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli → ssrf → xss → idor → rce
                                    │
                     per-stage, per-host JSON artifacts + events.jsonl + ragnarok.log
                                    │
                     Telegram dispatch after each stage (if configured)
```

- **`--scope <policy.md>`** parses the policy and **saves a reusable profile** under
  `runs/<program_slug>/` (`program.json` + `domains.txt`), then **stops for review**. It
  never scans.
- **`--program <name>`** loads that profile, **refuses to run until you've set
  `"human_reviewed": true`** (and confirmed `automated_tools_allowed`), then creates a
  fresh timestamped run and executes.
- **`--domains <file>`** skips the library and runs directly against a target list (the
  run dir is still created under a slug derived from the file/folder).

Secrets (API keys/tokens) never live in the repo or a run dir — they're in a hardened,
`chmod 600` vault under `~/.config/ragnarok/`. See [Secrets](#-secrets-integrations--runtime-state).

---

## ⚡ The Pipeline

<div align="center">
<img src="images/ragnarok_pipeline_flow.png" alt="Ragnarök — Pipeline Flow Chart" width="100%" />
</div>

Ragnarök executes stages in **canonical order — always.** `--services` reorders
nothing; type stages backwards, out of order, or partial, and the pipeline still runs
them in correct, dependency-respecting order, failing **loudly** on any missing
dependency rather than silently skipping.

```
(android)  scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli → ssrf → xss → idor → rce   [ + bizlogic · bfla · oauth ]
```

- **`--services all` (default)** runs `scope → … → rce` (stages 01–12).
- **`android` (00)** is standalone — it only runs when you pass `--apk <file>` or name it in `--services`.
- **`bizlogic` · `bfla` · `oauth` (13–15)** are **experimental, opt-in only** (`--services bizlogic,bfla,oauth`); they self-skip cleanly until implemented.

| # | Stage | Tool(s) | What it does |
| --- | --- | --- | --- |
| 00 | **Mobile / APK Audit** *(opt-in)* | `MobSF` | Static APK analysis: secrets, endpoints, manifest, exported components. |
| 01 | **Scope Expansion** | `subfinder`, `amass`, `dnsx` | Expands wildcards into a full host list; recursive subdomain discovery; suspect-host flagging. |
| 02 | **Live Host Discovery** | `httpx-toolkit` | Probes hosts; tech/TLS/favicon/CDN/CNAME fingerprinting + IP inventory. Safety rail blocks private-CIDR resolution. |
| 03 | **Port & Service Scan** | `nmap` + `nmap2json` | Two-tier model (top-1000 → full `-p-`). Cached by IP. |
| 04 | **URL Inventory** | `ffuf` + `katana` | Two-pass fuzzing + crawl; harvests JS sources and query parameters. |
| 05 | **Web Misconfig Scan** | `nikto` | Per-host misconfiguration / sensitive-file findings, time-bounded. |
| 06 | **Template Scan** | `nuclei` | Template-driven scanning, severity-filtered, dos/fuzz excluded. |
| 07 | **Active Scan** | `OWASP ZAP` | Automation Framework plan per host: context, spider, Ajax spider, active scan. |
| 08 | **SQL Injection Audit** | built-in | Baseline → inject → analyze → verify against ~80 error-signature patterns → CWE/CRT/severity classify. |
| 09 | **SSRF Audit** | built-in | Canary/callback (OOB) + in-band reflection detection. |
| 10 | **XSS Audit** | built-in | Reflected / stored / DOM, context-aware. *(Self-disables when the program marks XSS out of scope.)* |
| 11 | **IDOR Audit** | built-in | Access-control differential testing with paired sessions and object-ID enumeration. |
| 12 | **RCE Audit** | built-in | Command / template / expression-language injection. |
| 13 | **Business Logic** *(experimental)* | built-in | Configurable scenario runner. |
| 14 | **BFLA** *(experimental)* | built-in | Broken Function Level Authorization — endpoint auth matrix. |
| 15 | **OAuth Misconfig** *(experimental)* | built-in | Flow auditing, redirect-URI validation, token-leakage checks. |

> **Maturity:** Stages 01–08 are the mature core. Stages 00 and 09–12 are implemented
> and under **active hardening**; 13–15 are scaffolding that self-skips. See the [Roadmap](#️-roadmap).

---

## 🔥 Why Ragnarök is Different

**🛡️ Scope & policy gating.** Point `--scope` at a program's policy and Ragnarök parses
it into a structured rules gate: in-scope / out-of-scope assets (with per-asset
carve-outs like *"no automated scanning on checkout/payment"*), reward tiers, required
research headers, and — critically — **whether automated scanning is even permitted.**
If the policy forbids automation, the gate raises and **no stage runs.** A freshly
parsed profile is always `human_reviewed: false` until you confirm it by hand — there is
deliberately no CLI flag to skip that.

**🧭 Canonical ordering, zero ambiguity.** Any order in, correct order out. Missing
dependency → loud error, never a silent skip.

**🔁 Resilient by design.** The shared runner retries **transient** failures (connection
resets, `429`/too-many-requests, temporary DNS, `502/503/504`) with exponential backoff
+ jitter, and backs off harder on rate-limits. Hard **timeouts are not retried by
default** (so a long nmap/zap timeout never silently triples your run). A consecutive-
error circuit breaker aborts a runaway stage.

**💥 Precision rate limiting.** Tool concurrency and request rates are scaled from
`config.yaml` by the active **profile** (`stealth` / `balanced` / `aggressive`) to mimic
human pacing and respect program limits — never a tool's aggressive default. An optional
runner-wide minimum interval between launches adds a hard floor.

**🪪 Consistent traffic attribution.** One place sets your `User-Agent` (static or a
rotating pool) and injects your active bug-bounty **research header**
(`X-HackerOne-Research`, etc.) so every stage's traffic is clearly attributable.

**🔐 Hardened secret vault.** API keys/tokens live outside the repo in a `chmod 600`
store with **self-healing permissions** and a **git-exposure guard**. Choose the at-rest
backend: `plaintext` (default, unattended-safe), `keyring` (OS keychain), or `encrypted`
(Fernet). See [Secrets](#-secrets-integrations--runtime-state).

**🧾 Reproducible findings.** Every confirmed finding records **how** it was found
(path/steps), **where** (URL, parameter, location), **what** (the exact payload), and
the **results** (response evidence) via typed Pydantic models — so you can replicate it
by hand and submit with confidence.

**📨 Information-packed messaging.** Telegram dispatches after each stage: what ran, what
was found, severity, and the hand-off — filterable by `telegram.notify_on`.

**🤖 Optional AI assistance.** With an Anthropic API key configured, AI hooks are
**config-gated** and metered by a **local spend ledger** with hard balance tiers. No key
(or a program that forbids AI) → it cleanly stays off.

**🗂️ Full provenance.** Each stage writes an `events.jsonl` record plus a
`<stage>_result.json` summary. Every event traces to the exact command, duration,
return code, retry count, and a redacted stderr tail.

**🎨 Live runic HUD.** `rich`-powered live dashboard — animated ASCII banner, per-stage
braille spinners, live findings counts, progress bar + ETA — that scales from full-width
down to a one-line micro view by terminal size.

**⚙️ Config-driven.** Every path, rate limit, tool binary, timeout, retry policy, HUD
toggle, and safety rail lives in `config.yaml`. Nothing is hardcoded in stage logic.

---

## 🛠️ Installation

**Prerequisites:** Kali Linux (2025–2026) or any Debian-based distro · Python 3.10+ ·
`pip` · `git`.

```bash
# 1. Clone
git clone https://github.com/BeardedVikingTX/Ragnarok.git
cd Ragnarok

# 2. Python deps
pip install -r requirements.txt --break-system-packages
#   (or use a venv: python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt)

# 2b. OPTIONAL — stronger secret storage backends (not needed for the default)
pip install keyring        # values_store.backend: keyring   (OS keychain)
pip install cryptography   # values_store.backend: encrypted (Fernet at-rest)

# 3. External tooling
sudo apt update
sudo apt install -y subfinder amass dnsx httpx-toolkit nmap ffuf katana nikto nuclei zaproxy seclists

# 4. Verify
python3 -c "import rich, pydantic, yaml; print('Python deps OK')"
which subfinder httpx-toolkit nmap ffuf katana nikto nuclei zaproxy
```

> **Important:** on Kali, `httpx-toolkit` is ProjectDiscovery's `httpx` binary. The bare
> `httpx` pip package is the Python HTTP library — **not** the recon scanner. Ragnarök
> defaults to `httpx-toolkit`.

---

## 🚀 Usage

```bash
# Program library (recommended): parse once, run by name
python3 ragnarok.py --scope ~/Desktop/HackerOne/YourProgram/scope.md
#   → review runs/yourprogram/program.json, set "human_reviewed": true
python3 ragnarok.py --program YourProgram

# Ad-hoc: run a plain target list
python3 ragnarok.py --domains domains.txt

# Selective stages (canonical order auto-enforced)
python3 ragnarok.py --program YourProgram --services scope,httpx,ffuf,sqli

# Re-run ONLY SQLi against an existing run
python3 ragnarok.py --program YourProgram --services sqli --run-dir runs/yourprogram/latest

# Pacing profile · disable HUD · disable animation · force re-run
python3 ragnarok.py --program YourProgram --profile stealth
python3 ragnarok.py --program YourProgram --no-hud
python3 ragnarok.py --program YourProgram --force

# Android APK audit alongside a web run
python3 ragnarok.py --program YourProgram --apk app-release.apk
```

### CLI Reference — pipeline

| Flag | Description |
| --- | --- |
| `--program NAME` | Run a saved program by name (`runs/<slug>/program.json`). Domains derived from its scope — `--domains` not needed. |
| `--domains PATH` | Target list (one entry per line; supports `*.wildcards`, `#` comments). Required unless `--program` is used. |
| `--scope PATH` | `.md`/`.txt` policy → parse & **save** a program profile under `runs/<slug>/`, then stop for review. |
| `--services LIST` | Comma-separated stages. Canonical order enforced. Default: `scope…rce`. |
| `--apk FILE` | Path to an `.apk`; auto-adds the standalone `android` stage first. |
| `--profile MODE` | `stealth` \| `balanced` \| `aggressive` — scales rate/timing for this run. |
| `--ai MODE` | `auto` \| `true` \| `false` — override AI mode (`true` errors if no key/balance). |
| `--target NAME` | Override the run-dir slug under `runs/<slug>/<timestamp>/`. |
| `--run-dir DIR` | Reuse an existing run directory (resume / re-run individual stages). |
| `--force` | Re-run stages even if their artifacts exist. |
| `--no-hud` | Disable the live HUD (plain timestamped logging). |
| `--no-anim` | Keep the HUD but skip the boot animation / spinners. |
| `--config FILE` | Path to `config.yaml` (default: `config.yaml`). |
| `-h, --help` | Rich, structured help. |

### CLI Reference — secrets & management

*(These write only to your local `chmod 600` values file — never `config.yaml`.)*

| Flag | Description |
| --- | --- |
| `--init-values` | Create `~/.config/ragnarok/values.yaml` from the template. |
| `--claude-api KEY` / `--set-ai-api KEY` | Store your Anthropic API key. |
| `--set-balance USD` | Seed the local AI spend ledger. · `--test-ai` probes it. |
| `--set-telegram-bot TOKEN CHAT` | Store Telegram bot + chat id. · `--test-telegram` sends a test. |
| `--set-bbp-ho USER` | Research header for HackerOne (also `-bc` / `-int` / `-ywh`). |
| `--set-bbp-custom USER HDR` | Custom research header. · `--show-bbp` shows the active one. |
| `--set-mail HOST USER PASS` | IMAP creds for test-account verification. |
| `--set-zap-auth USER PASS` | Test-account creds for authenticated ZAP scans. |
| `--set-mobsf-api KEY` | MobSF API key for the APK auditor. |
| `--show-config` | Merged config with all secrets redacted. |
| `--show-values-path` | Storage posture: backend, file mode, git-exposure / ephemeral warnings. |
| `--show-program FILE` | Readable summary of a saved `program.json` (scope, restrictions, rewards). |

---

## 📜 Program Policy Gating (`--scope` → `--program`)

```bash
# 1. Parse a policy and SAVE a reusable profile under runs/<slug>/ (stops — no scan)
python3 ragnarok.py --scope ~/Desktop/HackerOne/YourProgram/scope.md
#    writes:  runs/yourprogram/program.json   (the reviewable scope)
#             runs/yourprogram/domains.txt    (targets derived from it)

# 2. Review what the parser extracted, against the live policy
python3 ragnarok.py --show-program runs/yourprogram/program.json
#    then edit runs/yourprogram/program.json and set:  "human_reviewed": true
#    (and confirm "automated_tools_allowed" matches the real policy)

# 3. Run it by name — any time, as often as you like
python3 ragnarok.py --program YourProgram
```

The parser captures in-scope / out-of-scope assets (with per-asset carve-outs), reward
tiers, required research headers, and whether automation is permitted. **Rewards** use a
**cash** model when the policy lists `$` figures, otherwise a **default points** model
(critical 40 / high 20 / medium 10 / low 5).

> **The gate is fail-closed and cannot be bypassed from the CLI.** If the policy doesn't
> clearly permit automated tooling, `automated_tools_allowed` is `false` and `--program`
> refuses. A freshly parsed profile is always `human_reviewed: false` — flipping it is a
> conscious human edit, by design. The parser is best-effort on messy markdown, so
> **always eyeball `program.json` before you flip the flag.**

---

## 🔐 Secrets, Integrations & Runtime State

**Ragnarök never stores secrets, API keys, or credentials inside the repository.**
`config.yaml` is 100% public-safe. All sensitive values and spend tracking live in a
private, `chmod 600` local directory outside your git tree, with self-healing
permissions and a git-exposure guard.

| File | Default Location | Purpose |
| --- | --- | --- |
| `config.yaml` | `./config.yaml` (repo) | Public-safe defaults, rate limits, timeouts, tool paths. |
| `values.yaml` | `~/.config/ragnarok/values.yaml` | Local secrets & tokens (`chmod 600`). |
| `ledger.json` | `~/.config/ragnarok/ledger.json` | Local AI spend tracker & balance tiers. |
| `program.json` | `runs/<slug>/program.json` | Saved, reviewable program scope (from `--scope`). |
| `domains.txt` | `runs/<slug>/domains.txt` | Targets derived from the saved scope. |

> Relocate the config dir via `export RAGNAROK_CONFIG_DIR=/custom/path`.

### Secret storage backends (`values_store.backend`)

| Backend | At-rest | Unattended-safe? | Needs |
| --- | --- | --- | --- |
| `plaintext` *(default)* | `chmod 600` file | ✅ | — |
| `keyring` | OS keychain | ✅ (login-unlocked) | `pip install keyring` |
| `encrypted` | Fernet ciphertext | ✅ (key via `$RAGNAROK_SECRET_KEY` or key file) | `pip install cryptography` |

Switch via `config.yaml` (`values_store.backend`) or `RAGNAROK_SECRET_BACKEND`. Check
posture anytime: `python3 ragnarok.py --show-values-path`.

### Management CLI (highlights)

```bash
python3 ragnarok.py --init-values
python3 ragnarok.py --claude-api '<KEY>' --set-balance 20.00
python3 ragnarok.py --test-ai
python3 ragnarok.py --set-telegram-bot '<TOKEN>' '<CHAT_ID>' --test-telegram
python3 ragnarok.py --set-bbp-ho '<H1_USERNAME>'
python3 ragnarok.py --set-mobsf-api '<KEY>'
python3 ragnarok.py --show-config        # secrets redacted
python3 ragnarok.py --show-values-path   # backend + file mode + exposure warnings
```

---

## 📁 Run Directory Structure

Each program gets a home under `runs/`; each launch gets its own timestamped run with a
`latest` symlink and **per-host, per-stage** artifacts — never one mega-file.

```
runs/
└── yourprogram/                         # program slug (from --scope / --program / --target)
    ├── program.json                     # saved, reviewable scope profile
    ├── domains.txt                      # targets derived from the scope
    ├── latest ─► 20261228_132832        # symlink to the newest run
    └── 20261228_132832/                 # one timestamped run
        ├── scope.json                   # enforced scope snapshot (ScopeSnapshot)
        ├── domains.json                 # normalized, policy-filtered targets (DomainsManifest)
        ├── input_scope.txt              # normalized input targets
        ├── full_scope.txt               # Stage 1 expanded in-scope hosts (contract for Stage 2)
        ├── scope_result.json            # Stage 1 provenance
        ├── live_scope.json              # Stage 2 LiveHost[] (contract for Stages 3-12)
        ├── live_scope_result.json       # Stage 2 provenance
        ├── events.jsonl                 # machine-readable audit log (every command)
        ├── ragnarok.log                 # human-readable log (secrets redacted)
        ├── httpx/                        # output.json · dud_output.json · ip_addresses.json · raw.jsonl
        ├── nmap/                         # <target>.json · <target>.xml · <target>_results.txt (cached by IP)
        ├── ffuf/<host>.json              # per-host URL inventory + parameters
        ├── nikto/<host>.json             # per-host misconfig findings
        ├── nuclei/<host>.jsonl           # per-host template findings
        ├── zap/<host>.json               # per-host ZAP alerts
        ├── sqli/ ssrf/ xss/ idor/ rce/   # per-host finding artifacts
        └── <stage>_result.json           # per-stage provenance summary
```

> `runs/` is gitignored — it may contain sensitive response data from targets. Treat it
> as confidential and redact before sharing.

---

## 🗺️ Roadmap

**✅ Core (mature)** — recon→SQLi pipeline (01–08) · `--scope`/`--program` library with
fail-closed review gate · canonical ordering & dependency checks · hardened secret vault
(3 backends) · runner transient-retry + profile-scaled rate limiting + UA/header
injection · live runic HUD · per-host provenance · safety rails · SQLi engine with
CWE/CRT classification.

**🚧 In progress** — hardening stages 09–12 (SSRF/XSS/IDOR/RCE) and wiring the runner's
retry/UA/pacing helpers into every stage · per-tool self-adjust (ffuf/nikto/nuclei
re-tuning on failure) · consolidated report generator · run-diff engine · form-POST &
JSON-body injection · Discord/Slack/ntfy notifications + severity filtering.

**🔮 Future** — stages 13–15 (business-logic / BFLA / OAuth) · full APK/mobile module ·
WebSocket & GraphQL stages · cloud-storage enumeration · Docker packaging · plugin
architecture for user-defined stages.

---

## ⚠️ Authorization & Legal

Ragnarök performs **active security testing**. Only use it against systems **you own**,
systems you have **explicit written authorization** to test, or **in-scope** bug bounty
assets tested within the program's **rules of engagement**. Never against out-of-scope
assets, systems you don't have permission to test, or in any way that violates a
program's automation/rate rules or the law.

**You are solely responsible for your use of this tool.** See [LICENSE.md](LICENSE.md)
(Sections 4, 8, 9) and [SECURITY.md](SECURITY.md).

---

## 🤝 Contributing

PRs, issues, and ideas are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Especially:
new/hardened stages, payload libraries (with verification metadata), platform support,
and docs.

---

## 📜 License

Source-available under the **Valhalla Security Labs Source-Available License (VSL-SAL)**.
Public to read, run (on authorized targets), and contribute to — **not** to sell,
resell, repackage, or commercially redistribute. See [LICENSE.md](LICENSE.md).

<div align="center">

### ⚔ Support the Developer ⚔

*If Ragnarök helps your authorized workflow or saves you time, voluntary donations are appreciated.*

[![PayPal](https://img.shields.io/badge/PayPal-Donate-00457C?style=for-the-badge&logo=paypal&logoColor=white)](https://paypal.me/VSLBeardedVikingTX)

*Donations are strictly voluntary, do not purchase software or commercial rights, and do not constitute proof of purchase. See [LICENSE.md](LICENSE.md).*

---

⚔ Built by Aubrey Wayne Love II — "Bearded Viking" · [Valhalla Security Labs](https://valhallasecuritylabs.com) ⚔

*"Skál — and may your findings be plenty"*

</div>
