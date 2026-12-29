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
telemetry, Telegram alerts, **per-host authenticated sessions**, optional AI assistance,
and a Viking-themed terminal experience that makes long recon sessions feel like less of
a slog.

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
   scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli → ssrf → xss → idor → rce → bizlogic → bfla → oauth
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
`chmod 600` vault under `~/.config/ragnarok/`. Authenticated sessions live in a separate
`chmod 600` file under `auth/`. See [Secrets](#-secrets-integrations--runtime-state) and
[Authenticated Testing](#-authenticated-testing-per-host-sessions).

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
(android)  scope → httpx → nmap → ffuf → nikto → nuclei → zap → sqli → ssrf → xss → idor → rce → bizlogic → bfla → oauth
```

- **`--services all` (default)** runs `scope → … → rce` (stages 01–12).
- **`android` (00)** is standalone — it only runs when you pass `--apk <file>` or name it in `--services`. *(Planned — see [Roadmap](#️-roadmap).)*
- **`bizlogic` · `bfla` · `oauth` (13–15)** are **opt-in** (`--services bizlogic,bfla,oauth`) and benefit most from an [authenticated session](#-authenticated-testing-per-host-sessions).

| # | Stage | Tool(s) | What it does |
| --- | --- | --- | --- |
| 00 | **Mobile / APK Audit** *(planned)* | `MobSF` | Static APK analysis: secrets, endpoints, manifest, exported components. |
| 01 | **Scope Expansion** | `subfinder`, `amass`, `dnsx` | Expands wildcards into a full host list; recursive subdomain discovery; suspect-host flagging. |
| 02 | **Live Host Discovery** | `httpx-toolkit` | Probes hosts; tech/TLS/favicon/CDN/CNAME fingerprinting + IP inventory + geo/ASN enrichment. Safety rail blocks private-CIDR resolution. |
| 03 | **Port & Service Scan** | `nmap` (+ `nmap2json`) | Two-tier model (top-1000 → full `-p-`). Cached by IP. |
| 04 | **URL Inventory & Crawl** | `ffuf` + `katana` + built-in spider | Directory discovery + a scope-locked in-house crawler that maps pages, forms, JS assets and query params, and flags login/registration surfaces. Bounded per host (see [Config](#️-key-configuration)). |
| 05 | **Web Misconfig Scan** | `nikto` (+ built-in fallback) | Per-host misconfiguration / sensitive-file findings, time-bounded. |
| 06 | **Template Scan** | `nuclei` (+ built-in fallback) | Template-driven scanning, severity-filtered, dos/fuzz excluded. |
| 07 | **Active Scan** | `OWASP ZAP` (+ built-in fallback) | Automation Framework plan per host: context, spider, Ajax spider, active scan. |
| 08 | **SQL Injection Audit** | built-in | Baseline → inject → analyze → verify against error-signature patterns → CWE/CRT/severity classify. |
| 09 | **SSRF Audit** | built-in | Canary/callback (OOB) + in-band reflection detection. |
| 10 | **XSS Audit** | built-in | Reflected / stored / DOM, context-aware. *(Self-disables when the program marks XSS out of scope.)* |
| 11 | **IDOR Audit** | built-in | Access-control differential testing with object-ID enumeration — strongest with an [authenticated session](#-authenticated-testing-per-host-sessions). |
| 12 | **RCE Audit** | built-in | Command / template / expression-language injection, with timing-jitter confirmation. |
| 13 | **Business Logic** | built-in | Scenario runner with optional AI-steered next-action loop (read-only unless `allow_state_changing`). |
| 14 | **BFLA** | built-in | Broken Function Level Authorization — endpoint auth matrix, AI back-and-forth to confirmation. |
| 15 | **OAuth / Auth Misconfig** | built-in (`lib/jwt_tools.py`) | Auth-flow auditing, JWT decode/tamper (your own token), redirect-URI & token-leakage checks. |

> **Maturity:** Stages 01–08 are the mature core. Stages 04 and 09–15 are implemented and
> under **active hardening**. Every heavy scanner stage (nikto/nuclei/zap) has a
> dependency-free built-in fallback so a missing tool degrades gracefully instead of
> producing nothing. Stage 00 (APK) is planned. See the [Roadmap](#️-roadmap).

---

## 🔥 Why Ragnarök is Different

**🛡️ Scope & policy gating.** Point `--scope` at a program's policy and Ragnarök parses
it into a structured rules gate: in-scope / out-of-scope assets (with per-asset
carve-outs like *"no automated scanning on checkout/payment"*), reward tiers, required
research headers, and — critically — **whether automated scanning is even permitted.**
If the policy forbids automation, the gate raises and **no stage runs.** A freshly
parsed profile is always `human_reviewed: false` until you confirm it by hand.

**🔑 Per-host authenticated sessions.** Log in once by hand, capture the request, and
every stage — crawler, ffuf, nuclei, ZAP, and all of SQLi → OAuth — tests **as you,
logged in**. Sessions are strictly host-scoped (never broadcast across targets) and
secrets never touch logs, the AI, or findings. See
[Authenticated Testing](#-authenticated-testing-per-host-sessions).

**🧭 Canonical ordering, zero ambiguity.** Any order in, correct order out. Missing
dependency → loud error, never a silent skip.

**🔁 Resilient by design.** The shared runner retries **transient** failures (connection
resets, `429`, temporary DNS, `502/503/504`) with exponential backoff + jitter. Hard
**timeouts are not retried by default**, and a consecutive-error circuit breaker aborts a
runaway stage. Notification failures (e.g. a bad Telegram token) **never** abort a scan.

**💥 Precision rate limiting + bounded crawling.** Tool concurrency and request rates are
scaled from `config.yaml` by the active **profile** (`stealth` / `balanced` /
`aggressive`). The in-house crawler is hard-bounded per host (URL cap + wall-clock
budget) so a giant CDN-fronted SPA can't run away with your night.

**🪪 Consistent traffic attribution.** One place sets your `User-Agent` (static or a
rotating browser pool) and injects your active bug-bounty **research header**
(`X-HackerOne-Research`, etc.) so every stage's traffic — including the crawler and
authenticated requests — is clearly attributable with a real browser fingerprint.

**🔐 Hardened secret vault.** API keys/tokens live outside the repo in a `chmod 600`
store with self-healing permissions and a git-exposure guard. Backends: `plaintext`
(default), `keyring` (OS keychain), or `encrypted` (Fernet).

**🧾 Reproducible findings.** Every confirmed finding records **how** it was found,
**where** (URL, parameter), **what** (the exact payload), and the **results** (response
evidence) via typed Pydantic models, with CWE / CRT severity + estimated reward.

**📨 Information-packed messaging.** Telegram dispatches after each stage: what ran, what
was found, severity, and the hand-off — filterable by `telegram.notify_on`.

**🤖 Optional AI assistance.** With an Anthropic API key configured, AI hooks are
**config-gated** and metered by a **local spend ledger** with hard balance tiers. No key
(or a program that forbids AI) → it cleanly stays off.

**🎨 Live runic HUD.** `rich`-powered live dashboard — animated ASCII banner, per-stage
spinners, live findings counts, progress bar + ETA — that scales down to a one-line micro
view by terminal size.

**⚙️ Config-driven.** Every path, rate limit, tool binary, timeout, retry policy, HUD
toggle, crawler bound, and safety rail lives in `config.yaml`. Nothing is hardcoded.

---

## 🛠️ Installation

**Prerequisites:** Kali Linux (2025–2026) or any Debian-based distro · Python 3.10+ ·
`pip` · `git`.

```bash
# 1. Clone
git clone https://github.com/BeardedVikingTX/Ragnarok.git
cd Ragnarok

# 2. Python deps — the installer handles venv AND no-venv (Kali PEP-668) automatically
./install.sh --venv          # recommended: creates ./.venv and installs into it
#   ./install.sh             # auto: active venv if set, else system (--break-system-packages fallback)
#   ./install.sh --user      # per-user (~/.local)
#
#   …or do it by hand:
#   pip install -r requirements.txt --break-system-packages

# 3. External tooling (NOT pip packages — install separately)
sudo apt update
sudo apt install -y subfinder amass dnsx httpx-toolkit nmap ffuf katana nikto nuclei zaproxy seclists

# 4. Verify
python3 -c "import rich, pydantic, yaml; print('core deps OK')"
which subfinder httpx-toolkit nmap ffuf katana nikto nuclei zaproxy
```

**What `requirements.txt` installs:**

| Group | Packages | Needed for |
| --- | --- | --- |
| Core | `PyYAML`, `pydantic` (v2), `rich` | Always |
| AI | `anthropic` | `--ai true` triage + agentic loops |
| Secret backends *(optional)* | `keyring`, `cryptography` | `values_store.backend: keyring` / `encrypted` |
| Optional | `nmap2json` | Richer nmap XML parsing (stdlib fallback if absent) |

> **Important:** on Kali, `httpx-toolkit` is ProjectDiscovery's `httpx` binary. The bare
> `httpx` pip package is the Python HTTP library — **not** the recon scanner. Ragnarök
> defaults to `httpx-toolkit`. The external CLI tools above are not pip packages;
> `requirements.txt` covers Python only.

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

# Re-run ONLY IDOR against an existing run (e.g. after adding a session)
python3 ragnarok.py --program YourProgram --services idor --run-dir runs/yourprogram/latest --force

# Pacing profile · disable HUD · disable animation · force re-run
python3 ragnarok.py --program YourProgram --profile stealth
python3 ragnarok.py --program YourProgram --no-hud
python3 ragnarok.py --program YourProgram --force
```

### CLI Reference — pipeline

| Flag | Description |
| --- | --- |
| `--program NAME` | Run a saved program by name (`runs/<slug>/program.json`). |
| `--domains PATH` | Target list (one per line; supports `*.wildcards`, `#` comments). |
| `--scope PATH` | `.md`/`.txt` policy → parse & **save** a program profile, then stop for review. |
| `--services LIST` | Comma-separated stages. Canonical order enforced. Default: `scope…rce`. |
| `--apk FILE` | Path to an `.apk`; auto-adds the standalone `android` stage first. *(planned)* |
| `--profile MODE` | `stealth` \| `balanced` \| `aggressive` — scales rate/timing. |
| `--ai MODE` | `auto` \| `true` \| `false` — override AI mode. |
| `--target NAME` | Override the run-dir slug. |
| `--run-dir DIR` | Reuse an existing run directory (resume / re-run individual stages). |
| `--force` | Re-run stages even if their artifacts exist. |
| `--no-hud` / `--no-anim` | Plain logging / keep HUD but skip animation. |
| `--config FILE` | Path to `config.yaml`. |
| `-h, --help` | Rich, structured help. |

### CLI Reference — secrets & management

*(These write only to your local `chmod 600` values file — never `config.yaml`.)*

| Flag | Description |
| --- | --- |
| `--init-values` | Create `~/.config/ragnarok/values.yaml` from the template. |
| `--claude-api KEY` / `--set-ai-api KEY` | Store your Anthropic API key. · `--test-ai` probes it. |
| `--set-balance USD` | Seed the local AI spend ledger. |
| `--set-telegram-bot TOKEN CHAT` | Store Telegram bot + chat id. · `--test-telegram` sends a test. |
| `--set-bbp-ho USER` | Research header for HackerOne (also `-bc` / `-int` / `-ywh`). · `--show-bbp` |
| `--set-mail HOST USER PASS` | IMAP creds for test-account verification. |
| `--set-zap-auth USER PASS` | Test-account creds for authenticated ZAP scans. |
| `--set-mobsf-api KEY` | MobSF API key for the APK auditor. |
| `--show-config` | Merged config with all secrets redacted. |
| `--show-values-path` | Storage posture: backend, file mode, exposure warnings. |

> **Telegram chat_id gotcha:** your chat_id is **not** the number before the `:` in the
> bot token (that's the bot's own id — sending to it returns `403`). Message your bot
> once, then:
> `curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates"` and read `result[].message.chat.id`.

---

## 🔑 Authenticated Testing (Per-Host Sessions)

The highest-value findings (IDOR, BFLA, broken access control) only surface when the
scanner is **logged in**. Instead of fragile auto-login/registration — which dies on
CAPTCHAs, MFA, and anti-bot — you log in **once by hand** and hand Ragnarök the session.
Every stage then inherits the right session for the host it's touching.

### Fast path — import a captured request

```bash
# 1. Log in to the target in Burp (or your browser).
# 2. Copy an authenticated request  (Burp: right-click → Copy  ·  or the Request tab).
# 3. Paste it into auth/request.txt
# 4. Generate the session file:
python3 auth/import_request.py          # --dry-run to preview · --stdin to pipe
# 5. Turn it on in config.yaml:
#      auth:
#        sessions:
#          enabled: true
```

`import_request.py` auto-detects the host and pulls just the auth headers (`Cookie`,
`Authorization`, CSRF, API keys) from HTTP/1.1 **or** HTTP/2 requests, canonicalizes the
header casing, merges without clobbering other hosts, writes `auth/sessions.yaml`
(`chmod 600`), and prints a **redacted** summary.

### Manual path — edit the file directly

Copy `auth/sessions.example.yaml` → `auth/sessions.yaml` and fill it in:

```yaml
# simplest — paste the Cookie header value:
ticketmaster.com: "SID=abc123; auth_token=xyz789"

# full — any headers (cookies + bearer + CSRF):
livenation.com:
  Cookie: "session=..."
  Authorization: "Bearer eyJ..."
  X-CSRF-Token: "..."
```
```bash
chmod 600 auth/sessions.yaml
```

### Configuration (`auth.sessions`)

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Master switch for per-host sessions. |
| `file` | `auth/sessions.yaml` | Path to the session file (gitignored, `chmod 600`). |
| `match_subdomains` | `true` | A session for `example.com` also covers `app.example.com` — never the reverse. |
| `preflight` | `true` | On each host's base page, **warn** (never abort) if the session looks logged-out. |

### Safety properties

- **Host-scoped, no leakage.** A session is only ever attached to its own host (and
  subdomains if enabled). Your Ticketmaster session is never sent to another in-scope
  domain.
- **Secrets stay secret.** Session values are redacted from anything logged, sent to the
  AI, or written into findings. `auth/sessions.yaml` and `auth/request.txt` are
  gitignored, and Ragnarök warns if the file isn't `chmod 600`.
- **Reads vs. writes.** Sessions authenticate reads perfectly (where access-control bugs
  live). State-changing POSTs with rotating CSRF tokens may still need a manual hand.

---

## ⚙️ Key Configuration

Everything lives in `config.yaml` (public-safe — no secrets). The knobs you'll touch most:

| Area | Key(s) | Notes |
| --- | --- | --- |
| **Pacing** | `profile.active` (`stealth`/`balanced`/`aggressive`) | Scales all tool rates/concurrency. |
| **Auth sessions** | `auth.sessions.*` | See [Authenticated Testing](#-authenticated-testing-per-host-sessions). |
| **Crawler bounds** | `ffuf.crawl.max_urls_per_host` (60) · `ffuf.crawl.max_seconds_per_host` (150) · `ffuf.crawl.depth` (2) · `ffuf.recursion` (false) | Hard caps so CDN-fronted SPAs can't run away. |
| **Tool timeouts** | `timeouts.{ffuf,katana,nikto,nuclei,zap,...}` | Per-tool subprocess caps (seconds). |
| **Geo/ASN enrichment** | `enrich.geo.provider` (`ip-api`/`none`) | Stage 2 IP → country/city/ASN. `none` disables outbound geo lookups. |
| **Telegram** | `telegram.notify_on` · `telegram.required` | Which stages dispatch; `required` only escalates logging — it never aborts a scan. |
| **AI** | `ai.enabled` · `ai.model` · ledger | Config-gated, ledger-metered; off without a key. |
| **Vuln stages** | `sqli` · `ssrf` · `idor` · `bizlogic` · `bfla` · `oauth` (`enabled`, `allow_state_changing`) | `allow_state_changing` is opt-in and gates any non-GET / destructive path. |

---

## 📜 Program Policy Gating (`--scope` → `--program`)

```bash
# 1. Parse a policy and SAVE a reusable profile under runs/<slug>/ (stops — no scan)
python3 ragnarok.py --scope ~/Desktop/HackerOne/YourProgram/scope.md

# 2. Review what the parser extracted, against the live policy
python3 ragnarok.py --show-program runs/yourprogram/program.json
#    then edit runs/yourprogram/program.json and set:  "human_reviewed": true

# 3. Run it by name — any time, as often as you like
python3 ragnarok.py --program YourProgram
```

The parser captures in-scope / out-of-scope assets (with per-asset carve-outs), reward
tiers, required research headers, and whether automation is permitted. **Rewards** use a
**cash** model when the policy lists `$` figures, otherwise a **default points** model.

> **The gate is fail-closed and cannot be bypassed from the CLI.** If the policy doesn't
> clearly permit automated tooling, `automated_tools_allowed` is `false` and `--program`
> refuses. A freshly parsed profile is always `human_reviewed: false` — flipping it is a
> conscious human edit. The parser is best-effort on messy markdown, so **always eyeball
> `program.json` before you flip the flag.**

---

## 🔐 Secrets, Integrations & Runtime State

**Ragnarök never stores secrets, API keys, or credentials inside the repository.**
`config.yaml` is 100% public-safe. Sensitive values live in private, `chmod 600`
locations outside your git tree, with self-healing permissions and a git-exposure guard.

| File | Default Location | Purpose |
| --- | --- | --- |
| `config.yaml` | `./config.yaml` (repo) | Public-safe defaults, rate limits, timeouts, tool paths. |
| `values.yaml` | `~/.config/ragnarok/values.yaml` | Local secrets & tokens (`chmod 600`). |
| `ledger.json` | `~/.config/ragnarok/ledger.json` | Local AI spend tracker & balance tiers. |
| `auth/sessions.yaml` | `./auth/sessions.yaml` | Per-host authenticated sessions (`chmod 600`, **gitignored**). |
| `auth/request.txt` | `./auth/request.txt` | Scratch paste for `import_request.py` (**gitignored**). |
| `program.json` | `runs/<slug>/program.json` | Saved, reviewable program scope. |

> Relocate the config dir via `export RAGNAROK_CONFIG_DIR=/custom/path`.

### Secret storage backends (`values_store.backend`)

| Backend | At-rest | Unattended-safe? | Needs |
| --- | --- | --- | --- |
| `plaintext` *(default)* | `chmod 600` file | ✅ | — |
| `keyring` | OS keychain | ✅ (login-unlocked) | `pip install keyring` |
| `encrypted` | Fernet ciphertext | ✅ (key via `$RAGNAROK_SECRET_KEY` or key file) | `pip install cryptography` |

---

## 📁 Run Directory Structure

Each program gets a home under `runs/`; each launch gets its own timestamped run with a
`latest` symlink and **per-host, per-stage** artifacts — never one mega-file.

```
runs/
└── yourprogram/                         # program slug
    ├── program.json                     # saved, reviewable scope profile
    ├── domains.txt                      # targets derived from the scope
    ├── latest ─► 20261229_083012        # symlink to the newest run
    └── 20261229_083012/                 # one timestamped run
        ├── scope.json                   # enforced scope snapshot
        ├── domains.json                 # normalized, policy-filtered targets
        ├── full_scope.txt               # Stage 1 expanded in-scope hosts
        ├── live_scope.json              # Stage 2 LiveHost[] (contract for later stages)
        ├── site_mapping/<host>.json     # Stage 4 crawler site map (pages/forms/auth surface)
        ├── events.jsonl                 # machine-readable audit log (every command)
        ├── ragnarok.log                 # human-readable log (secrets redacted)
        ├── httpx/ nmap/ ffuf/ nikto/    # per-host tool output
        ├── nuclei/ zap/                 #   "
        ├── sqli/ ssrf/ xss/ idor/ rce/  # per-host finding artifacts (<cve_or_cwe>.json)
        ├── bfla/ oauth/                 #   "
        └── <stage>_result.json          # per-stage provenance summary
```

> `runs/` is gitignored — it may contain sensitive response data from targets. Treat it
> as confidential and redact before sharing.

---

## 🗺️ Roadmap

**✅ Core (mature)** — recon→SQLi pipeline (01–08) · `--scope`/`--program` library with
fail-closed review gate · canonical ordering & dependency checks · hardened secret vault
(3 backends) · runner transient-retry + profile-scaled rate limiting + UA/header
injection · **per-host authenticated sessions** · in-house bounded crawler · live runic
HUD · per-host provenance.

**🚧 In progress** — hardening stages 09–15 (SSRF/XSS/IDOR/RCE/bizlogic/BFLA/OAuth) ·
per-tool self-adjust · consolidated report generator (findings → submittable write-ups
with reward math) · run-diff engine · form-POST & JSON-body injection ·
Discord/Slack/ntfy notifications · session `--check-sessions` preflight command.

**🔮 Future** — stage 00 APK/mobile module (MobSF/apktool/masa-scan) · WebSocket &
GraphQL stages · cloud-storage enumeration · Docker packaging · plugin architecture.

---

## ⚠️ Authorization & Legal

Ragnarök performs **active security testing**. Only use it against systems **you own**,
systems you have **explicit written authorization** to test, or **in-scope** bug bounty
assets tested within the program's **rules of engagement**. Never against out-of-scope
assets or in any way that violates a program's automation/rate rules or the law.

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
