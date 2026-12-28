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

```bash
python3 ragnarok.py --domains ~/Desktop/HackerOne/YourProgram/domains.txt
```

One command runs the entire pipeline in canonical order — from subdomain enumeration
through multi-class vulnerability auditing — and drops structured JSON artifacts into a
timestamped run directory, with full "how / where / what / results" reproduction detail
for every confirmed finding.

---

## ⚡ The Pipeline
<div align="center">
<img src="images/raganarok_pipeline_flow.png" alt="Ragnarök — Valhalla Security Labs" width="100%" />
</div>
Ragnarök executes stages in **canonical order — always.** `--services` reorders
nothing; type stages backwards, out of order, or partial, and the pipeline still runs
them in correct, dependency-respecting order, failing **loudly** on any missing
dependency rather than silently skipping.

```
(android) → scope → httpx → nmap → ffuf → nikto → nuclei → zap
          → sqli → ssrf → xss → idor → rce → business-logic → bfla → oauth
```

| # | Stage | Tool(s) | What it does |
| --- | --- | --- | --- |
| 00 | **Mobile / APK Audit** *(opt-in)* | `MobSF` | Static APK analysis: secrets, endpoints, manifest, exported components. |
| 01 | **Scope Expansion** | `subfinder`, `amass`, `dnsx` | Expands wildcards into a full host list; recursive subdomain discovery; suspect-host flagging. |
| 02 | **Live Host Discovery** | `httpx-toolkit` | Probes hosts; tech/TLS/favicon/CDN/CNAME fingerprinting. Safety rail blocks private-CIDR resolution. |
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
| 13 | **Business Logic** | built-in | Configurable scenario runner. |
| 14 | **BFLA** | built-in | Broken Function Level Authorization — endpoint auth matrix. |
| 15 | **OAuth Misconfig** | built-in | Flow auditing, redirect-URI validation, token-leakage checks. |

> **Maturity:** Stages 01–08 are the mature core. Stages 00 and 09–15 are implemented
> and under **active hardening** (precision rate limiting, retry/self-adjust, richer
> verification). See the [Roadmap](#-roadmap).

---

## 🔥 Why Ragnarök is Different

**🛡️ Scope & policy gating.** Point `--scope` at a program's policy and Ragnarök parses
it into a structured rules gate: in-scope assets, reward tiers, required research
headers, and — critically — **whether automated scanning, LLM/AI, and specific bug
classes are even permitted.** If a program forbids automation, Ragnarök refuses to
launch active stages. If XSS is out of scope, the XSS stage self-disables. The gate
stops for human review before anything runs.

**🧭 Canonical ordering, zero ambiguity.** Any order in, correct order out. Missing
dependency → loud error, never a silent skip.

**🔁 Resilient by design.** Transient failures (timeouts, resets, flaky tools) trigger
bounded retries with backoff and **self-adjustment** — tools like ffuf, nikto, and
nuclei re-run with tuned parameters before giving up, so a hiccup doesn't cost you a
whole stage.

**💥 Precision rate limiting.** Every tool is throttled from config to **mimic
real-world human usage** and respect program limits — never its aggressive default.
Run while you sleep without burning your IP or breaking rules of engagement.

**📨 Information-packed messaging.** Telegram alerts after each task: what ran, what was
found, severity, and the next step — tuned to be perfect and noise-free, filterable by
severity.

**🧾 Reproducible findings.** Every confirmed finding records **how** it was found (the
steps/path), **where** (URL, parameter, location), **what** (the exact payload(s)), and
the **results** (the response evidence) — so you can replicate it by hand and submit
with confidence.

**🤖 Optional AI assistance.** With an Anthropic API key configured, Ragnarök can assist
with triage, deduplication, and report authoring — with local spend tracking and hard
ceilings. Without a key (or when a program forbids AI), it falls back to standard
operations cleanly.

**🗂️ Full provenance.** Each stage writes an `events.jsonl` record plus a
`<stage>_result.json` summary. Every finding traces to the exact command, payload,
evidence, and timestamp. Diff two runs to see what's new.

**🎨 Live runic HUD.** `rich`-powered live status table with runes, per-stage spinners,
progress bars, and a color-cycling banner.

**⚙️ Config-driven.** Every path, rate limit, tool binary, timeout, and safety rail
lives in `config.yaml`. Nothing is hardcoded in stage logic.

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
# Full pipeline
python3 ragnarok.py --domains domains.txt

# Selective stages (canonical order auto-enforced)
python3 ragnarok.py --domains domains.txt --services scope,httpx,ffuf,sqli

# Re-run ONLY SQLi against an existing run
python3 ragnarok.py --domains domains.txt --services sqli --run-dir ./runs/20261228_120000_domains

# Force re-run (ignore cached artifacts) / plain logging (no HUD)
python3 ragnarok.py --domains domains.txt --force
python3 ragnarok.py --domains domains.txt --no-hud
```

### CLI Reference

| Flag | Description |
| --- | --- |
| `--domains PATH` | **Required.** `domains.txt` (one entry per line; supports `*.wildcards`, `#` comments). |
| `--services LIST` | Comma-separated stages. Canonical order enforced. Default: all. |
| `--scope PATH` | Parse a program policy (`.md` → `.program.json`) and gate the run to in-scope, permitted operations. |
| `--config PATH` | Config file (default `config.yaml`). |
| `--run-dir PATH` | Reuse an existing run directory. |
| `--force` | Re-run stages even if artifacts exist. |
| `--no-hud` | Disable the live HUD. |

See the **Management CLI** (below) for configuring secrets, Telegram, AI, research
headers, and auth.

---

## 📜 Program Policy Gating (`--scope`)

```bash
# 1. Convert policy -> sibling .program.json (stops for human review)
python3 ragnarok.py --scope ~/Desktop/HackerOne/Program/policy.md --domains .../domains.txt

# 2. Review parsed scope, restrictions, permissions, and reward tiers
python3 ragnarok.py --show-program ~/Desktop/HackerOne/Program/policy.program.json

# 3. After verifying against the live policy, set "human_reviewed": true, then run
python3 ragnarok.py --scope ~/Desktop/HackerOne/Program/policy.program.json --domains .../domains.txt
```

The gate captures in-scope / out-of-scope assets (with per-asset carve-outs like "no
automated scanning on checkout/payment"), reward tiers, required research headers, and
whether automation / LLM / each bug class is permitted — then enables or disables stages
accordingly, and **will not run active stages against a program that forbids
automation.**

---

## 🔐 Secrets, Integrations & Runtime State

**Ragnarök never stores secrets, API keys, or credentials inside the repository.**
`config.yaml` is 100% public-safe. All sensitive values and spend tracking live in a
private, `chmod 600` local directory outside your git tree.

| File | Default Location | Purpose |
| --- | --- | --- |
| `config.yaml` | `./config.yaml` (repo) | Public-safe defaults, rate limits, timeouts, tool paths. |
| `values.yaml` | `~/.config/ragnarok/values.yaml` | Local secrets & tokens (`chmod 600`). |
| `ledger.json` | `~/.config/ragnarok/ledger.json` | Local AI spend tracker & balance tiers. |
| `*.program.json` | next to your policy `.md` | Parsed program scope, rewards, and rules. |

> Relocate via `export RAGNAROK_CONFIG_DIR=/custom/path` (run `unset` when done).

### Management CLI (highlights)

```bash
python3 ragnarok.py --init-values                         # create values.yaml (chmod 600)
python3 ragnarok.py --claude-api '<KEY>' --set-balance 20.00
python3 ragnarok.py --test-ai
python3 ragnarok.py --set-telegram-bot '<TOKEN>' '<CHAT_ID>' --test-telegram
python3 ragnarok.py --set-bbp-ho '<H1_USERNAME>'          # research header (also -bc / -int / -ywh / -custom)
python3 ragnarok.py --set-mail '<HOST>' '<USER>' '<PASS>' # IMAP verification mailbox
python3 ragnarok.py --set-zap-auth '<USER>' '<PASS>'      # authenticated ZAP scans
python3 ragnarok.py --set-mobsf-api '<KEY>'               # mobile/APK auditing
python3 ragnarok.py --show-config                          # merged config, secrets redacted
```

---

## 📁 Run Directory Structure

Every run gets a timestamped directory under `runs/` with **per-host, per-stage
artifacts** — never one mega-file. Any stage's output can be inspected or re-fed to
another tool in isolation.

```
runs/20261228_120000_domains/
├── events.jsonl           # every command, every stage, machine-readable
├── ragnarok.log           # human-readable log
├── full_scope.txt         # expanded host list
├── live_scope.json        # live hosts + tech/TLS/CDN metadata
├── nmap/<ip>.json         # per-IP port/service (cached by IP)
├── ffuf/<host>.json       # per-host URL inventory + parameters
├── nikto/<host>.json      # per-host misconfig findings
├── nuclei/<host>.jsonl    # per-host template findings
├── zap/<host>.json        # per-host ZAP alerts
├── sqli/<host>_*.json     # per-host SQLi findings
├── ssrf/ xss/ idor/ rce/  # per-host audit findings
└── <stage>_result.json    # provenance summary per stage
```

---

## 🗺️ Roadmap

**✅ Core (mature)** — 8-stage recon→SQLi pipeline · canonical ordering & dependency
checks · live runic HUD · per-host provenance · safety rails · SQLi engine with CWE/CRT
classification.

**🚧 In progress** — hardening stages 09–15 (SSRF/XSS/IDOR/RCE/BFLA/OAuth) · precision
rate limiting & retry/self-adjust across ffuf/nikto/nuclei · richer per-finding
reporting · consolidated report generator · run-diff engine · form-POST & JSON-body
injection.

**🔮 Future** — full APK/mobile module · WebSocket & GraphQL stages · cloud-storage
enumeration · Discord/Slack notifications · Docker packaging · plugin architecture for
user-defined stages.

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
