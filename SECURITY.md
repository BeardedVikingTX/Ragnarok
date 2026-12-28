# Security Policy — Ragnarök

Ragnarök is an **offensive security tool**. This policy covers two very different things:

1. How to **report a vulnerability in Ragnarök itself** (the code in this repository).
2. The **rules and expectations** for using Ragnarök safely and lawfully.

Please read both sections.

---

## 1. Reporting a Vulnerability in Ragnarök

If you discover a security issue **in Ragnarök's own code** — for example a flaw that
could cause the tool to leak stored secrets, execute untrusted input, write outside its
run directory, or send traffic to an unintended target — we want to fix it.

**Please report it privately. Do not open a public issue for security flaws.**

- **Email:** `security@valhallasecuritylabs.com` _(confirm this inbox is live before launch)_
- **Subject:** `RAGNAROK SECURITY: <short summary>`
- Include: affected version/commit, a clear description, reproduction steps, impact, and
  any suggested remediation.

### What to expect

- **Acknowledgement:** within **72 hours**.
- **Triage & initial assessment:** within **7 days**.
- **Fix target:** critical issues prioritized; timeline shared during triage.
- **Credit:** with your permission, we'll credit you in the changelog and release notes.

We follow **coordinated disclosure**: please give us a reasonable window to ship a fix
before any public write-up, and we'll work with you on timing.

## 2. Supported Versions

Ragnarök is under active development. Security fixes are applied to the latest release
line only.

| Version | Supported |
| --- | --- |
| Latest `main` / most recent tagged release | ✅ |
| Older tagged releases | ❌ (upgrade to latest) |

## 3. Secrets & Sensitive Data Handling

Ragnarök is designed so that **no secret ever lands in the repository or in version
control**:

- API keys, tokens, and credentials live **only** in your local config directory
  (default `~/.config/ragnarok/`), created `chmod 600`, **outside** your git tree.
- `config.yaml` is public-safe and contains **no secrets** — only defaults, rate
  limits, timeouts, and tool paths.
- Run artifacts under `runs/` may contain sensitive response data from targets and are
  **gitignored by default**. Treat them as confidential; redact before sharing.
- **Never** paste real keys, tokens, or target credentials into issues, pull requests,
  logs, or screenshots. If you believe a secret has been committed, rotate it
  immediately and contact us.

If you find a committed secret anywhere in the repo or its history, report it via the
security email above.

## 4. Responsible & Authorized Use (Required)

Ragnarök sends real network traffic, scans ports, fuzzes endpoints, and injects
payloads. Using it against systems you are not authorized to test is **illegal in
nearly every jurisdiction**.

You may run Ragnarök **only** against:

- Systems **you own** (your own domains, VPS, labs, local Docker targets such as
  OWASP Juice Shop); or
- Systems for which you hold **explicit, current, written authorization** to test; or
- Bug bounty / VDP assets that are **in scope** and tested strictly within the
  program's **published rules of engagement**.

Before every run, confirm:

1. The target is **in scope** for your program.
2. The program **permits automated scanning and tooling** — some explicitly forbid
   bots, scanners, LLM/AI assistance, or scanning of checkout/payment flows. Ragnarök's
   scope-gating is designed to help enforce this, but **you** are the final check.
3. Your rate limits respect the program's published limits.
4. Destructive payloads are disabled (`allow_destructive: false`).
5. You have a working contact channel if you trigger an unintended issue.

**If you do not have authorization, do not run Ragnarök against the target.** Misuse is
solely the responsibility of the user; see [LICENSE.md](LICENSE.md), Sections 4, 8, and 9.

## 5. Scope of This Policy

This security policy applies to the Ragnarök codebase only. It does **not** grant
authorization to test any third-party system, and it does **not** constitute a safe
harbor for any target you scan. Safe harbor, if any, comes from the individual bug
bounty program or system owner — never from this tool.

---

_⚔ Valhalla Security Labs · Skál ⚔_
