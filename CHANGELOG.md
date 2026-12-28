# Changelog — Ragnarok

This changelog records significant changes to Ragnarok by Valhalla Security Labs. Changes under **Unreleased** are work in progress and are not a stable release announcement. Version numbers and release dates should be assigned only when the maintainer publishes the corresponding release.

## Unreleased

Current development baseline: repository snapshot reviewed December 27, 2026. The notes below describe observed source structure and development work, not comprehensive end-to-end validation.

### Added

- Core structure for a configuration-driven, modular security assessment framework.
- Shared process management, structured artifact schemas, normalization utilities, program-policy parsing and human-review support.
- Private local runtime configuration and credential storage, estimated AI API expenditure ledger and notification formatting.
- Populated stage source modules for scope, HTTPX, Nmap, FFUF, Nikto, Nuclei, ZAP, SQLi, SSRF and XSS. Populated does not mean all modules are integrated, verified or production-ready.
- Temporary non-secret example configuration with optional AI and Telegram integrations disabled.
- Temporary requirements file for offline schema and configuration checks.
- Repository security policy and contribution guidelines.

### Changed

- Maintainer reports removal of the outdated MIT-license reference from the README; the authoritative project license remains `LICENSE.md`.
- Repository ignore rules expanded to cover generated artifacts, caches, local credentials, output directories, development environments and common private-key files.
- Release notes now distinguish implemented source, experimental functionality and planned work.

### Fixed

- Added the previously absent example values configuration used by the local initialization helper.
- Improved repository ignore coverage. Already-tracked files and historical Git revisions are unaffected and require separate review.

### Verification

- Static syntax and compile checks passed for all 33 Python files in the reviewed snapshot using Python 3.12.
- Existing normalization and schema tests passed (14 tests total).
- Isolated local checks of values persistence, deletion, ledger accounting, restrictive file permissions and notification formatting passed.
- These checks did not execute the live assessment pipeline, call external integrations, verify every dependency version, or certify all stages.

### Known limitations and work in progress

- Android, IDOR, RCE, business logic flaw, BFLA and OAuth stage source files are placeholders in the reviewed snapshot.
- Four JSON files are empty placeholders and not valid JSON documents yet.
- Configuration, README and published project metadata may not fully reflect the newest source structure.
- Comprehensive integration tests, verified authorization enforcement, complete dependency management and consolidated reporting remain release work.
- Current authorization checks and external integration boundaries require further review before a stable public release is represented as ready.
- No stable version, complete feature set, or public support commitment is established by these notes.

## Maintaining the changelog

Add entries to `Unreleased` as changes are accepted. Describe externally meaningful changes and clearly distinguish confirmed behavior from planned work. Use the following sections where relevant:

- **Added** — new capabilities, supported features or documentation.
- **Changed** — behavior, configuration, schema or compatibility changes.
- **Deprecated** — features scheduled for removal.
- **Removed** — retired features or interfaces.
- **Fixed** — corrected behavior with relevant validation.
- **Security** — defensive fixes and security-relevant changes, coordinated with the security policy.
- **Known limitations** — material experimental features, incomplete work and validation gaps.

When a release is genuinely ready, move the relevant entries into a dated version section and keep an empty `Unreleased` section above it. Link release notes to the corresponding tag where available. Do not publish sensitive audit evidence, credentials, or exploit instructions in changelog entries.
