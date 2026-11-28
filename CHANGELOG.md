# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-11-28

### Added
- Initial release of `logscrub` CLI and Python library with zero runtime dependencies.
- Built-in detection rules for cloud/API keys, auth tokens, URL credentials, password assignments, Luhn-validated credit cards, emails, Pakistani CNIC numbers, and IPv4 addresses.
- Opt-in Shannon entropy detector (`--entropy`) for catching unknown high-entropy secrets.
- Two redaction modes: `mask` (`[REDACTED:<rule>]`) and deterministic HMAC-SHA256 `hash` (`[<rule>:<hash>]`) for log correlation.
- Streaming line-by-line processing for files and stdin pipes.
- CI check mode (`--check`) and JSON/human summary reporting (`--report`, `--report-json`).
- Custom JSON rules and allowlists via `--config`.
