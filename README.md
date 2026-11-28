# LogScrub

**Scrub secrets & PII from logs before they leave your machine.**

[![CI](https://github.com/alipowerhassan-lgtm/logscrub/actions/workflows/ci.yml/badge.svg)](https://github.com/alipowerhassan-lgtm/logscrub/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

A fast, zero-dependency Python CLI and library that detects and redacts API keys, passwords, tokens, credit cards, national IDs, emails, and IP addresses from log files and live streams before they are shipped to a SIEM, cloud storage, or ticket tracker.

---

## Why LogScrub?

Secret scanners like Gitleaks protect your **source code**, yet production **log streams** quietly leak sensitive data every day:

- **Accidental exposure:** Debug logs often capture `Authorization` headers, database connection URLs, passwords, and API keys.
- **Compliance pressure:** Shipping unmasked customer emails, payment cards (PCI-DSS), or national IDs (GDPR / local privacy laws) into third-party SIEMs or S3 buckets creates immediate audit and breach risk.
- **Zero-dependency portability:** LogScrub uses only the Python standard library, so you can drop it into containers, jump hosts, CI pipelines, and Windows/Linux log collectors with no external runtime dependencies.

## Features

- **16 built-in detection rules** covering cloud/API keys, JWTs, Bearer tokens, URL credentials, password assignments, Luhn-validated credit cards, emails, Pakistani CNIC numbers (`pk_cnic`), and IPv4 addresses.
- **Opt-in Shannon entropy scanner (`--entropy`)** to catch unknown high-entropy secrets that don't match a fixed prefix.
- **Two redaction modes:**
  - `mask` (default): replaces sensitive values with `[REDACTED:<rule>]`.
  - `hash`: replaces values with deterministic HMAC-SHA256 digests (`[<rule>:<12-hex>]`) so SOC analysts can still correlate events across logs without exposing the real secret.
- **Real-time streaming:** processes line by line and flushes immediately, ready for `tail -f` or PowerShell `Get-Content -Wait`.
- **Smart overlap & allowlist handling:** prevents double-redaction, keeps safe loopback/example values (`127.0.0.1`, `@example.com`) intact, and preserves original line endings.
- **CI gate (`--check`):** fails builds (exit code `1`) with `file:line: rule (severity)` diagnostics if any log artifact contains secrets.
- **Extensible:** add custom regex rules and allowlist patterns via a simple JSON `--config` file.

---

## Before & After

Running `logscrub examples/sample.log --report`:

**Before (`examples/sample.log`):**

```text
[2026-11-28T10:01:02Z] INFO  systemd: Health check passed on 127.0.0.1:8080
[2026-11-28T10:01:28Z] WARN  auth: Failed login attempt for alice.khan@acme-corp.pk from 198.51.100.22
[2026-11-28T10:01:40Z] DEBUG mail: Skipping sandbox notification to tester@example.com
[2026-11-28T10:02:03Z] ERROR db: Connection failed for postgres://app_svc:Sup3rS3cretPass!@db-prod:5432/orders
[2026-11-28T10:02:19Z] DEBUG auth: Retry with password=Winter2026!ChangeMe user_id=4821
[2026-11-28T10:02:44Z] INFO  gateway: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQ4MjEifQ.fakeSigValue123456
[2026-11-28T10:03:05Z] WARN  s3-sync: Using fallback credential aws_access_key_id=AKIAIOSFODNN7EXAMPLE
[2026-11-28T10:03:22Z] INFO  billing: Payment request received for card 4111 1111 1111 1111 (order #99142)
[2026-11-28T10:03:50Z] INFO  kyc: Verified citizen record cnic=35202-1234567-1 status=approved
```

**After (`logscrub examples/sample.log --report`):**

```text
[2026-11-28T10:01:02Z] INFO  systemd: Health check passed on 127.0.0.1:8080
[2026-11-28T10:01:28Z] WARN  auth: Failed login attempt for [REDACTED:email] from [REDACTED:ipv4]
[2026-11-28T10:01:40Z] DEBUG mail: Skipping sandbox notification to tester@example.com
[2026-11-28T10:02:03Z] ERROR db: Connection failed for postgres://app_svc:[REDACTED:url_credentials]@db-prod:5432/orders
[2026-11-28T10:02:19Z] DEBUG auth: Retry with password=[REDACTED:password_assignment] user_id=4821
[2026-11-28T10:02:44Z] INFO  gateway: Authorization: Bearer [REDACTED:jwt]
[2026-11-28T10:03:05Z] WARN  s3-sync: Using fallback credential aws_access_key_id=[REDACTED:aws_access_key]
[2026-11-28T10:03:22Z] INFO  billing: Payment request received for card [REDACTED:credit_card] (order #99142)
[2026-11-28T10:03:50Z] INFO  kyc: Verified citizen record cnic=[REDACTED:pk_cnic] status=approved
```

Summary output printed to `stderr`:

```text
LogScrub Summary
----------------
Lines processed : 15
Total findings  : 13
By severity     : high=8, medium=2, low=3
By rule:
  ipv4                 3
  password_assignment  2
  aws_access_key       1
  bearer_token         1
  credit_card          1
  email                1
  jwt                  1
  pk_cnic              1
  private_key          1
  url_credentials      1
```

---

## Installation

### From GitHub

```bash
pip install git+https://github.com/alipowerhassan-lgtm/logscrub.git
```

### Local Development Setup

```bash
git clone https://github.com/alipowerhassan-lgtm/logscrub.git
cd logscrub
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
pytest -q
```

---

## Usage

### 1. Scrub a log file

```bash
# Print scrubbed logs to stdout and summary to stderr
logscrub examples/sample.log --report

# Write scrubbed output to a new file and save a JSON audit report
logscrub app.log -o app.clean.log --report-json report.json
```

### 2. Scrub a live log stream (pipe mode)

**Linux / macOS (Bash):**

```bash
tail -f /var/log/app.log | logscrub >> /var/log/app.scrubbed.log
```

**Windows (PowerShell):**

```powershell
Get-Content -Wait app.log | logscrub --mode mask
```

### 3. Hash mode for SIEM correlation

Preserve event correlation across logs (same IP or email produces the same HMAC-SHA256 tag) without revealing the underlying value:

```bash
LOGSCRUB_SALT="your-team-secret-salt" logscrub examples/sample.log --mode hash
```

Sample output:

```text
[2026-11-28T10:01:28Z] WARN  auth: Failed login attempt for [email:f41168535d68] from [ipv4:b2243ea9b02a]
```

### 4. CI / pipeline leak check (`--check`)

Fail a build if logs or test fixtures contain unredacted secrets:

```bash
logscrub examples/sample.log --check
```

`stderr` output (exits with status `1` when findings exist, `0` when clean):

```text
examples/sample.log:2: ipv4 (low)
examples/sample.log:3: email (medium)
examples/sample.log:3: ipv4 (low)
examples/sample.log:5: url_credentials (high)
examples/sample.log:6: password_assignment (high)
```

### 5. Custom rules & allowlists (`--config`)

Create a JSON file (see [`examples/custom_rules.json`](examples/custom_rules.json)):

```json
{
  "rules": [
    {
      "name": "internal_employee_id",
      "pattern": "\\bEMP-\\d{6}\\b",
      "category": "pii",
      "severity": "medium",
      "group": 0,
      "description": "Internal employee identifier (EMP-XXXXXX)"
    }
  ],
  "allowlist": [
    "^10\\.0\\.0\\.1$"
  ]
}
```

Run with `--config`:

```bash
logscrub app.log --config examples/custom_rules.json
```

### 6. Enable unknown-secret entropy scanning or filter rules

```bash
# Also flag high-entropy tokens (>= 4.0 bits/char)
logscrub app.log --entropy

# Keep IPv4 addresses visible while scrubbing everything else
logscrub app.log --disable ipv4

# Run only high-priority credential checks
logscrub app.log --only aws_access_key --only jwt --only password_assignment
```

### 7. Use as a Python library

```python
from logscrub import Scrubber

scrubber = Scrubber(mode="hash", salt="my-app-salt", entropy=True)

clean_text = scrubber.scrub_text(
    "WARN login failed for alice@corp.io with password=Winter2026!ChangeMe\n"
)
print(clean_text)
print(scrubber.report())
```

---

## Detection Rules

Run `logscrub --list-rules` to view all active rules:

| Rule | Category | Severity | Description |
| --- | --- | --- | --- |
| `private_key` | `secret` | `high` | PEM private key header |
| `aws_access_key` | `secret` | `high` | AWS access key ID (AKIA/ASIA) |
| `github_token` | `secret` | `high` | GitHub classic token (ghp/gho/ghu/ghs/ghr) |
| `github_pat` | `secret` | `high` | GitHub fine-grained personal access token |
| `slack_token` | `secret` | `high` | Slack bot, user, or app token |
| `stripe_key` | `secret` | `high` | Stripe live or test API key |
| `google_api_key` | `secret` | `high` | Google Cloud / Firebase API key |
| `ai_api_key` | `secret` | `high` | OpenAI or Anthropic style API key |
| `jwt` | `secret` | `high` | JSON Web Token (JWT) |
| `bearer_token` | `secret` | `high` | HTTP Bearer authorization token |
| `url_credentials` | `secret` | `high` | Password embedded in a URL |
| `password_assignment` | `secret` | `high` | Secret or password assigned in key=value or key:value format |
| `credit_card` | `pii` | `high` | Luhn-validated payment card number |
| `email` | `pii` | `medium` | Email address |
| `pk_cnic` | `pii` | `medium` | Pakistani National Identity Card (CNIC) number |
| `ipv4` | `network` | `low` | IPv4 address |
| `high_entropy` | `secret` | `medium` | Opt-in high-entropy token detector (`--entropy`) |

> **Built-in allowlist:** Loopback/broadcast addresses (`127.0.0.1`, `0.0.0.0`, `255.255.255.255`) and RFC 2606 example domains (`@example.com`, `@example.org`, `@example.net`) are allowed by default so local diagnostics stay readable.

---

## Roadmap

- [ ] Multi-line PEM private key body redaction (beyond the header line)
- [ ] Optional YAML configuration support
- [ ] Log collector sidecar / plugin examples for Fluent Bit and Vector
- [ ] Official PyPI package release (`pip install logscrub`)
- [ ] Additional regional/national ID rules (US SSN, UK NINO, EU IBAN)
- [ ] Lightweight Docker container image for streaming log pipelines

---

## Contributing

Contributions are welcome — especially new detection rules, edge-case test fixtures, and SIEM pipeline examples. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Licensed under the [MIT License](LICENSE).

## Disclaimer

LogScrub performs best-effort pattern and entropy redaction. No automated scanner can guarantee 100% detection of every secret format in arbitrary logs — always review scrubbed output and pair log scrubbing with proper secret management and log rotation policies.
