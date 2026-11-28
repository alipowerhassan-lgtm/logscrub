# Contributing to LogScrub

Thank you for your interest in contributing to LogScrub!

## Development setup

```bash
git clone https://github.com/alipowerhassan-lgtm/logscrub.git
cd logscrub
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running tests

```bash
pytest -q
```

## Adding a detection rule

1. Open `src/logscrub/rules.py` and add a `Rule` entry to `DEFAULT_RULES`.
   - Put more specific token formats above generic rules (for example, cloud keys before `password_assignment`).
   - Use capture group `group=1` when the prefix (such as `Bearer ` or `password=`) should remain visible in scrubbed logs.
   - Add a `validator` callback when regex alone causes false positives (like `luhn_valid` for credit cards).
2. Add both positive and negative test cases in `tests/test_rules.py`.
   - **Never commit real secrets or prefixes that look like live tokens** (build test tokens dynamically in Python tests so push protection is not triggered).
3. Run `pytest -q` and check `logscrub --list-rules`.
4. Open a pull request describing what format the rule detects and any edge cases you tested.
