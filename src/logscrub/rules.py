"""Detection rules, validators, allowlists, and JSON config loading."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Pattern

VALID_CATEGORIES = ("secret", "pii", "network")
VALID_SEVERITIES = ("high", "medium", "low")

ENTROPY_RULE_NAME = "high_entropy"
ENTROPY_PATTERN = re.compile(r"[A-Za-z0-9+/_\-]{18,}={0,2}")
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 4.0


def luhn_valid(candidate: str) -> bool:
    """Return True if candidate contains 13-19 digits passing the Luhn check."""
    digits = candidate.replace(" ", "").replace("-", "")
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


@dataclass(frozen=True)
class Rule:
    """A single regex-based log detection rule."""

    name: str
    pattern: str
    category: str
    severity: str
    group: int = 0
    validator: Optional[Callable[[str], bool]] = None
    description: str = ""
    _compiled: Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.name or not isinstance(self.name, str):
            raise ValueError("Rule name must be a non-empty string.")
        if self.category not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid category {self.category!r} for rule {self.name!r}; "
                f"expected one of {VALID_CATEGORIES}."
            )
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {self.severity!r} for rule {self.name!r}; "
                f"expected one of {VALID_SEVERITIES}."
            )
        try:
            compiled = re.compile(self.pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex for rule {self.name!r}: {exc}") from exc

        if not isinstance(self.group, int) or self.group < 0 or self.group > compiled.groups:
            raise ValueError(
                f"Invalid capture group {self.group!r} for rule {self.name!r} "
                f"(pattern has {compiled.groups} group(s))."
            )
        object.__setattr__(self, "_compiled", compiled)

    @property
    def compiled(self) -> Pattern[str]:
        """Return the pre-compiled regular expression."""
        return self._compiled


# Ordered from most specific token signatures to generic patterns.
DEFAULT_RULES: list[Rule] = [
    Rule(
        name="private_key",
        pattern=r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        category="secret",
        severity="high",
        description="PEM private key header",
    ),
    Rule(
        name="aws_access_key",
        pattern=r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        category="secret",
        severity="high",
        description="AWS access key ID (AKIA/ASIA)",
    ),
    Rule(
        name="github_token",
        pattern=r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b",
        category="secret",
        severity="high",
        description="GitHub classic token (ghp/gho/ghu/ghs/ghr)",
    ),
    Rule(
        name="github_pat",
        pattern=r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b",
        category="secret",
        severity="high",
        description="GitHub fine-grained personal access token",
    ),
    Rule(
        name="slack_token",
        pattern=r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
        category="secret",
        severity="high",
        description="Slack bot, user, or app token",
    ),
    Rule(
        name="stripe_key",
        pattern=r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
        category="secret",
        severity="high",
        description="Stripe live or test API key",
    ),
    Rule(
        name="google_api_key",
        pattern=r"\bAIza[0-9A-Za-z_\-]{35}\b",
        category="secret",
        severity="high",
        description="Google Cloud / Firebase API key",
    ),
    Rule(
        name="ai_api_key",
        pattern=r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}",
        category="secret",
        severity="high",
        description="OpenAI or Anthropic style API key",
    ),
    Rule(
        name="jwt",
        pattern=r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
        category="secret",
        severity="high",
        description="JSON Web Token (JWT)",
    ),
    Rule(
        name="bearer_token",
        pattern=r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{16,}=*)",
        category="secret",
        severity="high",
        group=1,
        description="HTTP Bearer authorization token",
    ),
    Rule(
        name="url_credentials",
        pattern=r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:([^\s@/]+)@",
        category="secret",
        severity="high",
        group=1,
        description="Password embedded in a URL",
    ),
    Rule(
        name="password_assignment",
        pattern=r"""(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\b\s*[=:]\s*["']?([^\s"'&,;]+)""",
        category="secret",
        severity="high",
        group=1,
        description="Secret or password assigned in key=value or key:value format",
    ),
    Rule(
        name="credit_card",
        pattern=r"\b(?:\d[ -]?){12,18}\d\b",
        category="pii",
        severity="high",
        validator=luhn_valid,
        description="Luhn-validated payment card number",
    ),
    Rule(
        name="email",
        pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        category="pii",
        severity="medium",
        description="Email address",
    ),
    Rule(
        name="pk_cnic",
        pattern=r"\b\d{5}-\d{7}-\d\b",
        category="pii",
        severity="medium",
        description="Pakistani National Identity Card (CNIC) number",
    ),
    Rule(
        name="ipv4",
        pattern=r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
        category="network",
        severity="low",
        description="IPv4 address",
    ),
]

DEFAULT_ALLOWLIST: list[str] = [
    r"^127\.0\.0\.1$",
    r"^0\.0\.0\.0$",
    r"^255\.255\.255\.255$",
    r"@example\.(com|org|net)$",
]


def load_config(path: str | Path) -> tuple[list[Rule], list[str]]:
    """Load custom rules and allowlist entries from a JSON config file.

    Custom rules and allowlist patterns are appended to the built-in defaults.
    Raises ValueError on malformed JSON, missing fields, or invalid regexes.
    """
    config_path = Path(path)
    raw = config_path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Config file {config_path} must contain a JSON object at top level.")

    rules = list(DEFAULT_RULES)
    existing_names = {r.name for r in rules}

    raw_rules = data.get("rules", [])
    if not isinstance(raw_rules, list):
        raise ValueError("Config field 'rules' must be a list.")

    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise ValueError(f"Config rule at index {idx} must be a JSON object.")
        for required_key in ("name", "pattern", "category", "severity"):
            if required_key not in entry or not entry[required_key]:
                raise ValueError(
                    f"Config rule at index {idx} is missing required field {required_key!r}."
                )
        rule_name = entry["name"]
        if rule_name in existing_names:
            raise ValueError(f"Duplicate rule name {rule_name!r} in config.")

        rule = Rule(
            name=rule_name,
            pattern=entry["pattern"],
            category=entry["category"],
            severity=entry["severity"],
            group=entry.get("group", 0),
            description=entry.get("description", ""),
        )
        rules.append(rule)
        existing_names.add(rule_name)

    allowlist = list(DEFAULT_ALLOWLIST)
    raw_allowlist = data.get("allowlist", [])
    if not isinstance(raw_allowlist, list):
        raise ValueError("Config field 'allowlist' must be a list.")

    for idx, pat in enumerate(raw_allowlist):
        if not isinstance(pat, str) or not pat:
            raise ValueError(f"Allowlist entry at index {idx} must be a non-empty string.")
        try:
            re.compile(pat)
        except re.error as exc:
            raise ValueError(f"Invalid allowlist regex {pat!r} at index {idx}: {exc}") from exc
        allowlist.append(pat)

    return rules, allowlist
