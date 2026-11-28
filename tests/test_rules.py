"""Tests for detection rules, validators, allowlists, and JSON config loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from logscrub.rules import DEFAULT_RULES, Rule, load_config, luhn_valid, shannon_entropy
from logscrub.scrubber import Scrubber


def _rule_by_name(name: str) -> Rule:
    for rule in DEFAULT_RULES:
        if rule.name == name:
            return rule
    raise KeyError(name)


def _match_text(rule_name: str, line: str) -> str | None:
    rule = _rule_by_name(rule_name)
    match = rule.compiled.search(line)
    if match is None:
        return None
    text = match.group(rule.group)
    if rule.validator is not None and not rule.validator(text):
        return None
    return text


def test_luhn_validator() -> None:
    assert luhn_valid("4111111111111111") is True
    assert luhn_valid("4111 1111 1111 1111") is True
    assert luhn_valid("4111-1111-1111-1111") is True
    assert luhn_valid("4111111111111112") is False
    assert luhn_valid("123456") is False
    assert luhn_valid("4111abc111111111") is False


def test_shannon_entropy() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB9$kL2#mP7!qR4@xZ8&") > 4.0


@pytest.mark.parametrize(
    ("rule_name", "positive_line", "expected_secret", "negative_line"),
    [
        (
            "private_key",
            "err -----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----",
        ),
        (
            "aws_access_key",
            "key=AKIAIOSFODNN7EXAMPLE",
            "AKIAIOSFODNN7EXAMPLE",
            "key=AKIA12345",
        ),
        (
            "github_token",
            "tok=" + "gh" + "p_" + ("A1b2" * 9),
            "gh" + "p_" + ("A1b2" * 9),
            "tok=" + "gh" + "p_short",
        ),
        (
            "github_pat",
            "pat=" + "github" + "_pat_" + ("abc123_" * 4),
            "github" + "_pat_" + ("abc123_" * 4),
            "pat=" + "github" + "_pat_short",
        ),
        (
            "slack_token",
            "slack=" + "xo" + "xb-1234567890-abcdef",
            "xo" + "xb-1234567890-abcdef",
            "slack=xoxb-123",
        ),
        (
            "stripe_key",
            "stripe=" + "sk" + "_live_" + ("a1B2c3D4" * 3),
            "sk" + "_live_" + ("a1B2c3D4" * 3),
            "stripe=sk_live_short",
        ),
        (
            "google_api_key",
            "gcp=" + "AI" + "za" + ("B1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R7s"),
            "AI" + "za" + ("B1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R7s"),
            "gcp=AIzaShort",
        ),
        (
            "ai_api_key",
            "openai=" + "sk" + "-proj-" + ("AbCd1234EfGh5678IjKl"),
            "sk" + "-proj-" + ("AbCd1234EfGh5678IjKl"),
            "openai=sk-short123",
        ),
        (
            "jwt",
            "tok=eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.sigPart12345",
            "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.sigPart12345",
            "tok=eyJshort.only",
        ),
        (
            "bearer_token",
            "Authorization: Bearer customTokenValue123456",
            "customTokenValue123456",
            "Authorization: Bearer short",
        ),
        (
            "url_credentials",
            "postgres://admin:S3cretPass@db-host:5432/app",
            "S3cretPass",
            "https://example.com/path/to/resource",
        ),
        (
            "password_assignment",
            "login password=Winter2026!ChangeMe ok",
            "Winter2026!ChangeMe",
            "login status=ok",
        ),
        (
            "credit_card",
            "card 4111 1111 1111 1111 charged",
            "4111 1111 1111 1111",
            "card 4111 1111 1111 1112 declined",
        ),
        (
            "email",
            "contact alice.khan@acme.pk today",
            "alice.khan@acme.pk",
            "contact alice@localhost today",
        ),
        (
            "pk_cnic",
            "citizen id 35202-1234567-1 verified",
            "35202-1234567-1",
            "ticket 1234-5678-9 opened",
        ),
        (
            "ipv4",
            "src=203.0.113.45 dst=198.51.100.1",
            "203.0.113.45",
            "version 999.999.999.999 invalid",
        ),
    ],
)
def test_default_rules_positive_and_negative(
    rule_name: str,
    positive_line: str,
    expected_secret: str,
    negative_line: str,
) -> None:
    assert _match_text(rule_name, positive_line) == expected_secret
    assert _match_text(rule_name, negative_line) is None


def test_default_allowlist_skips_loopback_and_example_email() -> None:
    scrubber = Scrubber()
    line1, findings1 = scrubber.scrub_line("listen on 127.0.0.1:8080 and 0.0.0.0")
    assert line1 == "listen on 127.0.0.1:8080 and 0.0.0.0"
    assert findings1 == []

    line2, findings2 = scrubber.scrub_line("notify user@example.com and admin@example.org")
    assert line2 == "notify user@example.com and admin@example.org"
    assert findings2 == []


def test_rule_validation_errors() -> None:
    with pytest.raises(ValueError, match="Invalid regex"):
        Rule(name="bad", pattern="[unclosed", category="secret", severity="high")
    with pytest.raises(ValueError, match="Invalid category"):
        Rule(name="bad", pattern="abc", category="other", severity="high")
    with pytest.raises(ValueError, match="Invalid severity"):
        Rule(name="bad", pattern="abc", category="secret", severity="critical")
    with pytest.raises(ValueError, match="Invalid capture group"):
        Rule(name="bad", pattern="abc", category="secret", severity="high", group=1)


def test_load_config_valid_and_invalid(tmp_path: Path) -> None:
    cfg = tmp_path / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "name": "emp_id",
                        "pattern": r"\bEMP-\d{6}\b",
                        "category": "pii",
                        "severity": "medium",
                        "description": "Employee ID",
                    }
                ],
                "allowlist": [r"^10\.0\.0\.1$"],
            }
        ),
        encoding="utf-8",
    )
    rules, allowlist = load_config(cfg)
    assert any(r.name == "emp_id" for r in rules)
    assert r"^10\.0\.0\.1$" in allowlist

    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text(json.dumps({"rules": [{"name": "missing_fields"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="missing required field"):
        load_config(bad_cfg)

    bad_regex_cfg = tmp_path / "bad_regex.json"
    bad_regex_cfg.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "name": "broken",
                        "pattern": "(unclosed",
                        "category": "secret",
                        "severity": "high",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid regex"):
        load_config(bad_regex_cfg)
