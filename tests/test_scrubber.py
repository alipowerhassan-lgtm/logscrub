"""Tests for the core Scrubber engine."""

from __future__ import annotations

import pytest

from logscrub.scrubber import Scrubber


def test_mask_mode_format_and_preview_never_exposes_full_secret() -> None:
    scrubber = Scrubber(mode="mask")
    line = "aws=AKIAIOSFODNN7EXAMPLE pwd=abcd email=alice@corp.io"
    scrubbed, findings = scrubber.scrub_line(line, line_no=7)

    assert scrubbed == (
        "aws=[REDACTED:aws_access_key] "
        "pwd=[REDACTED:password_assignment] "
        "email=[REDACTED:email]"
    )
    assert len(findings) == 3
    assert findings[0].line_no == 7
    assert findings[0].preview == "AKIA…"
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].preview
    assert findings[1].preview == "a…"
    assert "abcd" not in findings[1].preview


def test_hash_mode_deterministic_and_salt_sensitive() -> None:
    s1 = Scrubber(mode="hash", salt="team-alpha")
    s2 = Scrubber(mode="hash", salt="team-alpha")
    s3 = Scrubber(mode="hash", salt="team-beta")

    line = "user=alice@corp.io key=AKIAIOSFODNN7EXAMPLE"
    out1, _ = s1.scrub_line(line)
    out2, _ = s2.scrub_line(line)
    out3, _ = s3.scrub_line(line)

    assert out1 == out2
    assert out1 != out3
    assert "[email:" in out1
    assert "[aws_access_key:" in out1
    assert "alice@corp.io" not in out1
    assert "AKIAIOSFODNN7EXAMPLE" not in out1


def test_overlap_resolution_single_replacement() -> None:
    scrubber = Scrubber()

    # JWT inside Bearer header: both jwt and bearer_token match exact span.
    bearer_jwt = (
        "Authorization: Bearer "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signatureTokenPart"
    )
    out_jwt, findings_jwt = scrubber.scrub_line(bearer_jwt)
    assert out_jwt == "Authorization: Bearer [REDACTED:jwt]"
    assert len(findings_jwt) == 1

    # URL with credentials where password@host.tld also looks like an email.
    url_line = "dsn=postgres://app:SecretPass@db.internal.com:5432/prod"
    out_url, findings_url = scrubber.scrub_line(url_line)
    assert out_url.count("[REDACTED:") == 1
    assert len(findings_url) == 1
    assert "SecretPass" not in out_url


def test_disabled_and_only_filtering() -> None:
    line = "ip=203.0.113.5 email=bob@corp.io key=AKIAIOSFODNN7EXAMPLE"

    scrubber_disabled = Scrubber(disabled=["ipv4"])
    out_disabled, _ = scrubber_disabled.scrub_line(line)
    assert "203.0.113.5" in out_disabled
    assert "[REDACTED:email]" in out_disabled
    assert "[REDACTED:aws_access_key]" in out_disabled

    scrubber_only = Scrubber(only=["email"])
    out_only, _ = scrubber_only.scrub_line(line)
    assert out_only == "ip=203.0.113.5 email=[REDACTED:email] key=AKIAIOSFODNN7EXAMPLE"


def test_entropy_opt_in_only() -> None:
    high_entropy_token = "x9K2mP7qR4zT8vW1nL6bC3yF"
    line = f"custom_header={high_entropy_token}"

    default_scrubber = Scrubber(entropy=False)
    out_default, findings_default = default_scrubber.scrub_line(line)
    assert out_default == line
    assert findings_default == []

    entropy_scrubber = Scrubber(entropy=True)
    out_entropy, findings_entropy = entropy_scrubber.scrub_line(line)
    assert out_entropy == "custom_header=[REDACTED:high_entropy]"
    assert len(findings_entropy) == 1
    assert findings_entropy[0].rule == "high_entropy"


def test_line_endings_preserved_and_report_counts() -> None:
    scrubber = Scrubber()
    text = "ip=203.0.113.1\r\nemail=alice@corp.io\nclean line"
    cleaned = scrubber.scrub_text(text)

    assert cleaned == "ip=[REDACTED:ipv4]\r\nemail=[REDACTED:email]\nclean line"
    rep = scrubber.report()
    assert rep["lines_processed"] == 3
    assert rep["total_findings"] == 2
    assert rep["by_rule"] == {"ipv4": 1, "email": 1}
    assert rep["by_severity"] == {"low": 1, "medium": 1}


def test_invalid_mode_and_unknown_rule_raise() -> None:
    with pytest.raises(ValueError, match="Invalid mode"):
        Scrubber(mode="encrypt")
    with pytest.raises(ValueError, match="Unknown rule"):
        Scrubber(disabled=["nonexistent_rule"])
    with pytest.raises(ValueError, match="Unknown rule"):
        Scrubber(only=["nonexistent_rule"])
