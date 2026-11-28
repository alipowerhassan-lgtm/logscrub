"""Core log scrubbing engine and finding/report structures."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Pattern

from .rules import (
    DEFAULT_ALLOWLIST,
    DEFAULT_RULES,
    ENTROPY_MIN_LENGTH,
    ENTROPY_PATTERN,
    ENTROPY_RULE_NAME,
    ENTROPY_THRESHOLD,
    Rule,
    shannon_entropy,
)

DEFAULT_SALT = "logscrub-default-salt"
VALID_MODES = ("mask", "hash")


@dataclass
class Finding:
    """Metadata describing a single redacted match (never holds the full secret)."""

    rule: str
    category: str
    severity: str
    line_no: int
    start: int
    end: int
    preview: str


def _make_preview(secret: str) -> str:
    """Return a safe truncated preview without ever exposing the full secret."""
    if len(secret) <= 1:
        return "…"
    if len(secret) <= 4:
        return f"{secret[:1]}…"
    return f"{secret[:4]}…"


def _split_line_ending(line: str) -> tuple[str, str]:
    """Split trailing CR/LF line ending so replacements stay inside line content."""
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    if line.endswith("\r"):
        return line[:-1], "\r"
    return line, ""


@dataclass(frozen=True)
class _Candidate:
    start: int
    end: int
    rule: str
    category: str
    severity: str
    secret: str


class Scrubber:
    """Detects and redacts secrets and PII in log lines or text blocks."""

    def __init__(
        self,
        rules: Optional[Iterable[Rule]] = None,
        mode: str = "mask",
        salt: Optional[str] = None,
        allowlist: Optional[Iterable[str]] = None,
        entropy: bool = False,
        disabled: Iterable[str] = (),
        only: Iterable[str] = (),
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid mode {mode!r}; expected one of {VALID_MODES}.")

        base_rules = list(DEFAULT_RULES) if rules is None else list(rules)
        known_names = {r.name for r in base_rules} | {ENTROPY_RULE_NAME}

        disabled_set = set(disabled)
        only_set = set(only)
        unknown = (disabled_set | only_set) - known_names
        if unknown:
            unknown_list = ", ".join(sorted(unknown))
            raise ValueError(f"Unknown rule name(s): {unknown_list}")

        active_rules: list[Rule] = []
        for rule in base_rules:
            if only_set and rule.name not in only_set:
                continue
            if rule.name in disabled_set:
                continue
            active_rules.append(rule)

        self.rules: list[Rule] = active_rules
        self.mode: str = mode
        resolved_salt = salt if salt is not None else os.environ.get("LOGSCRUB_SALT", "")
        self.salt: str = resolved_salt if resolved_salt != "" else DEFAULT_SALT

        raw_allowlist = list(DEFAULT_ALLOWLIST) if allowlist is None else list(allowlist)
        self.allowlist_patterns: list[Pattern[str]] = []
        for pat in raw_allowlist:
            try:
                self.allowlist_patterns.append(re.compile(pat))
            except re.error as exc:
                raise ValueError(f"Invalid allowlist regex {pat!r}: {exc}") from exc

        if only_set:
            self.entropy: bool = ENTROPY_RULE_NAME in only_set and ENTROPY_RULE_NAME not in disabled_set
        else:
            self.entropy = bool(entropy) and ENTROPY_RULE_NAME not in disabled_set

        self.stats: Counter[str] = Counter()
        self._severity_counts: Counter[str] = Counter()
        self.lines_processed: int = 0

    def _is_allowlisted(self, secret: str) -> bool:
        return any(pat.search(secret) for pat in self.allowlist_patterns)

    def _replacement(self, rule_name: str, secret: str) -> str:
        if self.mode == "mask":
            return f"[REDACTED:{rule_name}]"
        digest = hmac.new(
            self.salt.encode("utf-8"),
            secret.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12]
        return f"[{rule_name}:{digest}]"

    @staticmethod
    def _resolve_overlaps(candidates: list[_Candidate]) -> list[_Candidate]:
        """Sort by earliest start then longest match, dropping overlapping spans."""
        ordered = sorted(candidates, key=lambda c: (c.start, -(c.end - c.start)))
        selected: list[_Candidate] = []
        last_end = -1
        for cand in ordered:
            if cand.start >= last_end:
                selected.append(cand)
                last_end = cand.end
        return selected

    def scrub_line(self, line: str, line_no: int = 0) -> tuple[str, list[Finding]]:
        """Scrub a single log line and return (scrubbed_line, findings)."""
        body, ending = _split_line_ending(line)
        self.lines_processed += 1

        candidates: list[_Candidate] = []
        for rule in self.rules:
            for match in rule.compiled.finditer(body):
                start, end = match.span(rule.group)
                if start < 0 or end <= start:
                    continue
                secret = body[start:end]
                if rule.validator is not None and not rule.validator(secret):
                    continue
                if self._is_allowlisted(secret):
                    continue
                candidates.append(
                    _Candidate(
                        start=start,
                        end=end,
                        rule=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        secret=secret,
                    )
                )

        selected = self._resolve_overlaps(candidates)

        if self.entropy:
            entropy_cands: list[_Candidate] = []
            for match in ENTROPY_PATTERN.finditer(body):
                start, end = match.span(0)
                if end - start < ENTROPY_MIN_LENGTH:
                    continue
                if any(not (end <= s.start or start >= s.end) for s in selected):
                    continue
                secret = body[start:end]
                if shannon_entropy(secret) < ENTROPY_THRESHOLD:
                    continue
                if self._is_allowlisted(secret):
                    continue
                entropy_cands.append(
                    _Candidate(
                        start=start,
                        end=end,
                        rule=ENTROPY_RULE_NAME,
                        category="secret",
                        severity="medium",
                        secret=secret,
                    )
                )
            if entropy_cands:
                selected = sorted(selected + entropy_cands, key=lambda c: c.start)

        if not selected:
            return line, []

        rewritten = body
        for cand in reversed(selected):
            replacement = self._replacement(cand.rule, cand.secret)
            rewritten = rewritten[: cand.start] + replacement + rewritten[cand.end :]

        findings: list[Finding] = []
        for cand in selected:
            finding = Finding(
                rule=cand.rule,
                category=cand.category,
                severity=cand.severity,
                line_no=line_no,
                start=cand.start,
                end=cand.end,
                preview=_make_preview(cand.secret),
            )
            findings.append(finding)
            self.stats[cand.rule] += 1
            self._severity_counts[cand.severity] += 1

        return rewritten + ending, findings

    def scrub_text(self, text: str) -> str:
        """Scrub a multi-line text string line by line, preserving line endings."""
        if not text:
            return ""
        parts: list[str] = []
        for idx, line in enumerate(text.splitlines(keepends=True), start=1):
            scrubbed, _ = self.scrub_line(line, line_no=idx)
            parts.append(scrubbed)
        return "".join(parts)

    def report(self) -> dict[str, Any]:
        """Return aggregated statistics for all lines scrubbed so far."""
        return {
            "lines_processed": self.lines_processed,
            "total_findings": sum(self.stats.values()),
            "by_rule": dict(self.stats),
            "by_severity": dict(self._severity_counts),
        }
