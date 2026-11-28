"""LogScrub: scrub secrets and PII from log files and streams."""

from __future__ import annotations

from .rules import DEFAULT_ALLOWLIST, DEFAULT_RULES, ENTROPY_RULE_NAME, Rule, load_config
from .scrubber import Finding, Scrubber

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_ALLOWLIST",
    "DEFAULT_RULES",
    "ENTROPY_RULE_NAME",
    "Finding",
    "Rule",
    "Scrubber",
    "load_config",
]
