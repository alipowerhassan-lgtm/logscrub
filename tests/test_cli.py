"""End-to-end CLI tests executed via python -m logscrub."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _run_cli(
    args: list[str],
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "logscrub", *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )


def test_cli_scrubs_file_to_stdout(tmp_path: Path) -> None:
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "user=alice@corp.io ip=127.0.0.1 key=AKIAIOSFODNN7EXAMPLE\n",
        encoding="utf-8",
    )

    res = _run_cli([str(log_file)])
    assert res.returncode == 0
    assert res.stdout == "user=[REDACTED:email] ip=127.0.0.1 key=[REDACTED:aws_access_key]\n"


def test_cli_output_flag_writes_file(tmp_path: Path) -> None:
    in_file = tmp_path / "in.log"
    out_file = tmp_path / "out.log"
    in_file.write_text("cnic=35202-1234567-1\n", encoding="utf-8")

    res = _run_cli([str(in_file), "-o", str(out_file)])
    assert res.returncode == 0
    assert res.stdout == ""
    assert out_file.read_text(encoding="utf-8") == "cnic=[REDACTED:pk_cnic]\n"


def test_cli_stdin_input() -> None:
    res = _run_cli(["--mode", "hash", "--salt", "ci-salt"], stdin_text="ip=203.0.113.9\n")
    assert res.returncode == 0
    assert res.stdout.startswith("ip=[ipv4:")
    assert "203.0.113.9" not in res.stdout


def test_cli_check_mode(tmp_path: Path) -> None:
    dirty = tmp_path / "dirty.log"
    dirty.write_text("password=SuperSecret123\n", encoding="utf-8")
    res_dirty = _run_cli([str(dirty), "--check"])
    assert res_dirty.returncode == 1
    assert res_dirty.stdout == ""
    assert "password_assignment (high)" in res_dirty.stderr

    clean = tmp_path / "clean.log"
    clean.write_text("health check ok on 127.0.0.1\n", encoding="utf-8")
    res_clean = _run_cli([str(clean), "--check"])
    assert res_clean.returncode == 0
    assert res_clean.stdout == ""


def test_cli_report_json(tmp_path: Path) -> None:
    in_file = tmp_path / "events.log"
    report_file = tmp_path / "report.json"
    in_file.write_text("email=alice@corp.io\nplain line\n", encoding="utf-8")

    res = _run_cli([str(in_file), "--report-json", str(report_file)])
    assert res.returncode == 0
    payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert payload["lines_processed"] == 2
    assert payload["total_findings"] == 1
    assert payload["by_rule"] == {"email": 1}
    assert payload["by_severity"] == {"medium": 1}


def test_cli_list_rules() -> None:
    res = _run_cli(["--list-rules"])
    assert res.returncode == 0
    assert "aws_access_key" in res.stdout
    assert "pk_cnic" in res.stdout


def test_cli_custom_config(tmp_path: Path) -> None:
    cfg = tmp_path / "rules.json"
    cfg.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "name": "employee_id",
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
    in_file = tmp_path / "custom.log"
    in_file.write_text("staff=EMP-123456 host=10.0.0.1\n", encoding="utf-8")

    res = _run_cli([str(in_file), "--config", str(cfg)])
    assert res.returncode == 0
    assert res.stdout == "staff=[REDACTED:employee_id] host=10.0.0.1\n"


def test_cli_unknown_disable_returns_2() -> None:
    res = _run_cli(["--disable", "does_not_exist"], stdin_text="ok\n")
    assert res.returncode == 2
    assert "Unknown rule" in res.stderr


def test_cli_missing_file_returns_2(tmp_path: Path) -> None:
    missing = tmp_path / "missing.log"
    res = _run_cli([str(missing)])
    assert res.returncode == 2
    assert "logscrub:" in res.stderr

