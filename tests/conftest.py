"""Pytest configuration and real-output 8-column security test report generator."""

from __future__ import annotations

import csv
import platform
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pytest


@dataclass
class SecurityCaseRecord:
    test_id: str
    preconditions: str
    user_role: str
    request_action: str
    expected: str
    actual: str = ""
    pass_fail: str = "FAIL"
    evidence: str = ""


_CASES_BY_NODEID: dict[str, SecurityCaseRecord] = {}


@pytest.fixture()
def record_security_case(request: pytest.FixtureRequest) -> Callable[..., None]:
    """Register metadata and actual runtime observation for a security test case."""

    def _recorder(
        *,
        test_id: str,
        preconditions: str,
        user_role: str,
        request_action: str,
        expected: str,
        actual: str,
        evidence: str,
    ) -> None:
        _CASES_BY_NODEID[request.node.nodeid] = SecurityCaseRecord(
            test_id=test_id,
            preconditions=preconditions,
            user_role=user_role,
            request_action=request_action,
            expected=expected,
            actual=actual,
            pass_fail="PENDING",
            evidence=evidence,
        )

    return _recorder


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[Any]):
    """Bind actual pytest outcome (PASS/FAIL/SKIPPED) to the recorded security test case."""
    outcome = yield
    report = outcome.get_result()
    if report.when != "call":
        return

    rec = _CASES_BY_NODEID.get(item.nodeid)
    if rec is None:
        return

    if report.passed:
        rec.pass_fail = "PASS"
    elif report.skipped:
        rec.pass_fail = "SKIPPED"
        if isinstance(report.longrepr, tuple) and len(report.longrepr) >= 3:
            reason = str(report.longrepr[2]).removeprefix("Skipped: ").strip()
        else:
            reason = "Skipped at runtime."
        rec.actual = reason
    else:
        rec.pass_fail = "FAIL"
        summary = report.longreprtext.strip().splitlines()[-1] if report.longreprtext else "Assertion failed"
        rec.actual = summary[:240]


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Write evidence/security_test_report.{md,csv} strictly from actual test execution results."""
    del exitstatus
    if not _CASES_BY_NODEID:
        return

    root = Path(session.config.rootpath)
    evidence_dir = root / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    ordered = sorted(
        _CASES_BY_NODEID.values(),
        key=lambda c: (int(c.test_id[1:]) if c.test_id[1:].isdigit() else 9999, c.test_id),
    )

    total = len(ordered)
    passed = sum(1 for c in ordered if c.pass_fail == "PASS")
    failed = sum(1 for c in ordered if c.pass_fail == "FAIL")
    skipped = sum(1 for c in ordered if c.pass_fail == "SKIPPED")
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    csv_path = evidence_dir / "security_test_report.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "Test ID",
                "Preconditions",
                "User/Role",
                "Request/Action",
                "Expected",
                "Actual",
                "Pass/Fail",
                "Evidence",
            ]
        )
        for c in ordered:
            writer.writerow(
                [
                    c.test_id,
                    c.preconditions,
                    c.user_role,
                    c.request_action,
                    c.expected,
                    c.actual,
                    c.pass_fail,
                    c.evidence,
                ]
            )

    md_lines = [
        "# Security Test Execution Report (University Records System)",
        "",
        f"- **Generated at:** {now_utc}",
        f"- **Runtime:** Python {platform.python_version()} / pytest {pytest.__version__}",
        f"- **Summary:** {passed} PASS, {failed} FAIL, {skipped} SKIPPED (Total: {total})",
        "",
        "| Test ID | Preconditions | User/Role | Request/Action | Expected | Actual | Pass/Fail | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
    ]
    for c in ordered:
        md_lines.append(
            "| "
            + " | ".join(
                [
                    _escape_md(c.test_id),
                    _escape_md(c.preconditions),
                    _escape_md(c.user_role),
                    _escape_md(c.request_action),
                    _escape_md(c.expected),
                    _escape_md(c.actual),
                    _escape_md(c.pass_fail),
                    _escape_md(c.evidence),
                ]
            )
            + " |"
        )
    md_path = evidence_dir / "security_test_report.md"
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
