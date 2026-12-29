"""Tests for the table output: narrow terminals must not hide part of a value."""

import io
from datetime import date

import pytest
from rich.console import Console

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.reporter import render_table
from iam_outpost.suppressions import SuppressedFinding, Suppression

NAME = "reports-service/manage-the-whole-production-stack-policy"
ARN = f"arn:aws:iam::123456789012:role/{NAME}"
ISSUER = "token.actions.githubusercontent.com"
TICKET = "https://example.com/tickets/a-very-long-ticket-reference-1234567890"

FINDING = Finding(
    provider="aws",
    rule_id="AWS-IAM-002",
    severity=Severity.CRITICAL,
    resource_type="IAMRole",
    resource_name=NAME,
    resource_id=ARN,
    title="Role trust policy is over-permissive",
    description=f"Any customer of {ISSUER} can assume this role.",
    remediation="Require a sub claim of repo:my-organization/my-repository:*.",
)
SUPPRESSED = SuppressedFinding(
    FINDING, Suppression("AWS-IAM-002", ARN, NAME, Severity.CRITICAL, TICKET, date(2027, 6, 30))
)
ERROR = ScanError(
    "aws", "AWS-IAM-001", "GetAccountAuthorizationDetails", ARN, "AccessDeniedException", "denied"
)


def columns(findings=(), suppressed=(), errors=(), width=80):
    """Render a table and return the text of each column, with wrapped lines joined up."""
    output = io.StringIO()
    console = Console(file=output, width=width)
    render_table(list(findings), list(suppressed), list(errors), console)
    rows = [line.split("│")[1:-1] for line in output.getvalue().splitlines() if "│" in line]
    return ["".join(cell.strip() for cell in column) for column in zip(*rows, strict=True)]


@pytest.mark.parametrize("width", [80, 120])
def test_long_words_in_findings_are_not_cut_off(width):
    _, _, resource, finding, remediation = columns(findings=[FINDING], width=width)
    assert NAME in resource
    assert ISSUER in finding
    assert "repo:my-organization/my-repository:*" in remediation


@pytest.mark.parametrize("width", [80, 120])
def test_long_words_in_suppressed_findings_are_not_cut_off(width):
    _, _, resource, reason, _ = columns(suppressed=[SUPPRESSED], width=width)
    assert NAME in resource
    assert TICKET in reason


@pytest.mark.parametrize("width", [80, 120])
def test_long_words_in_failed_reads_are_not_cut_off(width):
    _, operation, resource, error = columns(errors=[ERROR], width=width)
    assert "GetAccountAuthorizationDetails" in operation
    assert ARN in resource
    assert "AccessDeniedException" in error
