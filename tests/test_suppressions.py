"""Tests for suppressions. They use a fake provider, so no AWS mocking is needed."""

import json
from datetime import UTC, date, datetime, timedelta

import pytest

from iam_outpost import cli
from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.providers.base import CloudProvider
from iam_outpost.suppressions import (
    Suppression,
    SuppressionError,
    apply_suppressions,
    load_suppressions,
)

ADMIN_ARN = "arn:aws:iam::123456789012:role/Admin"
TODAY = date(2027, 1, 15)
ENTRY = f"""
[[suppress]]
rule_id = "AWS-IAM-005"
resource_id = "{ADMIN_ARN}"
resource_name = "Admin"
severity = "CRITICAL"
reason = "Break-glass role"
expires = 2027-06-30
"""


def make_finding(**overrides):
    values = {
        "provider": "aws",
        "rule_id": "AWS-IAM-005",
        "severity": Severity.CRITICAL,
        "resource_type": "IAMRole",
        "resource_name": "Admin",
        "resource_id": ADMIN_ARN,
        "title": "t",
        "description": "d",
        "remediation": "r",
    }
    return Finding(**values | overrides)


def make_suppression(expires=TODAY, severity=Severity.CRITICAL):
    return Suppression("AWS-IAM-005", ADMIN_ARN, "Admin", severity, "Break-glass role", expires)


@pytest.fixture
def write(tmp_path):
    def write_file(text, encoding="utf-8"):
        path = tmp_path / "accepted.toml"
        path.write_text(text, encoding=encoding)
        return str(path)

    return write_file


# -- Loading -----------------------------------------------------------------------------------


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_load_valid_file(write, encoding):
    assert load_suppressions(write(ENTRY, encoding)) == [make_suppression(date(2027, 6, 30))]


def test_empty_file_has_no_suppressions(write):
    assert load_suppressions(write("# nothing accepted yet\n")) == []


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not toml", "cannot read"),
        (ENTRY.replace("[[suppress]]", "[[supress]]"), "expected only"),
        (ENTRY.replace("[[suppress]]", "[suppress]"), "expected only"),
        ("suppress = [1]", "entry 1: expected a"),
        (ENTRY.replace('reason = "Break-glass role"', ""), "missing reason"),
        (ENTRY.replace("expires = 2027-06-30", ""), "missing expires"),
        (ENTRY.replace("Break-glass role", "  "), "reason must be"),
        (ENTRY.replace('"AWS-IAM-005"', "5"), "rule_id must be"),
        (ENTRY.replace("2027-06-30", '"2027-06-30"'), "expires must be"),
        (ENTRY.replace("2027-06-30", "2027-06-30T00:00:00Z"), "expires must be"),
        (ENTRY.replace('severity = "CRITICAL"', ""), "missing severity"),
        (ENTRY.replace('"CRITICAL"', '"SEVERE"'), "severity must be one of CRITICAL, HIGH"),
        (ENTRY + 'note = "x"\n', "unknown field note"),
        (ENTRY + ENTRY.replace("expires", "expire"), "entry 2: missing expires"),
    ],
)
def test_invalid_file_is_an_error(write, text, message):
    with pytest.raises(SuppressionError, match=message):
        load_suppressions(write(text))


# -- Matching and expiry -----------------------------------------------------------------------


def test_matching_finding_is_suppressed():
    finding = make_finding()
    active, suppressed = apply_suppressions([finding], [make_suppression()], TODAY)
    assert active == []
    assert [s.finding for s in suppressed] == [finding]


@pytest.mark.parametrize(
    "difference",
    [
        {"rule_id": "AWS-IAM-002"},
        {"resource_id": ADMIN_ARN.replace("123456789012", "210987654321")},
        {"resource_name": "Admin/other-inline-policy"},
    ],
)
def test_other_findings_are_not_suppressed(difference):
    finding = make_finding(**difference)
    assert apply_suppressions([finding], [make_suppression()], TODAY) == ([finding], [])


def test_expired_suppression_counts_again(caplog):
    finding = make_finding()
    expired = make_suppression(TODAY - timedelta(days=1))

    assert apply_suppressions([finding], [expired], TODAY) == ([finding], [])
    assert "expired on 2027-01-14" in caplog.text

    # A renewed entry applies even if the expired one is still in the file.
    active, suppressed = apply_suppressions([finding], [expired, make_suppression()], TODAY)
    assert active == []
    assert len(suppressed) == 1


@pytest.mark.parametrize(
    ("accepted", "found", "is_suppressed"),
    [
        (Severity.HIGH, Severity.CRITICAL, False),
        (Severity.HIGH, Severity.HIGH, True),
        (Severity.HIGH, Severity.MEDIUM, True),
    ],
)
def test_finding_counts_again_if_it_gets_worse(caplog, accepted, found, is_suppressed):
    finding = make_finding(severity=found)
    entry = make_suppression(severity=accepted)

    active, suppressed = apply_suppressions([finding], [entry], TODAY)

    assert (len(active), len(suppressed)) == ((0, 1) if is_suppressed else (1, 0))
    assert ("accepts up to HIGH, but the finding is now CRITICAL" in caplog.text) != is_suppressed


# -- CLI ---------------------------------------------------------------------------------------


@pytest.fixture
def run(monkeypatch, write, capsys):
    """Run the CLI on given findings, with ENTRY as the suppressions file."""

    def run_cli(findings, *args, errors=(), text=None):
        class FakeProvider(CloudProvider):
            provider_name = "aws"

            def run_all_checks(self):
                self.errors = list(errors)
                return findings

        monkeypatch.setitem(cli.PROVIDERS, "aws", lambda _: FakeProvider())
        future = datetime.now(UTC).date() + timedelta(days=30)
        path = write(text or ENTRY.replace("2027-06-30", future.isoformat()))
        code = cli.main(["--suppressions", path, "--fail-on", "LOW", *args])
        return code, capsys.readouterr()

    return run_cli


def test_cli_suppressed_finding_is_reported_but_does_not_fail(run):
    code, captured = run([make_finding()], "--output", "json")
    output = json.loads(captured.out)

    assert code == cli.EXIT_OK
    assert output["findings"] == []
    assert output["suppressed"][0]["resource_id"] == ADMIN_ARN
    assert output["suppressed"][0]["suppression"]["reason"] == "Break-glass role"


def test_cli_other_findings_still_fail(run):
    code, captured = run([make_finding(), make_finding(resource_name="x")], "--output", "json")
    output = json.loads(captured.out)

    assert code == cli.EXIT_THRESHOLD_MET
    assert [f["resource_name"] for f in output["findings"]] == ["x"]
    assert len(output["suppressed"]) == 1


def test_cli_table_shows_suppressed_findings(run):
    code, captured = run([make_finding()])
    assert code == cli.EXIT_OK
    assert "Suppressed findings (1)" in captured.out
    assert "Break-glass" in captured.out


def test_cli_warns_about_unused_entries_after_complete_scans_only(run, caplog):
    run([])
    assert "matches nothing" in caplog.text
    caplog.clear()

    error = ScanError("aws", "AWS-IAM-005", "ListRoles", None, "AccessDenied", "denied")
    code, _ = run([], errors=[error])
    assert code == cli.EXIT_ERROR
    assert "matches nothing" not in caplog.text


def test_cli_invalid_or_missing_file_exits_2(run, capsys):
    code, captured = run([], text="not toml")
    assert code == cli.EXIT_ERROR
    assert captured.out == ""
    assert "cannot read suppressions file" in captured.err

    assert cli.main(["--suppressions", "does-not-exist.toml"]) == cli.EXIT_ERROR
