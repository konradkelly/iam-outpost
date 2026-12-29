"""Tests for SARIF output: what GitHub code scanning needs, and what must not get lost."""

import json
from datetime import date

import pytest

from iam_outpost import cli
from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.providers.base import CloudProvider
from iam_outpost.sarif import render_sarif
from iam_outpost.suppressions import SuppressedFinding, Suppression

USER_ARN = "arn:aws:iam::123456789012:user/alice"
ERROR = ScanError("aws", "AWS-IAM-002", "ListRoles", None, "AccessDenied", "not allowed")


def make_finding(**overrides):
    values = {
        "provider": "aws",
        "rule_id": "AWS-IAM-003",
        "severity": Severity.HIGH,
        "resource_type": "IAMUser",
        "resource_name": "alice",
        "resource_id": USER_ARN,
        "title": "Console user has no MFA device",
        "description": "alice can sign in with only a password.",
        "remediation": "Enable MFA.",
    }
    return Finding(**values | overrides)


def sarif_run(findings=(), suppressed=(), errors=()):
    document = json.loads(render_sarif(list(findings), list(suppressed), list(errors)))
    assert document["version"] == "2.1.0"
    (run,) = document["runs"]
    return run


def fingerprint(finding):
    (result,) = sarif_run([finding])["results"]
    return result["partialFingerprints"]["primaryLocationLineHash"]


def test_result_has_everything_github_requires():
    run = sarif_run([make_finding()])
    (rule,) = run["tool"]["driver"]["rules"]
    (result,) = run["results"]
    (location,) = result["locations"]

    assert rule["id"] == result["ruleId"] == "AWS-IAM-003/HIGH"
    assert rule["shortDescription"]["text"] == "Console user has no MFA device"
    assert rule["fullDescription"]["text"]
    assert rule["help"]["text"] == "Enable MFA."
    assert "alice can sign in" in result["message"]["text"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "aws/IAMUser/alice"
    assert location["logicalLocations"][0]["fullyQualifiedName"] == USER_ARN
    assert result["partialFingerprints"]["primaryLocationLineHash"]


@pytest.mark.parametrize(
    ("severity", "level", "lowest", "highest"),
    [
        (Severity.CRITICAL, "error", 9.1, 10.0),
        (Severity.HIGH, "error", 7.0, 8.9),
        (Severity.MEDIUM, "warning", 4.0, 6.9),
        (Severity.LOW, "note", 0.1, 3.9),
    ],
)
def test_severity_matches_githubs_ranges(severity, level, lowest, highest):
    run = sarif_run([make_finding(severity=severity)])
    properties = run["tool"]["driver"]["rules"][0]["properties"]

    assert run["results"][0]["level"] == level
    assert isinstance(properties["security-severity"], str)
    assert lowest <= float(properties["security-severity"]) <= highest


def test_one_rule_per_rule_id_and_severity():
    findings = [
        make_finding(severity=Severity.CRITICAL),
        make_finding(resource_name="bob"),
        make_finding(resource_name="carol"),
    ]
    run = sarif_run(findings)

    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert rule_ids == ["AWS-IAM-003/CRITICAL", "AWS-IAM-003/HIGH"]
    assert len(run["results"]) == 3


def test_path_is_encoded():
    run = sarif_run([make_finding(provider="azure", resource_name="arn:x y/#1")])
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "azure/IAMUser/arn%3Ax%20y/%231"


def test_fingerprint_ignores_changing_text():
    today = make_finding(description="created 311 days ago")
    tomorrow = make_finding(description="created 312 days ago")
    assert fingerprint(today) == fingerprint(tomorrow)


@pytest.mark.parametrize("field", ["rule_id", "resource_id", "resource_name"])
def test_fingerprint_differs_between_findings(field):
    assert fingerprint(make_finding()) != fingerprint(make_finding(**{field: "other"}))


def test_suppressed_finding_is_marked():
    finding = make_finding()
    suppression = Suppression(
        finding.rule_id, USER_ARN, "alice", Severity.HIGH, "Leaving soon", date(2027, 6, 30)
    )
    run = sarif_run([make_finding(resource_name="bob")], [SuppressedFinding(finding, suppression)])
    active, suppressed = run["results"]

    assert "suppressions" not in active
    (entry,) = suppressed["suppressions"]
    assert (entry["kind"], entry["status"]) == ("external", "accepted")
    assert entry["justification"] == "Leaving soon"
    assert entry["properties"]["expires"] == "2027-06-30"


def test_complete_scan_without_findings():
    run = sarif_run()
    assert run["results"] == []
    assert run["invocations"][0]["executionSuccessful"] is True


def test_incomplete_scan_is_marked():
    (invocation,) = sarif_run(errors=[ERROR])["invocations"]
    (notification,) = invocation["toolExecutionNotifications"]

    assert invocation["executionSuccessful"] is False
    assert "ListRoles failed for all resources" in notification["message"]["text"]
    assert "AccessDenied" in notification["message"]["text"]


@pytest.mark.parametrize(
    ("errors", "exit_code"), [([], cli.EXIT_THRESHOLD_MET), ([ERROR], cli.EXIT_ERROR)]
)
def test_cli_writes_only_sarif_to_stdout(monkeypatch, capsys, errors, exit_code):
    class FakeProvider(CloudProvider):
        provider_name = "aws"

        def run_all_checks(self):
            self.errors = errors
            return [make_finding()]

    monkeypatch.setitem(cli.PROVIDERS, "aws", lambda _: FakeProvider())

    assert cli.main(["--output", "sarif", "--fail-on", "HIGH"]) == exit_code
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"]
