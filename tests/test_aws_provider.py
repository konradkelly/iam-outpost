"""Offline tests for the AWS provider. moto mocks every AWS call; nothing reaches real AWS."""

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from iam_outpost import cli
from iam_outpost.models import Severity
from iam_outpost.providers.aws import AWSProvider

MOTO_ACCOUNT_ID = "123456789012"  # moto's default account
OTHER_ACCOUNT_ID = "210987654321"


@pytest.fixture
def iam(monkeypatch, tmp_path):
    """A mocked IAM client, isolated from any real AWS config or credentials on this machine."""
    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield boto3.client("iam")


def provider_at(days_from_now: int = 0) -> AWSProvider:
    """A provider whose clock runs `days_from_now` days ahead, to age access keys."""
    fixed_now = datetime.now(UTC) + timedelta(days=days_from_now)
    return AWSProvider(clock=lambda: fixed_now)


def findings_for(rule_id, findings):
    return {f.resource_name: f for f in findings if f.rule_id == rule_id}


def policy_doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def trust_doc(principal, condition=None):
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return policy_doc(stmt)


# -- AWS-IAM-001: over-permissive customer-managed policies ------------------------------------


def test_policy_wildcards_flagged_and_compliant_policies_ignored(iam):
    iam.create_policy(
        PolicyName="admin-star",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    )
    iam.create_policy(
        PolicyName="s3-full",
        PolicyDocument=policy_doc(
            {"Effect": "Allow", "Action": ["s3:*", "ec2:DescribeInstances"], "Resource": "*"}
        ),
    )
    iam.create_policy(
        PolicyName="read-only",
        PolicyDocument=policy_doc(
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}
        ),
    )
    iam.create_policy(
        PolicyName="deny-all",
        PolicyDocument=policy_doc({"Effect": "Deny", "Action": "*", "Resource": "*"}),
    )

    found = findings_for("AWS-IAM-001", provider_at().run_all_checks())

    assert set(found) == {"admin-star", "s3-full"}
    assert found["admin-star"].severity is Severity.CRITICAL
    assert found["s3-full"].severity is Severity.HIGH
    assert found["s3-full"].metadata["statements"][0]["wildcard_actions"] == ["s3:*"]
    assert found["admin-star"].resource_id.startswith("arn:aws:iam::")


def test_aws_managed_policies_are_not_scanned(iam):
    # AdministratorAccess (Action "*") exists in every account but is AWS-managed.
    assert findings_for("AWS-IAM-001", provider_at().run_all_checks()) == {}


# -- AWS-IAM-002: over-permissive role trust policies ------------------------------------------


def test_trust_policy_rules(iam):
    roles = {
        "public-star": trust_doc("*"),
        "public-aws-star": trust_doc({"AWS": "*"}),
        "cross-account-root": trust_doc({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"}),
        "cross-account-bare-id": trust_doc({"AWS": OTHER_ACCOUNT_ID}),
        "cross-account-with-external-id": trust_doc(
            {"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"},
            {"StringEquals": {"sts:ExternalId": "abc-123"}},
        ),
        "same-account-root": trust_doc({"AWS": f"arn:aws:iam::{MOTO_ACCOUNT_ID}:root"}),
        "specific-role": trust_doc({"AWS": f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role/deployer"}),
        "ec2-service": trust_doc({"Service": "ec2.amazonaws.com"}),
    }
    for name, doc in roles.items():
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=doc)

    found = findings_for("AWS-IAM-002", provider_at().run_all_checks())

    assert set(found) == {
        "public-star",
        "public-aws-star",
        "cross-account-root",
        "cross-account-bare-id",
    }
    assert found["public-star"].severity is Severity.CRITICAL
    assert found["public-aws-star"].severity is Severity.CRITICAL
    assert found["cross-account-root"].severity is Severity.HIGH
    assert found["cross-account-bare-id"].severity is Severity.HIGH


# -- AWS-IAM-003: console users without MFA ----------------------------------------------------


def test_console_users_without_mfa_flagged(iam):
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Sup3r-secret-pw!")

    iam.create_user(UserName="console-with-mfa")
    iam.create_login_profile(UserName="console-with-mfa", Password="Sup3r-secret-pw!")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="console-with-mfa")[
        "VirtualMFADevice"
    ]["SerialNumber"]
    iam.enable_mfa_device(
        UserName="console-with-mfa",
        SerialNumber=serial,
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    iam.create_user(UserName="api-only")  # no login profile

    found = findings_for("AWS-IAM-003", provider_at().run_all_checks())

    assert set(found) == {"console-no-mfa"}
    assert found["console-no-mfa"].severity is Severity.HIGH
    assert found["console-no-mfa"].resource_type == "IAMUser"


# -- AWS-IAM-004: stale or unused access keys --------------------------------------------------


@pytest.fixture
def key_user(iam):
    iam.create_user(UserName="key-user")
    key_id = iam.create_access_key(UserName="key-user")["AccessKey"]["AccessKeyId"]
    return iam, key_id


def test_fresh_key_not_flagged(key_user):
    assert findings_for("AWS-IAM-004", provider_at(days_from_now=10).run_all_checks()) == {}


def test_unused_key_older_than_30_days_is_medium(key_user):
    _, key_id = key_user
    found = findings_for("AWS-IAM-004", provider_at(days_from_now=45).run_all_checks())

    finding = found[f"key-user/{key_id}"]
    assert finding.severity is Severity.MEDIUM
    assert finding.metadata["last_used"] is None


def test_key_older_than_90_days_is_high(key_user):
    _, key_id = key_user
    found = findings_for("AWS-IAM-004", provider_at(days_from_now=100).run_all_checks())

    finding = found[f"key-user/{key_id}"]
    assert finding.severity is Severity.HIGH
    assert finding.metadata["age_days"] >= 100


def test_inactive_old_key_not_flagged(key_user):
    iam, key_id = key_user
    iam.update_access_key(UserName="key-user", AccessKeyId=key_id, Status="Inactive")

    assert findings_for("AWS-IAM-004", provider_at(days_from_now=100).run_all_checks()) == {}


# -- Provider output and CLI -------------------------------------------------------------------


def test_findings_sorted_most_severe_first(iam):
    iam.create_policy(
        PolicyName="s3-full",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}),
    )
    iam.create_policy(
        PolicyName="admin-star",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    )
    findings = provider_at().run_all_checks()

    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)
    assert all(f.provider == "aws" for f in findings)


def test_cli_json_output_and_fail_on(iam, capsys):
    iam.create_policy(
        PolicyName="s3-full",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}),
    )

    assert cli.main(["--output", "json", "--fail-on", "high"]) == cli.EXIT_THRESHOLD_MET
    findings = json.loads(capsys.readouterr().out)
    assert [(f["rule_id"], f["severity"]) for f in findings] == [("AWS-IAM-001", "HIGH")]

    assert cli.main(["--output", "json", "--fail-on", "CRITICAL"]) == cli.EXIT_OK
    assert cli.main(["--output", "json"]) == cli.EXIT_OK


def test_cli_azure_reports_not_implemented(capsys):
    assert cli.main(["--provider", "azure"]) == cli.EXIT_ERROR
    assert "v2" in capsys.readouterr().err
