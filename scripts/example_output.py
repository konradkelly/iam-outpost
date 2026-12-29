"""Regenerate docs/example-output.svg, the example in the README.

Usage: python scripts/example_output.py

Runs the real scanner on a made-up AWS account that moto mocks, so nothing reaches real AWS.
"""

import io
import json
import os
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import boto3
from moto import mock_aws
from rich.console import Console

from iam_outpost.models import Finding, Severity
from iam_outpost.providers.aws import AWSProvider
from iam_outpost.reporter import render_table
from iam_outpost.suppressions import Suppression, apply_suppressions

OUTPUT = Path(__file__).parent.parent / "docs" / "example-output.svg"
ACCOUNT = "arn:aws:iam::123456789012"
GITHUB = "token.actions.githubusercontent.com"
EXAMPLE_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # the one AWS uses in its documentation

ACCEPTED = Suppression(
    rule_id="AWS-IAM-005",
    resource_id=f"{ACCOUNT}:role/BreakGlassAdmin",
    resource_name="BreakGlassAdmin",
    severity=Severity.CRITICAL,
    reason="Emergency access role, reviewed by the security team",
    expires=date(2027, 6, 30),
)


def document(**statement: object) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **statement}]})


def create_account() -> str:
    """Fill the fake account and return the ID of its access key."""
    iam = boto3.client("iam")
    iam.create_role(
        RoleName="github-deploy",
        AssumeRolePolicyDocument=document(
            Principal={"Federated": f"{ACCOUNT}:oidc-provider/{GITHUB}"},
            Action="sts:AssumeRoleWithWebIdentity",
            Condition={"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}},
        ),
    )
    for role in ("BreakGlassAdmin", "report-builder"):
        iam.create_role(
            RoleName=role,
            AssumeRolePolicyDocument=document(
                Principal={"Service": "ec2.amazonaws.com"}, Action="sts:AssumeRole"
            ),
        )
    iam.attach_role_policy(
        RoleName="BreakGlassAdmin", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"
    )
    iam.put_role_policy(
        RoleName="report-builder",
        PolicyName="read-reports",
        PolicyDocument=document(Action="s3:*", Resource="*"),
    )
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Example-password-1")
    iam.create_user(UserName="backup-job")
    return iam.create_access_key(UserName="backup-job")["AccessKey"]["AccessKeyId"]


def scan() -> list[Finding]:
    key_id = create_account()
    # Run the scan 45 days from now, so the new access key counts as unused.
    now = datetime.now(UTC) + timedelta(days=45)
    provider = AWSProvider(clock=lambda: now)
    findings = provider.run_all_checks()
    if provider.errors:
        raise RuntimeError(f"the example scan is incomplete: {provider.errors}")
    for finding in findings:
        # moto makes up a new key ID each time. A fixed one keeps the image the same.
        finding.resource_name = finding.resource_name.replace(key_id, EXAMPLE_KEY_ID)
        finding.description = finding.description.replace(key_id, EXAMPLE_KEY_ID)
    return findings


def main() -> None:
    os.environ.pop("AWS_PROFILE", None)
    os.environ.pop("AWS_DEFAULT_PROFILE", None)
    os.environ |= {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        findings = scan()

    active, suppressed = apply_suppressions(findings, [ACCEPTED], today=date(2027, 1, 1))
    console = Console(
        record=True, width=135, file=io.StringIO(), force_terminal=True, color_system="truecolor"
    )
    render_table(active, suppressed, [], console)
    OUTPUT.parent.mkdir(exist_ok=True)
    svg = console.export_svg(title="iam_outpost --suppressions accepted.toml")
    OUTPUT.write_text(svg, encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
