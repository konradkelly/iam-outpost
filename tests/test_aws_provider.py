"""Offline tests for the AWS provider. moto mocks every AWS call; nothing reaches real AWS."""

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.client import BaseClient
from botocore.exceptions import ClientError
from moto import mock_aws

from iam_outpost import cli
from iam_outpost.models import Severity
from iam_outpost.providers.aws import (
    SELF_GRANTING_ACTIONS,
    TAKEOVER_ACTIONS,
    AWSProvider,
    _overlap,
    find_ec2_escalation,
    find_escalation_statements,
    find_lambda_escalation,
    find_risky_trust_statements,
    find_wildcard_statements,
)

MOTO_ACCOUNT_ID = "123456789012"  # moto's default account
OTHER_ACCOUNT_ID = "210987654321"
ADMINISTRATOR_ACCESS = "arn:aws:iam::aws:policy/AdministratorAccess"
IAM_FULL_ACCESS = "arn:aws:iam::aws:policy/IAMFullAccess"
POWER_USER_ACCESS = "arn:aws:iam::aws:policy/PowerUserAccess"


@pytest.fixture
def root_summary(monkeypatch):
    """What GetAccountSummary says about the root user. Secure, unless a test changes it.

    moto always says that the root user has no MFA, and leaves out whether it has a password.
    """
    values = {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1, "AccountPasswordPresent": 1}
    original = BaseClient._make_api_call

    def fake(self, operation_name, kwargs):
        response = original(self, operation_name, kwargs)
        if operation_name == "GetAccountSummary":
            response["SummaryMap"].update(values)
        return response

    monkeypatch.setattr(BaseClient, "_make_api_call", fake)
    return values


@pytest.fixture
def iam(monkeypatch, tmp_path, root_summary):
    """A mocked IAM client, isolated from any real AWS config or credentials on this machine."""
    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    # Without this setting moto has no AWS-managed policies, such as AdministratorAccess.
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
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
    iam.get_policy(PolicyArn=ADMINISTRATOR_ACCESS)
    assert findings_for("AWS-IAM-001", provider_at().run_all_checks()) == {}


def test_not_action_flagged_unless_it_grants_nothing(iam):
    statements = {
        "all-but-iam": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
        "deny-outside-list": {"Effect": "Deny", "NotAction": ["s3:GetObject"], "Resource": "*"},
        "excludes-everything": {"Effect": "Allow", "NotAction": "*", "Resource": "*"},
    }
    for name, statement in statements.items():
        iam.create_policy(PolicyName=name, PolicyDocument=policy_doc(statement))

    found = findings_for("AWS-IAM-001", provider_at().run_all_checks())

    assert set(found) == {"all-but-iam"}
    assert found["all-but-iam"].severity is Severity.HIGH
    assert "every action except iam:*" in found["all-but-iam"].description


@pytest.mark.parametrize(
    ("grant", "expected"),
    [
        ({"Action": "iam:*"}, ["CRITICAL"]),
        ({"Action": ["s3:GetObject", "IAM:*"]}, ["CRITICAL"]),
        ({"Action": "s3:*"}, ["HIGH"]),
        ({"Action": "iam:GetUser"}, []),
        ({"NotAction": "s3:*"}, ["CRITICAL"]),
        ({"NotAction": ["iam:CreateUser", "s3:*"]}, ["CRITICAL"]),
        ({"NotAction": ["IAM:*", "organizations:*"]}, ["HIGH"]),
    ],
)
def test_full_iam_control_is_critical(grant, expected):
    doc = {"Statement": {"Effect": "Allow", "Resource": "*", **grant}}
    assert [s["severity"] for s in find_wildcard_statements(doc)] == expected


def test_full_iam_control_is_explained(iam):
    iam.create_policy(
        PolicyName="iam-full",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "iam:*", "Resource": "*"}),
    )
    found = findings_for("AWS-IAM-001", provider_at().run_all_checks())
    assert found["iam-full"].severity is Severity.CRITICAL
    assert "enough to become an administrator" in found["iam-full"].description


def create_identity(iam, kind, name):
    """Create a "user", "group" or "role" and return its ARN."""
    kwargs = {f"{kind.title()}Name": name}
    if kind == "role":
        kwargs["AssumeRolePolicyDocument"] = trust_doc({"Service": "ec2.amazonaws.com"})
    return getattr(iam, f"create_{kind}")(**kwargs)[kind.title()]["Arn"]


@pytest.mark.parametrize("kind", ["user", "group", "role"])
def test_inline_policies(iam, kind):
    arn = create_identity(iam, kind, "app")
    actions = {"full": "*", "s3-full": "s3:*", "read-only": "s3:GetObject"}
    for policy_name, action in actions.items():
        getattr(iam, f"put_{kind}_policy")(
            **{f"{kind.title()}Name": "app"},
            PolicyName=policy_name,
            PolicyDocument=policy_doc({"Effect": "Allow", "Action": action, "Resource": "*"}),
        )

    found = findings_for("AWS-IAM-001", provider_at().run_all_checks())

    assert set(found) == {"app/full", "app/s3-full"}
    assert found["app/full"].severity is Severity.CRITICAL
    assert found["app/s3-full"].severity is Severity.HIGH
    assert found["app/full"].resource_type == "IAMInlinePolicy"
    assert found["app/full"].resource_id == arn


def test_managed_and_inline_findings_share_a_title(iam):
    """SARIF has one title per rule and severity, so it must fit both kinds of policy."""
    create_admin_policy(iam)
    create_identity(iam, "user", "app")
    iam.put_user_policy(
        UserName="app",
        PolicyName="full",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    )
    found = findings_for("AWS-IAM-001", provider_at().run_all_checks())

    assert set(found) == {"admin-star", "app/full"}
    assert len({f.title for f in found.values()}) == 1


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


OTHER_ROOT = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:root"
OTHER_ROLE = f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role"
GITHUB = "token.actions.githubusercontent.com"
GITHUB_SUB = f"{GITHUB}:sub"


def trust_severities(principal, condition):
    doc = json.loads(trust_doc(principal, condition))
    return [s["severity"] for s in find_risky_trust_statements(doc, MOTO_ACCOUNT_ID)]


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        # Limited to an organization or to named principals.
        ({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, []),
        ({"stringequals": {"AWS:principalorgid": ["o-abc123", "o-def456"]}}, []),
        ({"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc123/r-ab12/*"}}, []),
        ({"ArnLike": {"aws:PrincipalArn": f"{OTHER_ROLE}/deploy-*"}}, []),
        # Limited to an account: this one is fine, another one needs an ExternalId.
        ({"StringEquals": {"aws:PrincipalAccount": MOTO_ACCOUNT_ID}}, []),
        ({"StringEquals": {"aws:PrincipalAccount": OTHER_ACCOUNT_ID}}, ["HIGH"]),
        ({"ArnLike": {"aws:PrincipalArn": f"{OTHER_ROLE}/*"}}, ["HIGH"]),
        (
            {
                "StringEquals": {
                    "aws:PrincipalAccount": OTHER_ACCOUNT_ID,
                    "sts:ExternalId": "abc-123",
                }
            },
            [],
        ),
        # Conditions that look restrictive but let any account in.
        ({"StringLike": {"aws:PrincipalOrgID": "o-*"}}, ["CRITICAL"]),
        ({"StringLike": {"aws:PrincipalOrgID": ["o-abc123", "*"]}}, ["CRITICAL"]),
        ({"StringNotEquals": {"aws:PrincipalOrgID": "o-abc123"}}, ["CRITICAL"]),
        ({"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abc123"}}, ["CRITICAL"]),
        ({"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, ["CRITICAL"]),
        ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/deploy"}}, ["CRITICAL"]),
        ({"StringEquals": {"sts:ExternalId": "abc-123"}}, ["CRITICAL"]),
        ({"Bool": {"aws:MultiFactorAuthPresent": True}}, ["CRITICAL"]),
    ],
)
def test_public_trust_conditions(condition, expected):
    assert trust_severities("*", condition) == expected
    assert trust_severities({"AWS": "*"}, condition) == expected


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"StringEquals": {"sts:ExternalId": "abc-123"}}, []),
        ({"StringLike": {"sts:ExternalId": "customer-*"}}, []),
        ({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, []),
        ({"ArnEquals": {"aws:PrincipalArn": f"{OTHER_ROLE}/deploy"}}, []),
        ({"StringLike": {"sts:ExternalId": "*"}}, ["HIGH"]),
        ({"StringNotEquals": {"sts:ExternalId": "abc-123"}}, ["HIGH"]),
        ({"StringEqualsIfExists": {"sts:ExternalId": "abc-123"}}, ["HIGH"]),
        ({"StringEquals": {"aws:PrincipalAccount": OTHER_ACCOUNT_ID}}, ["HIGH"]),
    ],
)
def test_cross_account_trust_conditions(condition, expected):
    assert trust_severities({"AWS": OTHER_ROOT}, condition) == expected


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"StringEquals": {GITHUB_SUB: "repo:my-org/app:ref:refs/heads/main"}}, []),
        ({"StringLike": {GITHUB_SUB: "repo:my-org/*"}}, []),
        ({"StringLike": {f"{GITHUB}:job_workflow_ref": "my-org/ci/*"}}, []),
        (None, ["CRITICAL"]),
        ({"StringEquals": {f"{GITHUB}:aud": "sts.amazonaws.com"}}, ["CRITICAL"]),
        ({"StringLike": {GITHUB_SUB: "repo:*"}}, ["CRITICAL"]),
        ({"StringLike": {GITHUB_SUB: "repo:my-org*"}}, ["CRITICAL"]),
        ({"StringLike": {GITHUB_SUB: ["repo:my-org/*", "repo:*/app:*"]}}, ["CRITICAL"]),
        ({"StringEqualsIfExists": {GITHUB_SUB: "repo:my-org/app:*"}}, ["CRITICAL"]),
    ],
)
def test_github_oidc_trust_conditions(condition, expected):
    provider = f"arn:aws:iam::{MOTO_ACCOUNT_ID}:oidc-provider/{GITHUB}"
    assert trust_severities({"Federated": provider}, condition) == expected


def test_other_federated_providers():
    def severities(issuer, condition=None):
        provider = f"arn:aws:iam::{MOTO_ACCOUNT_ID}:{issuer}"
        return trust_severities({"Federated": provider}, condition)

    pulumi = "oidc-provider/api.pulumi.com/oidc"  # the issuer has a path, and the claim is aud
    assert severities(pulumi) == ["CRITICAL"]
    assert severities(pulumi, {"StringEquals": {"api.pulumi.com/oidc:aud": "my-org"}}) == []
    assert trust_severities({"Federated": "cognito-identity.amazonaws.com"}, None) == ["CRITICAL"]
    # Providers that belong to one customer.
    assert severities("oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC") == []
    assert severities("saml-provider/okta") == []


def test_github_role_without_sub_is_reported(iam):
    provider = f"arn:aws:iam::{MOTO_ACCOUNT_ID}:oidc-provider/{GITHUB}"
    iam.create_role(
        RoleName="github-open", AssumeRolePolicyDocument=trust_doc({"Federated": provider})
    )

    found = findings_for("AWS-IAM-002", provider_at().run_all_checks())

    assert found["github-open"].severity is Severity.CRITICAL
    assert f"Any customer of {GITHUB}" in found["github-open"].description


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


# -- AWS-IAM-005, 006 and 008: attached AWS-managed policies with broad access -----------------


@pytest.mark.parametrize("kind", ["user", "group", "role"])
@pytest.mark.parametrize(
    ("rule_id", "severity", "managed_policy", "other_policy"),
    [
        ("AWS-IAM-005", Severity.CRITICAL, ADMINISTRATOR_ACCESS, IAM_FULL_ACCESS),
        ("AWS-IAM-006", Severity.CRITICAL, IAM_FULL_ACCESS, POWER_USER_ACCESS),
        ("AWS-IAM-008", Severity.HIGH, POWER_USER_ACCESS, ADMINISTRATOR_ACCESS),
    ],
)
def test_broad_policy_attachments(iam, kind, rule_id, severity, managed_policy, other_policy):
    lookalike = iam.create_policy(
        PolicyName=managed_policy.split("/")[-1],
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}),
    )["Policy"]["Arn"]
    policies = {
        "broad": managed_policy,
        "other-rule": other_policy,
        "reader": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        "own-policy": lookalike,
        "similar-name": "arn:aws:iam::aws:policy/AmazonCognitoPowerUser",
    }
    arns = {}
    for name, policy_arn in policies.items():
        arns[name] = create_identity(iam, kind, name)
        getattr(iam, f"attach_{kind}_policy")(
            **{f"{kind.title()}Name": name}, PolicyArn=policy_arn
        )

    found = findings_for(rule_id, provider_at().run_all_checks())

    assert set(found) == {"broad"}
    assert found["broad"].severity is severity
    assert found["broad"].resource_type == f"IAM{kind.title()}"
    assert found["broad"].resource_id == arns["broad"]


# -- AWS-IAM-007: privilege escalation ---------------------------------------------------------

ACCOUNT_ARN = f"arn:aws:iam::{MOTO_ACCOUNT_ID}"
ALICE = f"{ACCOUNT_ARN}:user/team/alice"
OWN_USER = "arn:aws:iam::*:user/${aws:username}"


def escalation(action, resource="*", condition=None, holder=ALICE):
    """Severity and actions found in a policy with one statement, or None."""
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    if condition:
        statement["Condition"] = condition
    risky = find_escalation_statements({"Statement": statement}, holder)
    return (risky[0]["severity"], risky[0]["actions"]) if risky else None


def test_escalation_actions_exist(iam):
    actions = {f"iam:{name}" for name in iam.meta.service_model.operation_names}
    assert set(SELF_GRANTING_ACTIONS | TAKEOVER_ACTIONS) <= actions


@pytest.mark.parametrize("action", SELF_GRANTING_ACTIONS)
def test_self_granting_actions_are_critical(action):
    assert escalation(action) == ("CRITICAL", [action])


@pytest.mark.parametrize("action", TAKEOVER_ACTIONS)
def test_takeover_actions_are_high(action):
    assert escalation(action) == ("HIGH", [action])


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("IAM:putuserpolicy", ["iam:PutUserPolicy"]),
        ("iam:Put*", ["iam:PutGroupPolicy", "iam:PutRolePolicy", "iam:PutUserPolicy"]),
        ("iam:*LoginProfile", ["iam:CreateLoginProfile", "iam:UpdateLoginProfile"]),
        ("iam:Create?ccessKey", ["iam:CreateAccessKey"]),
        (["s3:*", "iam:AddUserToGroup"], ["iam:AddUserToGroup"]),
        (["iam:Get*", "iam:List*", "iam:CreateUser", "iam:PassRole"], None),
        # AWS-IAM-001 already reports these as CRITICAL.
        ("*", None),
        ("iam:*", None),
    ],
)
def test_escalation_action_patterns(action, expected):
    found = escalation(action)
    assert (found and found[1]) == expected


@pytest.mark.parametrize(
    ("action", "resource", "holder", "is_flagged"),
    [
        # Every resource of the right type.
        ("iam:PutUserPolicy", "arn:aws:iam::*:user/*", ALICE, True),
        ("iam:PutUserPolicy", ["arn:aws:s3:::b", f"{ACCOUNT_ARN}:*"], ALICE, True),
        # Another type, another account, or only some names.
        ("iam:PutUserPolicy", f"{ACCOUNT_ARN}:role/*", ALICE, False),
        ("iam:PutUserPolicy", f"arn:aws:iam::{OTHER_ACCOUNT_ID}:user/*", ALICE, False),
        ("iam:PutUserPolicy", f"{ACCOUNT_ARN}:user/app-*", ALICE, False),
        ("iam:PutUserPolicy", f"{ACCOUNT_ARN}:user/bob", ALICE, False),
        # Your own user, role, group or policy.
        ("iam:PutUserPolicy", ALICE, ALICE, True),
        ("iam:PutUserPolicy", f"{ACCOUNT_ARN}:user/team/*", ALICE, True),
        ("iam:PutUserPolicy", OWN_USER, ALICE, True),
        ("iam:PutUserPolicy", OWN_USER, f"{ACCOUNT_ARN}:policy/self-service", True),
        ("iam:PutUserPolicy", OWN_USER, f"{ACCOUNT_ARN}:role/app", False),
        ("iam:PutRolePolicy", f"{ACCOUNT_ARN}:role/app", f"{ACCOUNT_ARN}:role/app", True),
        ("iam:PutGroupPolicy", f"{ACCOUNT_ARN}:group/dev", f"{ACCOUNT_ARN}:group/dev", True),
        ("iam:CreatePolicyVersion", f"{ACCOUNT_ARN}:policy/p", f"{ACCOUNT_ARN}:policy/p", True),
        # Managing your own credentials is normal, and AWS recommends allowing it.
        ("iam:CreateAccessKey", OWN_USER, ALICE, False),
        ("iam:UpdateLoginProfile", ALICE, ALICE, False),
        # Other partitions, such as AWS GovCloud.
        (
            "iam:PutUserPolicy",
            "arn:aws-us-gov:iam::*:user/*",
            f"arn:aws-us-gov:iam::{MOTO_ACCOUNT_ID}:user/alice",
            True,
        ),
    ],
)
def test_escalation_resources(action, resource, holder, is_flagged):
    assert (escalation(action, resource, holder=holder) is not None) == is_flagged


def test_escalation_with_not_resource():
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "NotResource": ALICE}
    assert find_escalation_statements({"Statement": statement}, ALICE)


def test_denied_escalation_action_is_not_flagged():
    statement = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": "*"}
    assert find_escalation_statements({"Statement": statement}, ALICE) == []


@pytest.mark.parametrize(
    ("condition", "is_flagged"),
    [
        # Limits which policies can be attached.
        ({"ArnEquals": {"iam:PolicyARN": f"{ACCOUNT_ARN}:policy/app-read"}}, False),
        ({"ArnLike": {"iam:PolicyARN": f"{ACCOUNT_ARN}:policy/app-*"}}, False),
        ({"ArnEquals": {"iam:PolicyARN": ADMINISTRATOR_ACCESS}}, True),
        ({"ArnLike": {"iam:PolicyARN": "arn:aws:iam::aws:policy/*"}}, True),
        ({"ArnNotEquals": {"iam:PolicyARN": ADMINISTRATOR_ACCESS}}, True),
        # Requires a permissions boundary.
        ({"StringEquals": {"iam:PermissionsBoundary": f"{ACCOUNT_ARN}:policy/limit"}}, False),
        ({"StringLike": {"iam:PermissionsBoundary": "arn:aws:iam::*:policy/limit"}}, False),
        ({"StringLike": {"iam:PermissionsBoundary": "*"}}, True),
        # Limits which users can be changed.
        ({"StringEquals": {"iam:ResourceTag/team": "web"}}, False),
        ({"StringLike": {"aws:ResourceTag/team": "*"}}, True),
        # Limits when or how, but not what.
        ({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, True),
        ({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, True),
    ],
)
def test_escalation_conditions(condition, is_flagged):
    assert (escalation("iam:AttachUserPolicy", condition=condition) is not None) == is_flagged


def test_privilege_escalation_findings(iam):
    managed = {
        "helpdesk": {"Action": "iam:UpdateLoginProfile", "Resource": "*"},
        "own-keys": {"Action": "iam:*AccessKey*", "Resource": OWN_USER},
    }
    for name, grant in managed.items():
        iam.create_policy(
            PolicyName=name, PolicyDocument=policy_doc({"Effect": "Allow", **grant})
        )
    arn = create_identity(iam, "role", "deploy")
    iam.put_role_policy(
        RoleName="deploy",
        PolicyName="self-edit",
        PolicyDocument=policy_doc(
            {"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": arn}
        ),
    )

    findings = provider_at().run_all_checks()
    found = findings_for("AWS-IAM-007", findings)

    assert len(findings) == 2  # and nothing from the other rules
    assert set(found) == {"helpdesk", "deploy/self-edit"}
    assert found["helpdesk"].severity is Severity.HIGH
    assert "attached to 0 identities" in found["helpdesk"].description
    assert found["deploy/self-edit"].severity is Severity.CRITICAL
    assert found["deploy/self-edit"].resource_id == arn
    assert "iam:PutRolePolicy, which can be used to gain" in found["deploy/self-edit"].description


# -- AWS-IAM-009: running code as another role through Lambda -----------------------------------

FUNCTIONS = f"arn:aws:lambda:us-east-1:{MOTO_ACCOUNT_ID}:function"
ANY_REGION = f"arn:aws:lambda:*:{MOTO_ACCOUNT_ID}:function"
PASS_ANY_ROLE = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
CREATE_AND_INVOKE = {
    "Effect": "Allow",
    "Action": ["lambda:CreateFunction", "lambda:InvokeFunction"],
    "Resource": "*",
}
LAMBDA_FULL_ACCESS = "arn:aws:iam::aws:policy/AWSLambda_FullAccess"


def lambda_actions(*statements, holder=ALICE):
    """The actions that make up the combination when each statement is in its own policy."""
    policies = [(f"policy-{i}", {"Statement": s}) for i, s in enumerate(statements)]
    return [grant["action"] for grant in find_lambda_escalation(policies, holder)]


def allow(action, resource="*", condition=None):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    return statement | ({"Condition": condition} if condition else {})


@pytest.mark.parametrize(
    "run_action",
    ["lambda:InvokeFunction", "lambda:AddPermission", "lambda:CreateEventSourceMapping"],
)
def test_lambda_combination_needs_all_three_permissions(run_action):
    combination = ["iam:PassRole", "lambda:CreateFunction", run_action]
    statements = [allow(action) for action in combination]

    assert lambda_actions(*statements) == combination
    for missing in range(3):
        assert lambda_actions(*(s for i, s in enumerate(statements) if i != missing)) == []


@pytest.mark.parametrize(
    ("resource", "condition", "is_flagged"),
    [
        (f"{ACCOUNT_ARN}:role/*", None, True),
        (f"{ACCOUNT_ARN}:role/lambda-basic", None, False),
        (f"{ACCOUNT_ARN}:role/app-*", None, False),
        (f"arn:aws:iam::{OTHER_ACCOUNT_ID}:role/*", None, False),
        ("*", {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}, True),
        ("*", {"StringLike": {"iam:PassedToService": "*.amazonaws.com"}}, True),
        ("*", {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}, False),
        ("*", {"StringEquals": {"iam:PassedToService": "*.amazonaws.com"}}, False),
        # AWS says not to rely on role tags to limit iam:PassRole.
        ("*", {"StringEquals": {"iam:ResourceTag/team": "web"}}, True),
        # iam:PassRole doesn't support this key, so the condition denies it.
        ("*", {"ArnEquals": {"iam:PolicyARN": ADMINISTRATOR_ACCESS}}, False),
    ],
)
def test_lambda_combination_pass_role_limits(resource, condition, is_flagged):
    found = lambda_actions(allow("iam:PassRole", resource, condition), CREATE_AND_INVOKE)
    assert bool(found) == is_flagged


@pytest.mark.parametrize(
    ("create_on", "run_action", "run_on", "is_flagged"),
    [
        # The holder can name the new function to suit both permissions.
        (f"{FUNCTIONS}:app-*", "lambda:InvokeFunction", f"{FUNCTIONS}:app-*", True),
        (f"{FUNCTIONS}:app-*", "lambda:InvokeFunction", f"{FUNCTIONS}:*-dev", True),
        (f"{FUNCTIONS}:app", "lambda:InvokeFunction", "*", True),
        (f"{FUNCTIONS}:app-*", "lambda:InvokeFunction", f"{FUNCTIONS}:web-*", False),
        # The same with any region. A "*" there doesn't reach into the function's name.
        (f"{ANY_REGION}:app-*", "lambda:InvokeFunction", f"{ANY_REGION}:app-*", True),
        (f"{ANY_REGION}:app-*", "lambda:InvokeFunction", f"{FUNCTIONS}:app-1", True),
        (f"{ANY_REGION}:app-*", "lambda:InvokeFunction", f"{ANY_REGION}:web-*", False),
        ("*", "lambda:InvokeFunction", f"{ANY_REGION.removesuffix('function')}layer:*", False),
        ("arn:aws:lambda:*", "lambda:InvokeFunction", "arn:aws:lambda*", True),
        ("arn:aws:s3:::*", "lambda:InvokeFunction", "*", False),
        ("*", "lambda:InvokeFunction", f"{ACCOUNT_ARN}:role/*", False),
        # This one is only allowed on "*".
        (f"{FUNCTIONS}:app-*", "lambda:CreateEventSourceMapping", "*", True),
        ("*", "lambda:CreateEventSourceMapping", f"{FUNCTIONS}:*", False),
    ],
)
def test_lambda_combination_function_names(create_on, run_action, run_on, is_flagged):
    found = lambda_actions(
        PASS_ANY_ROLE, allow("lambda:CreateFunction", create_on), allow(run_action, run_on)
    )
    assert bool(found) == is_flagged


def test_lambda_combination_other_statement_forms():
    everything_but_iam = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
    not_resource = {"Effect": "Allow", "Action": "iam:PassRole", "NotResource": ALICE}
    passed_to_lambda = {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}

    assert lambda_actions(PASS_ANY_ROLE, everything_but_iam)
    assert lambda_actions(not_resource, allow("LAMBDA:*"))
    assert lambda_actions(PASS_ANY_ROLE | {"Effect": "Deny"}, CREATE_AND_INVOKE) == []
    # The Lambda actions don't support iam:PassedToService, so here the condition denies them.
    assert lambda_actions(allow(["iam:PassRole", "lambda:*"], "*", passed_to_lambda)) == []


def test_lambda_combination_leaves_out_administrators():
    assert lambda_actions(allow("*")) == []
    assert lambda_actions(PASS_ANY_ROLE, CREATE_AND_INVOKE, allow("iam:*")) == []
    # "*" on a bucket doesn't make anyone an administrator, and "*" with a condition only does for
    # some requests. AWS's AWSMcpServiceActionsFullAccess has this one.
    mcp_only = allow("*", "*", {"Bool": {"aws:IsMcpServiceAction": "true"}})
    assert lambda_actions(PASS_ANY_ROLE, CREATE_AND_INVOKE, allow("*", "arn:aws:s3:::bucket/*"))
    assert lambda_actions(PASS_ANY_ROLE, CREATE_AND_INVOKE, mcp_only)
    assert lambda_actions(mcp_only) == []


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("*", "", True),
        ("app-*", "*-dev", True),
        ("app-*", "web-*", False),
        ("a?c", "ab*", True),
        ("a?", "a", False),
        ("a*b*c", "a*c", True),
        ("abc", "abc", True),
        ("abc", "abd", False),
    ],
)
def test_overlap(a, b, expected):
    assert _overlap(a, b) is expected
    assert _overlap(b, a) is expected


def put_policy(iam, kind, name, policy_name, *statements):
    put = getattr(iam, f"put_{kind}_policy")
    put(
        **{f"{kind.title()}Name": name},
        PolicyName=policy_name,
        PolicyDocument=policy_doc(*statements),
    )


def test_lambda_combination_across_policies(iam):
    """An inline, a customer-managed and an AWS-managed policy are checked together."""
    arn = create_identity(iam, "role", "deploy")
    managed = iam.create_policy(
        PolicyName="pass-roles", PolicyDocument=policy_doc(PASS_ANY_ROLE)
    )["Policy"]["Arn"]
    iam.attach_role_policy(RoleName="deploy", PolicyArn=managed)
    put_policy(iam, "role", "deploy", "run", CREATE_AND_INVOKE)
    # AWS's own policy has the whole combination.
    create_identity(iam, "role", "lambda-admin")
    iam.attach_role_policy(RoleName="lambda-admin", PolicyArn=LAMBDA_FULL_ACCESS)
    # Only part of it.
    create_identity(iam, "role", "passer")
    iam.attach_role_policy(RoleName="passer", PolicyArn=managed)

    findings = provider_at().run_all_checks()
    found = findings_for("AWS-IAM-009", findings)

    assert len(findings) == 2  # and nothing from the other rules
    assert set(found) == {"deploy", "lambda-admin"}
    assert found["deploy"].severity is Severity.HIGH
    assert found["deploy"].resource_type == "IAMRole"
    assert found["deploy"].resource_id == arn
    assert "iam:PassRole (in pass-roles)" in found["deploy"].description
    assert "lambda:InvokeFunction (in run)" in found["deploy"].description


def test_lambda_combination_through_groups(iam):
    groups = {
        "all": [PASS_ANY_ROLE, CREATE_AND_INVOKE],
        "passers": [PASS_ANY_ROLE],
        "admins": [allow("*")],
    }
    for name, statements in groups.items():
        iam.create_group(GroupName=name)
        put_policy(iam, "group", name, f"{name}-policy", *statements)
    users = {
        "in-flagged-group": ("all", []),  # the finding for the group is enough
        "also-own": ("all", [PASS_ANY_ROLE, CREATE_AND_INVOKE]),
        "split": ("passers", [CREATE_AND_INVOKE]),
        "passer-only": ("passers", []),
        "admin": ("admins", [PASS_ANY_ROLE, CREATE_AND_INVOKE]),
    }
    for name, (group, statements) in users.items():
        iam.create_user(UserName=name)
        iam.add_user_to_group(GroupName=group, UserName=name)
        if statements:
            put_policy(iam, "user", name, "own-policy", *statements)

    found = findings_for("AWS-IAM-009", provider_at().run_all_checks())

    assert set(found) == {"all", "also-own", "split"}
    assert found["all"].description.startswith("Every member of group all ")
    assert "passers-policy" in found["split"].description
    assert "all-policy" not in found["also-own"].description


def test_lambda_combination_ignores_service_linked_roles(iam):
    iam.create_role(
        RoleName="AWSServiceRoleForExample",
        Path="/aws-service-role/example.amazonaws.com/",
        AssumeRolePolicyDocument=trust_doc({"Service": "example.amazonaws.com"}),
    )
    iam.attach_role_policy(RoleName="AWSServiceRoleForExample", PolicyArn=LAMBDA_FULL_ACCESS)
    assert provider_at().run_all_checks() == []


def test_unreadable_aws_managed_policy_is_recorded_once_per_rule(iam, fail_call):
    for name in ("one", "two"):
        create_identity(iam, "user", name)
        iam.attach_user_policy(UserName=name, PolicyArn=LAMBDA_FULL_ACCESS)
    fail_call("GetPolicy")
    assert scan(provider_at()) == (
        [],
        [
            ("AWS-IAM-009", "GetPolicy", LAMBDA_FULL_ACCESS),
            ("AWS-IAM-010", "GetPolicy", LAMBDA_FULL_ACCESS),
        ],
    )


# -- AWS-IAM-010: running code as another role through EC2 --------------------------------------

EC2 = f"arn:aws:ec2:*:{MOTO_ACCOUNT_ID}"
ANY_PROFILE = f"{ACCOUNT_ARN}:instance-profile/*"


def ec2_actions(*statements):
    policies = [(f"policy-{i}", {"Statement": s}) for i, s in enumerate(statements)]
    return [grant["action"] for grant in find_ec2_escalation(policies, ALICE)]


@pytest.mark.parametrize("launch", ["ec2:RunInstances", "ec2:RequestSpotInstances"])
def test_ec2_combination_needs_both_permissions(launch):
    assert ec2_actions(PASS_ANY_ROLE, allow(launch)) == ["iam:PassRole", launch]
    assert ec2_actions(PASS_ANY_ROLE) == []
    assert ec2_actions(allow(launch)) == []
    assert ec2_actions(PASS_ANY_ROLE, allow("ec2:StartInstances")) == []


def test_ec2_combination_with_ec2_wildcard():
    found = ["iam:PassRole", "ec2:RunInstances", "ec2:RequestSpotInstances"]
    assert ec2_actions(PASS_ANY_ROLE, allow("ec2:*")) == found
    one_role = allow("iam:PassRole", f"{ACCOUNT_ARN}:role/web-server")
    assert ec2_actions(one_role, allow("ec2:*")) == []


@pytest.mark.parametrize(
    ("resources", "is_flagged"),
    [
        (["image/*", "instance/*", "network-interface/*", "subnet/*"], True),
        # The holder picks the image and subnet, so one of each is enough.
        (["image/ami-1", "instance/*", "network-interface/*", "subnet/subnet-1"], True),
        # Each of the four is needed.
        (["instance/*", "network-interface/*", "subnet/*"], False),
        (["image/*", "network-interface/*", "subnet/*"], False),
        (["image/*", "instance/*", "subnet/*"], False),
        (["image/*", "instance/*", "network-interface/*"], False),
        # An existing instance, not a new one.
        (["image/*", "instance/i-1", "network-interface/*", "subnet/*"], False),
    ],
)
def test_ec2_combination_launch_resources(resources, is_flagged):
    arns = [
        f"arn:aws:ec2:us-east-1::{r}" if r.startswith("image/") else f"{EC2}:{r}"
        for r in resources
    ]
    assert bool(ec2_actions(PASS_ANY_ROLE, allow("ec2:RunInstances", arns))) == is_flagged
    # The same when each is in a statement of its own.
    split = [allow("ec2:RunInstances", arn) for arn in arns]
    assert bool(ec2_actions(PASS_ANY_ROLE, *split)) == is_flagged


@pytest.mark.parametrize(
    ("pass_condition", "launch_condition", "is_flagged"),
    [
        ({"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}, None, True),
        ({"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}, None, False),
        # Limits which roles a new instance can have.
        (None, {"ArnLike": {"ec2:InstanceProfile": ANY_PROFILE}}, True),
        (None, {"ArnLike": {"ec2:InstanceProfile": f"{ACCOUNT_ARN}:instance-profile/web"}}, False),
        (None, {"ArnEquals": {"ec2:InstanceProfile": f"{ANY_PROFILE[:-1]}web-*"}}, False),
        # Limits the instance, but not its role.
        (None, {"StringEquals": {"ec2:InstanceType": "t3.micro"}}, True),
        # ec2:RunInstances doesn't support this key, so the condition denies it.
        (None, {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}, False),
    ],
)
def test_ec2_combination_conditions(pass_condition, launch_condition, is_flagged):
    found = ec2_actions(
        allow("iam:PassRole", "*", pass_condition), allow("ec2:RunInstances", "*", launch_condition)
    )
    assert bool(found) == is_flagged


def test_lambda_and_ec2_combinations_are_separate_findings(iam):
    run_instances = allow("ec2:RunInstances")
    roles = {
        "ec2-only": [PASS_ANY_ROLE, run_instances],
        "lambda-only": [PASS_ANY_ROLE, CREATE_AND_INVOKE],
        "both": [PASS_ANY_ROLE, run_instances, CREATE_AND_INVOKE],
        "admin": [allow("*")],
    }
    for name, statements in roles.items():
        create_identity(iam, "role", name)
        for i, statement in enumerate(statements):
            put_policy(iam, "role", name, f"{name}-{i}", statement)

    findings = provider_at().run_all_checks()
    found = findings_for("AWS-IAM-010", findings)

    assert set(found) == {"ec2-only", "both"}
    assert set(findings_for("AWS-IAM-009", findings)) == {"lambda-only", "both"}
    assert found["both"].severity is Severity.HIGH
    assert found["both"].title == "Can run code as another role through EC2"
    assert found["both"].description == (
        "Role both can start an EC2 instance with any role that EC2 can use, and run code with "
        "that role's permissions. "
        "Allowed by iam:PassRole (in both-0), ec2:RunInstances (in both-1)."
    )


# -- AWS-IAM-011 and 012: the root user --------------------------------------------------------


@pytest.mark.parametrize(
    ("access_keys", "mfa", "password", "expected"),
    [
        (0, 1, 1, []),
        (1, 1, 1, ["AWS-IAM-011"]),
        (0, 0, 1, ["AWS-IAM-012"]),
        (1, 0, 1, ["AWS-IAM-011", "AWS-IAM-012"]),
        # A member account of an AWS organization, with its root password removed.
        (0, 0, 0, []),
        (1, 0, 0, ["AWS-IAM-011"]),
    ],
)
def test_root_user(iam, root_summary, access_keys, mfa, password, expected):
    root_summary.update(
        AccountAccessKeysPresent=access_keys, AccountMFAEnabled=mfa, AccountPasswordPresent=password
    )

    findings = provider_at().run_all_checks()

    assert [f.rule_id for f in findings] == expected
    for finding in findings:
        assert finding.severity is Severity.CRITICAL
        assert finding.resource_type == "IAMRootUser"
        assert finding.resource_name == "root"
        assert finding.resource_id == f"arn:aws:iam::{MOTO_ACCOUNT_ID}:root"


def test_root_password_is_assumed_if_aws_does_not_say(iam, root_summary):
    root_summary["AccountMFAEnabled"] = 0
    del root_summary["AccountPasswordPresent"]
    assert set(findings_for("AWS-IAM-012", provider_at().run_all_checks())) == {"root"}


def test_root_finding_uses_the_partition_of_the_account(iam, root_summary, monkeypatch):
    root_summary["AccountAccessKeysPresent"] = 1
    provider = provider_at()
    arn = f"arn:aws-us-gov:sts::{MOTO_ACCOUNT_ID}:assumed-role/audit/session"
    monkeypatch.setattr(provider, "_caller", {"Account": MOTO_ACCOUNT_ID, "Arn": arn})

    (finding,) = provider.check_root_access_keys()

    assert finding.resource_id == f"arn:aws-us-gov:iam::{MOTO_ACCOUNT_ID}:root"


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
    output = json.loads(capsys.readouterr().out)
    assert [(f["rule_id"], f["severity"]) for f in output["findings"]] == [("AWS-IAM-001", "HIGH")]
    assert output["complete"] is True
    assert output["errors"] == []

    assert cli.main(["--output", "json", "--fail-on", "CRITICAL"]) == cli.EXIT_OK
    assert cli.main(["--output", "json"]) == cli.EXIT_OK


def test_cli_azure_reports_not_implemented(capsys):
    assert cli.main(["--provider", "azure"]) == cli.EXIT_ERROR
    assert "v2" in capsys.readouterr().err


# -- Incomplete scans --------------------------------------------------------------------------


@pytest.fixture
def fail_call(monkeypatch):
    """Make one IAM or STS operation fail, as it would without permission to call it."""

    def install(operation, code="AccessDenied"):
        original = BaseClient._make_api_call

        def fake(self, operation_name, kwargs):
            if operation_name == operation:
                raise ClientError({"Error": {"Code": code, "Message": "simulated"}}, operation_name)
            return original(self, operation_name, kwargs)

        monkeypatch.setattr(BaseClient, "_make_api_call", fake)

    return install


def scan(provider):
    findings = provider.run_all_checks()
    return findings, [(e.rule_id, e.operation, e.resource_id) for e in provider.errors]


def create_admin_policy(iam):
    return iam.create_policy(
        PolicyName="admin-star",
        PolicyDocument=policy_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    )["Policy"]["Arn"]


def test_complete_scan_records_no_errors(key_user):
    provider = provider_at(days_from_now=45)
    _, errors = scan(provider)
    assert errors == []


def test_unreadable_policy_is_recorded(iam, fail_call):
    arn = create_admin_policy(iam)
    fail_call("GetPolicyVersion")

    # Every rule that checks policies may have missed something.
    findings, errors = scan(provider_at())
    assert findings == []
    assert errors == [
        ("AWS-IAM-001", "GetPolicyVersion", arn),
        ("AWS-IAM-007", "GetPolicyVersion", arn),
        ("AWS-IAM-009", "GetPolicyVersion", arn),
        ("AWS-IAM-010", "GetPolicyVersion", arn),
    ]


def test_failed_listing_does_not_stop_other_rules(iam, fail_call):
    # One violation for a rule that runs before the role rule, and one for a rule that runs after.
    create_admin_policy(iam)
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Sup3r-secret-pw!")
    fail_call("ListRoles")

    findings, errors = scan(provider_at())

    assert [f.resource_name for f in findings] == ["admin-star", "console-no-mfa"]
    assert errors == [("AWS-IAM-002", "ListRoles", None)]


def test_failed_user_listing_is_recorded_for_both_user_rules(iam, fail_call):
    fail_call("ListUsers")
    _, errors = scan(provider_at())
    assert errors == [("AWS-IAM-003", "ListUsers", None), ("AWS-IAM-004", "ListUsers", None)]


def test_failed_identity_listing_is_recorded_for_every_policy_rule(iam, fail_call):
    create_admin_policy(iam)
    fail_call("GetAccountAuthorizationDetails")

    findings, errors = scan(provider_at())

    # Customer-managed policies are read with other calls, so they are still checked.
    assert [f.resource_name for f in findings] == ["admin-star"]
    assert errors == [
        ("AWS-IAM-001", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-005", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-006", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-007", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-008", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-009", "GetAccountAuthorizationDetails", None),
        ("AWS-IAM-010", "GetAccountAuthorizationDetails", None),
    ]


def test_findings_before_a_failed_page_are_kept(iam, monkeypatch):
    create_admin_policy(iam)
    original = BaseClient._make_api_call

    def fail_second_page(self, operation_name, kwargs):
        if operation_name != "ListPolicies":
            return original(self, operation_name, kwargs)
        if "Marker" in kwargs:
            raise ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, operation_name)
        return original(self, operation_name, kwargs) | {"IsTruncated": True, "Marker": "page-2"}

    monkeypatch.setattr(BaseClient, "_make_api_call", fail_second_page)

    findings, errors = scan(provider_at())

    assert [f.resource_name for f in findings] == ["admin-star"]
    assert errors == [
        ("AWS-IAM-001", "ListPolicies", None),
        ("AWS-IAM-007", "ListPolicies", None),
        ("AWS-IAM-009", "ListPolicies", None),
        ("AWS-IAM-010", "ListPolicies", None),
    ]


@pytest.mark.parametrize("operation", ["GetLoginProfile", "ListMFADevices"])
def test_unreadable_console_user_is_recorded_not_flagged(iam, fail_call, operation):
    arn = iam.create_user(UserName="console")["User"]["Arn"]
    iam.create_login_profile(UserName="console", Password="Sup3r-secret-pw!")
    fail_call(operation)

    assert scan(provider_at()) == ([], [("AWS-IAM-003", operation, arn)])


def test_unreadable_access_key_list_is_recorded(key_user, fail_call):
    iam, _ = key_user
    arn = iam.get_user(UserName="key-user")["User"]["Arn"]
    fail_call("ListAccessKeys")

    assert scan(provider_at(days_from_now=100)) == ([], [("AWS-IAM-004", "ListAccessKeys", arn)])


def test_unknown_last_use_is_not_reported_as_never_used(key_user, fail_call):
    _, key_id = key_user
    fail_call("GetAccessKeyLastUsed")
    expected_errors = [("AWS-IAM-004", "GetAccessKeyLastUsed", key_id)]

    assert scan(provider_at(days_from_now=45)) == ([], expected_errors)

    # Past 90 days the key's age alone is a finding, whatever its last use.
    findings, errors = scan(provider_at(days_from_now=100))
    assert [f.severity for f in findings] == [Severity.HIGH]
    assert "last_used" not in findings[0].metadata
    assert errors == expected_errors


def test_unknown_account_id_is_recorded(iam, fail_call):
    fail_call("GetCallerIdentity")
    _, errors = scan(provider_at())
    assert errors == [("AWS-IAM-002", "GetCallerIdentity", None)]


def test_unreadable_account_summary_is_recorded_for_both_root_rules(iam, fail_call):
    fail_call("GetAccountSummary")
    assert scan(provider_at()) == (
        [],
        [("AWS-IAM-011", "GetAccountSummary", None), ("AWS-IAM-012", "GetAccountSummary", None)],
    )


def test_root_user_is_reported_without_the_account_id(iam, root_summary, fail_call):
    root_summary["AccountAccessKeysPresent"] = 1
    fail_call("GetCallerIdentity")

    findings, errors = scan(provider_at())

    assert [(f.rule_id, f.resource_id) for f in findings] == [("AWS-IAM-011", "root")]
    assert errors == [
        ("AWS-IAM-002", "GetCallerIdentity", None),
        ("AWS-IAM-011", "GetCallerIdentity", None),
    ]


def test_resource_deleted_during_scan_is_not_an_error(iam, fail_call):
    create_admin_policy(iam)
    fail_call("GetPolicyVersion", code="NoSuchEntity")
    assert scan(provider_at()) == ([], [])


def test_errors_reset_between_runs(iam, fail_call):
    fail_call("ListRoles")
    provider = provider_at()
    provider.run_all_checks()
    provider.run_all_checks()
    assert len(provider.errors) == 1


def test_cli_incomplete_scan_exits_2_and_reports_errors(iam, fail_call, capsys):
    create_admin_policy(iam)
    fail_call("ListRoles")

    # Exit 2 with no threshold, and in preference to 1 when the threshold is met.
    assert cli.main(["--output", "json"]) == cli.EXIT_ERROR
    capsys.readouterr()
    assert cli.main(["--output", "json", "--fail-on", "HIGH"]) == cli.EXIT_ERROR

    output = json.loads(capsys.readouterr().out)
    assert output["complete"] is False
    assert [f["resource_name"] for f in output["findings"]] == ["admin-star"]
    assert output["errors"] == [
        {
            "provider": "aws",
            "rule_id": "AWS-IAM-002",
            "operation": "ListRoles",
            "resource_id": None,
            "code": "AccessDenied",
            "message": "simulated",
        }
    ]


def test_cli_table_marks_incomplete_scan(iam, fail_call, capsys):
    fail_call("ListRoles")
    assert cli.main([]) == cli.EXIT_ERROR

    out = capsys.readouterr().out
    assert "Scan incomplete" in out
    assert "ListRoles" in out
    assert "No findings." not in out
