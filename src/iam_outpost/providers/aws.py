"""AWS IAM provider: least-privilege and hygiene checks AWS-IAM-001 to AWS-IAM-006."""

import json
import logging
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any, NamedTuple
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.providers.base import CloudProvider

logger = logging.getLogger(__name__)

STALE_KEY_DAYS = 90
UNUSED_KEY_DAYS = 30

POLICY_REMEDIATION = (
    "Replace wildcard actions and NotAction with the specific actions the workload needs. "
    "IAM Access Analyzer can generate a policy from CloudTrail activity."
)

# An account's root principal: "arn:aws:iam::123456789012:root", or the bare account ID.
_ROOT_PRINCIPAL = re.compile(r"^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::root)?$")

# Condition operators that fail when the key is missing. The first group matches literally.
_EXACT_OPERATORS = {"stringequals", "stringequalsignorecase"}
_WILDCARD_OPERATORS = {"stringlike", "arnequals", "arnlike"}

# OIDC providers whose issuer is shared by all their customers, and the claims that tell customers
# apart (any one is enough). IBM Turbonomic is left out because its issuer URLs keep changing.
# https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html
SHARED_OIDC_PROVIDERS = {
    "agent.buildkite.com": ("sub",),
    "api.pulumi.com/oidc": ("aud",),
    "app.terraform.io": ("sub",),
    "cognito-identity.amazonaws.com": ("aud",),
    "gitlab.com": ("sub",),
    "oidc-configuration.audit-log.githubusercontent.com": ("sub",),
    "oidc.codefresh.io": ("sub",),
    "oidc.vercel.com": ("aud",),
    "proidc.upbound.io": ("sub",),
    "sandboxes.cloud": ("aud",),
    "scalr.io": ("sub",),
    "sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d": ("sts:rolesessionname",),
    "studio.datachain.ai/api": ("sub",),
    "token.actions.githubusercontent.com": ("sub", "job_workflow_ref"),
    "tokens.cloud.shisho.dev": ("sub",),
    "vstoken.actions.githubusercontent.com": ("sub",),
}

# Values with wildcards that still limit a condition to someone in particular.
_SAFE_EXTERNAL_ID = re.compile(r".*[^*?]")
_SAFE_ORG_PATH = re.compile(r"o-[a-z0-9]+/")
# A fixed account and at least part of a name: not "arn:aws:iam::123456789012:role/*".
_SAFE_PRINCIPAL_ARN = re.compile(r"arn:[^:]*:(?:iam|sts)::\d{12}:[\w-]+/.*[^*?/]")
# A complete owner before any wildcard: "repo:my-org/*" or "my-org/repo/*", but not "repo:*" or
# "repo:my-org*", which also matches "my-org-evil".
_SAFE_OIDC_CLAIM = re.compile(r"[^:/*?]+:[^:/*?]+[:/]|[^:/*?]+/")

_ACCOUNT_ID = re.compile(r"(\d{12})$")
_ARN_ACCOUNT = re.compile(r"arn:[^:]*:(?:iam|sts)::(\d{12}):")


class Identity(NamedTuple):
    """A user, group or role, with the policies that grant it permissions."""

    kind: str  # "User", "Group" or "Role"
    name: str
    arn: str
    inline_policies: list[dict]
    attached_policies: list[dict]


def normalize_to_list(value: Any) -> list:
    """IAM policy JSON allows Statement, Action, Resource and Principal to be a value or a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse_policy_document(document: str | dict) -> dict:
    """boto3 usually decodes policy documents, but the raw API returns URL-encoded JSON."""
    if isinstance(document, str):
        return json.loads(unquote(document))
    return document


def _has_iam_wildcard(actions: list[str]) -> bool:
    return any(action.lower() == "iam:*" for action in actions)


def find_wildcard_statements(policy_doc: dict) -> list[dict]:
    """Allow statements granting every action ("*"), every action of a service ("s3:*"), or
    every action except those listed (NotAction)."""
    risky = []
    for statement in normalize_to_list(policy_doc.get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        actions = normalize_to_list(statement.get("Action"))
        full = [a for a in actions if a in ("*", "*:*")]
        service = [a for a in actions if a not in full and a.endswith(":*")]
        not_actions = normalize_to_list(statement.get("NotAction"))
        if "*" in not_actions or "*:*" in not_actions:
            not_actions = []  # Excludes every action, so it grants nothing.
        # Full control of IAM is as good as "*": its holder can grant themselves anything.
        full_iam = _has_iam_wildcard(service) or (
            bool(not_actions) and not _has_iam_wildcard(not_actions)
        )
        if not (full or service or not_actions):
            continue
        risky.append(
            {
                "sid": statement.get("Sid", "NoSid"),
                "severity": (Severity.CRITICAL if full or full_iam else Severity.HIGH).value,
                "wildcard_actions": full + service,
                "not_actions": not_actions,
                "full_iam": full_iam,
                "resources": normalize_to_list(statement.get("Resource")),
            }
        )
    return risky


def _describe_grants(risky: list[dict]) -> str:
    grants = []
    actions = sorted({action for statement in risky for action in statement["wildcard_actions"]})
    if actions:
        grants.append(f"Allows {', '.join(actions)}")
    # Keep statements separate: each allows what the others exclude.
    for statement in risky:
        if statement["not_actions"]:
            grants.append(f"Allows every action except {', '.join(statement['not_actions'])}")
    if any(statement["full_iam"] for statement in risky):
        grants.append("Full control of IAM is enough to become an administrator")
    return "; ".join(grants)


class _Constraint(NamedTuple):
    """A condition that only passes if `key` is present and matches one of `values`."""

    key: str  # lowercase: condition keys are case-insensitive
    values: list[str]
    allows_wildcards: bool  # whether the operator treats * and ? as wildcards


def _constraints(statement: dict) -> list[_Constraint]:
    """The statement's conditions that can restrict who assumes the role.

    Negated operators, ...IfExists and ForAllValues are left out: they also pass when the key is
    missing from the request, so they don't keep anyone out.
    """
    constraints = []
    for operator, block in (statement.get("Condition") or {}).items():
        name = operator.lower().removeprefix("foranyvalue:")
        if name not in _EXACT_OPERATORS and name not in _WILDCARD_OPERATORS:
            continue
        for key, values in block.items():
            constraints.append(
                _Constraint(
                    key=key.lower(),
                    values=[str(v) for v in normalize_to_list(values)],
                    allows_wildcards=name in _WILDCARD_OPERATORS,
                )
            )
    return constraints


def _limits(constraints: list[_Constraint], key: str, safe_wildcard: re.Pattern | None) -> bool:
    """Whether a condition limits `key` to known values.

    A value with wildcards only counts if it matches `safe_wildcard`. Values are alternatives, so
    one loose value makes the whole condition loose.
    """

    def is_known(value: str) -> bool:
        if "*" not in value and "?" not in value:
            return True
        return safe_wildcard is not None and safe_wildcard.match(value) is not None

    return any(
        c.key == key and c.values and (not c.allows_wildcards or all(is_known(v) for v in c.values))
        for c in constraints
    )


def _limits_caller(constraints: list[_Constraint]) -> bool:
    """Whether conditions limit callers to an AWS organization or to specific principals."""
    return (
        _limits(constraints, "aws:principalorgid", None)
        or _limits(constraints, "aws:principalorgpaths", _SAFE_ORG_PATH)
        or _limits(constraints, "aws:principalarn", _SAFE_PRINCIPAL_ARN)
    )


def _limited_accounts(constraints: list[_Constraint]) -> list[str]:
    """The account IDs that conditions limit callers to, or [] if any account is allowed."""
    patterns = {"aws:principalaccount": _ACCOUNT_ID, "aws:principalarn": _ARN_ACCOUNT}
    for c in constraints:
        if c.key not in patterns:
            continue
        matches = [patterns[c.key].match(v) for v in c.values]
        if matches and all(matches):
            return sorted({m.group(1) for m in matches})
    return []


def _open_oidc_provider(federated: str, constraints: list[_Constraint]) -> str | None:
    """The shared OIDC provider's host if any of its customers could assume the role."""
    host = federated.split(":oidc-provider/")[-1].lower()
    claims = SHARED_OIDC_PROVIDERS.get(host)
    if claims is None:
        return None
    for claim in claims:
        key = claim if claim.startswith("sts:") else f"{host}:{claim}"
        if _limits(constraints, key, _SAFE_OIDC_CLAIM):
            return None
    return host


def find_risky_trust_statements(trust_doc: dict, own_account_id: str | None) -> list[dict]:
    """Trust policy statements that let in anyone, any customer of a shared OIDC provider, or
    another account as a whole, taking the statement's conditions into account."""
    risky = []

    def flag(statement: dict, severity: Severity, principal: str, reason: str) -> None:
        risky.append(
            {
                "sid": statement.get("Sid", "NoSid"),
                "severity": severity.value,
                "principal": principal,
                "reason": reason,
            }
        )

    for statement in normalize_to_list(trust_doc.get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            principal = {"AWS": principal}
        aws_principals = normalize_to_list(principal.get("AWS"))
        constraints = _constraints(statement)

        for federated in normalize_to_list(principal.get("Federated")):
            host = _open_oidc_provider(federated, constraints)
            if host:
                claims = " or ".join(SHARED_OIDC_PROVIDERS[host])
                flag(
                    statement,
                    Severity.CRITICAL,
                    federated,
                    f"Any customer of {host} can assume this role, because no condition limits "
                    f"{claims} to your organization",
                )

        if _limits_caller(constraints):
            continue

        if "*" in aws_principals:
            # "*" limited to certain accounts is the same as trusting those accounts' roots.
            aws_principals = _limited_accounts(constraints)
            if not aws_principals:
                reason = "Any AWS principal can assume this role"
                if statement.get("Condition"):
                    reason += "; its conditions do not limit which accounts can"
                flag(statement, Severity.CRITICAL, "*", reason)
                continue

        if _limits(constraints, "sts:externalid", _SAFE_EXTERNAL_ID):
            continue
        for p in aws_principals:
            match = _ROOT_PRINCIPAL.match(p)
            if match and match.group(1) != own_account_id:
                flag(
                    statement,
                    Severity.HIGH,
                    p,
                    f"Account {match.group(1)} can assume this role "
                    "without an sts:ExternalId condition",
                )
    return risky


def _worst(statements: list[dict]) -> Severity:
    severities = [Severity(statement["severity"]) for statement in statements]
    return max(severities, key=lambda sev: sev.rank)


class AWSProvider(CloudProvider):
    def __init__(
        self,
        profile: str | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        super().__init__()
        self.profile = profile
        self.session = boto3.Session(profile_name=profile)
        self.iam = self.session.client("iam")
        # Injectable so tests can age access keys without waiting 90 days.
        self._clock = clock or (lambda: datetime.now(UTC))
        self._users: list[dict] | None = None
        self._identities: list[Identity] | None = None

    @property
    def provider_name(self) -> str:
        return "aws"

    def run_all_checks(self) -> list[Finding]:
        checks = (
            self.check_customer_managed_policies,
            self.check_inline_policies,
            self.check_role_trust_policies,
            self.check_users_without_mfa,
            self.check_access_keys,
            self.check_administrator_access,
            self.check_iam_full_access,
        )
        self.errors = []
        findings: list[Finding] = []
        for check in checks:
            logger.debug("Running %s", check.__name__)
            findings.extend(check())
        return self.sort_findings(findings)

    # -- helpers ---------------------------------------------------------------------------

    def _paginate(self, operation: str, result_key: str, **kwargs: Any) -> Iterator[dict]:
        for page in self.iam.get_paginator(operation).paginate(**kwargs):
            yield from page.get(result_key, [])

    def _record_error(
        self, rule_id: str, err: ClientError | BotoCoreError, resource_id: str | None = None
    ) -> None:
        """Note a failed read, so the report says the scan is incomplete."""
        details = getattr(err, "response", {}).get("Error", {})
        code = details.get("Code", type(err).__name__)
        operation = getattr(err, "operation_name", "unknown")
        if resource_id and code == "NoSuchEntity":
            # Deleted since it was listed, so there is nothing left to audit.
            logger.debug("%s: %s no longer exists", operation, resource_id)
            return
        logger.error("%s failed for %s: %s", operation, resource_id or "all resources", err)
        self.errors.append(
            ScanError(
                provider=self.provider_name,
                rule_id=rule_id,
                operation=operation,
                resource_id=resource_id,
                code=code,
                message=details.get("Message", str(err)),
            )
        )

    def _list_resources(
        self, rule_id: str, operation: str, result_key: str, **kwargs: Any
    ) -> Iterator[dict]:
        """List what a rule audits. If a page fails, record it and keep the earlier pages."""
        try:
            yield from self._paginate(operation, result_key, **kwargs)
        except ClientError as err:
            self._record_error(rule_id, err)

    def _list_users(self, rule_id: str) -> list[dict]:
        if self._users is not None:
            return self._users
        errors_before = len(self.errors)
        users = list(self._list_resources(rule_id, "list_users", "Users"))
        logger.debug("Found %d IAM users", len(users))
        if len(self.errors) == errors_before:
            # Cache complete lists only, so a failure is recorded for every rule it affects.
            self._users = users
        return users

    def _list_identities(self, rule_id: str) -> list[Identity]:
        """Every user, group and role with its inline and attached policies."""
        if self._identities is not None:
            return self._identities
        identities = []
        paginator = self.iam.get_paginator("get_account_authorization_details")
        try:
            for page in paginator.paginate(Filter=["User", "Group", "Role"]):
                for kind in ("User", "Group", "Role"):
                    for detail in page.get(f"{kind}DetailList", []):
                        identities.append(
                            Identity(
                                kind=kind,
                                name=detail[f"{kind}Name"],
                                arn=detail["Arn"],
                                inline_policies=detail.get(f"{kind}PolicyList", []),
                                attached_policies=detail.get("AttachedManagedPolicies", []),
                            )
                        )
        except ClientError as err:
            # Not cached, so the failure is also recorded for the other rules that need this.
            self._record_error(rule_id, err)
            return identities
        logger.debug("Found %d IAM identities", len(identities))
        self._identities = identities
        return identities

    def _account_id(self, rule_id: str) -> str | None:
        try:
            return self.session.client("sts").get_caller_identity()["Account"]
        except (ClientError, BotoCoreError) as err:
            logger.warning(
                "Could not determine the account ID (%s); every root principal in a trust "
                "policy will be treated as cross-account.",
                err,
            )
            self._record_error(rule_id, err)
            return None

    def _finding(self, **kwargs: Any) -> Finding:
        return Finding(provider=self.provider_name, **kwargs)

    # -- AWS-IAM-001 -----------------------------------------------------------------------

    def check_customer_managed_policies(self) -> list[Finding]:
        findings = []
        for policy in self._list_resources(
            "AWS-IAM-001", "list_policies", "Policies", Scope="Local"
        ):
            arn = policy["Arn"]
            try:
                version = self.iam.get_policy_version(
                    PolicyArn=arn, VersionId=policy["DefaultVersionId"]
                )
            except ClientError as err:
                self._record_error("AWS-IAM-001", err, arn)
                continue

            risky = find_wildcard_statements(
                parse_policy_document(version["PolicyVersion"]["Document"])
            )
            if not risky:
                continue
            attachments = policy.get("AttachmentCount", 0)
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-001",
                    severity=_worst(risky),
                    resource_type="IAMPolicy",
                    resource_name=policy["PolicyName"],
                    resource_id=arn,
                    title="Customer-managed policy is over-permissive",
                    description=f"{_describe_grants(risky)}; "
                    f"attached to {attachments} identities.",
                    remediation=POLICY_REMEDIATION,
                    metadata={"attachment_count": attachments, "statements": risky},
                )
            )
        return findings

    def check_inline_policies(self) -> list[Finding]:
        findings = []
        for identity in self._list_identities("AWS-IAM-001"):
            for policy in identity.inline_policies:
                risky = find_wildcard_statements(parse_policy_document(policy["PolicyDocument"]))
                if not risky:
                    continue
                findings.append(
                    self._finding(
                        rule_id="AWS-IAM-001",
                        severity=_worst(risky),
                        resource_type="IAMInlinePolicy",
                        resource_name=f"{identity.name}/{policy['PolicyName']}",
                        resource_id=identity.arn,
                        title="Inline policy is over-permissive",
                        description=f"{_describe_grants(risky)}; "
                        f"inline on {identity.kind.lower()} {identity.name}.",
                        remediation=POLICY_REMEDIATION,
                        metadata={
                            "identity_type": f"IAM{identity.kind}",
                            "policy_name": policy["PolicyName"],
                            "statements": risky,
                        },
                    )
                )
        return findings

    # -- AWS-IAM-002 -----------------------------------------------------------------------

    def check_role_trust_policies(self) -> list[Finding]:
        own_account_id = self._account_id("AWS-IAM-002")
        findings = []
        for role in self._list_resources("AWS-IAM-002", "list_roles", "Roles"):
            trust_doc = parse_policy_document(role.get("AssumeRolePolicyDocument") or {})
            risky = find_risky_trust_statements(trust_doc, own_account_id)
            if not risky:
                continue
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-002",
                    severity=_worst(risky),
                    resource_type="IAMRole",
                    resource_name=role["RoleName"],
                    resource_id=role["Arn"],
                    title="Role trust policy is over-permissive",
                    description=". ".join(s["reason"] for s in risky) + ".",
                    remediation="Restrict the trust policy to specific principal ARNs. For "
                    "third-party access, require an sts:ExternalId condition. For a shared OIDC "
                    "provider such as GitHub Actions, require a condition that names your "
                    "organization, such as a sub claim of repo:my-org/my-repo:*.",
                    metadata={"statements": risky},
                )
            )
        return findings

    # -- AWS-IAM-003 -----------------------------------------------------------------------

    def check_users_without_mfa(self) -> list[Finding]:
        findings = []
        for user in self._list_users("AWS-IAM-003"):
            name = user["UserName"]
            try:
                self.iam.get_login_profile(UserName=name)
            except ClientError as err:
                if err.response.get("Error", {}).get("Code") == "NoSuchEntity":
                    continue  # No console password: an API-only user.
                self._record_error("AWS-IAM-003", err, user["Arn"])
                continue

            try:
                mfa_devices = list(self._paginate("list_mfa_devices", "MFADevices", UserName=name))
            except ClientError as err:
                self._record_error("AWS-IAM-003", err, user["Arn"])
                continue
            if mfa_devices:
                continue
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-003",
                    severity=Severity.HIGH,
                    resource_type="IAMUser",
                    resource_name=name,
                    resource_id=user["Arn"],
                    title="Console user has no MFA device",
                    description=f"{name} can sign in to the AWS console with only a password.",
                    remediation="Enable an MFA device for this user, or remove the console "
                    "password if the user only needs API access.",
                )
            )
        return findings

    # -- AWS-IAM-004 -----------------------------------------------------------------------

    def check_access_keys(self) -> list[Finding]:
        now = self._clock()
        findings = []
        for user in self._list_users("AWS-IAM-004"):
            name = user["UserName"]
            try:
                keys = list(self._paginate("list_access_keys", "AccessKeyMetadata", UserName=name))
            except ClientError as err:
                self._record_error("AWS-IAM-004", err, user["Arn"])
                continue

            for key in keys:
                if key.get("Status") != "Active":
                    continue
                key_id = key["AccessKeyId"]
                age_days = (now - key["CreateDate"]).days
                if age_days <= UNUSED_KEY_DAYS:
                    continue

                metadata = {
                    "user_name": name,
                    "user_arn": user["Arn"],
                    "age_days": age_days,
                    "created": key["CreateDate"].isoformat(),
                }
                try:
                    last_used = self.iam.get_access_key_last_used(AccessKeyId=key_id)[
                        "AccessKeyLastUsed"
                    ].get("LastUsedDate")
                    metadata["last_used"] = last_used.isoformat() if last_used else None
                    never_used = last_used is None
                except ClientError as err:
                    # Unknown is not the same as never used: leave "last_used" out.
                    self._record_error("AWS-IAM-004", err, key_id)
                    never_used = False

                if age_days > STALE_KEY_DAYS:
                    severity = Severity.HIGH
                    title = f"Active access key older than {STALE_KEY_DAYS} days"
                    description = f"Key {key_id} for {name} was created {age_days} days ago."
                elif never_used:
                    severity = Severity.MEDIUM
                    title = "Active access key has never been used"
                    description = (
                        f"Key {key_id} for {name} was created {age_days} days ago "
                        "and has never been used."
                    )
                else:
                    continue

                findings.append(
                    self._finding(
                        rule_id="AWS-IAM-004",
                        severity=severity,
                        resource_type="IAMAccessKey",
                        resource_name=f"{name}/{key_id}",
                        resource_id=key_id,
                        title=title,
                        description=description,
                        remediation="Rotate the key, or deactivate and delete it if it is "
                        "no longer needed. Prefer IAM roles or IAM Identity Center over "
                        "long-lived keys.",
                        metadata=metadata,
                    )
                )
        return findings

    # -- AWS-IAM-005 and AWS-IAM-006 -------------------------------------------------------

    def check_administrator_access(self) -> list[Finding]:
        return self._find_attachments(
            rule_id="AWS-IAM-005",
            policy_name="AdministratorAccess",
            effect="has full access to the AWS account",
            remediation="Detach AdministratorAccess and attach a policy limited to the actions "
            "needed. Keep administrator access to a few closely monitored roles.",
        )

    def check_iam_full_access(self) -> list[Finding]:
        # A separate rule, so accepting this doesn't also accept AdministratorAccess.
        return self._find_attachments(
            rule_id="AWS-IAM-006",
            policy_name="IAMFullAccess",
            effect="has full control of IAM, which is enough to become an administrator",
            remediation="Detach IAMFullAccess and attach a policy limited to the IAM actions "
            "needed. Use a permissions boundary for anyone who must create roles or policies.",
        )

    def _find_attachments(
        self, *, rule_id: str, policy_name: str, effect: str, remediation: str
    ) -> list[Finding]:
        """Users, groups and roles with the given AWS-managed policy attached."""
        # Any partition. A customer's own policy has an account ID in its ARN instead of "aws".
        policy_arn = re.compile(rf"arn:aws[\w-]*:iam::aws:policy/{policy_name}")
        findings = []
        for identity in self._list_identities(rule_id):
            for policy in identity.attached_policies:
                if not policy_arn.fullmatch(policy["PolicyArn"]):
                    continue
                subject = f"{identity.kind} {identity.name}"
                if identity.kind == "Group":
                    subject = f"Every member of group {identity.name}"
                findings.append(
                    self._finding(
                        rule_id=rule_id,
                        severity=Severity.CRITICAL,
                        resource_type=f"IAM{identity.kind}",
                        resource_name=identity.name,
                        resource_id=identity.arn,
                        title=f"{policy_name} is attached",
                        description=f"{subject} {effect}.",
                        remediation=remediation,
                        metadata={"policy_arn": policy["PolicyArn"]},
                    )
                )
        return findings
