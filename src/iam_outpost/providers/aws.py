"""AWS IAM provider: least-privilege and hygiene checks AWS-IAM-001 to AWS-IAM-012."""

import json
import logging
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from functools import partial
from typing import Any, NamedTuple
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.providers.base import CloudProvider

logger = logging.getLogger(__name__)

# AWS-managed policies that make their holder an administrator.
FULL_ACCESS_POLICIES = ("AdministratorAccess", "IAMFullAccess")

STALE_KEY_DAYS = 90
UNUSED_KEY_DAYS = 30

POLICY_REMEDIATION = (
    "Replace wildcard actions and NotAction with the specific actions the workload needs. "
    "IAM Access Analyzer can generate a policy from CloudTrail activity."
)

# Permissions that can be enough to become an administrator without any other, and the type of
# resource each acts on. https://pathfinding.cloud lists how each one is used.
# With these the holder can give any permission to themselves:
SELF_GRANTING_ACTIONS = {
    "iam:AttachGroupPolicy": "group",
    "iam:AttachRolePolicy": "role",
    "iam:AttachUserPolicy": "user",
    "iam:CreatePolicyVersion": "policy",
    "iam:PutGroupPolicy": "group",
    "iam:PutRolePolicy": "role",
    "iam:PutUserPolicy": "user",
}
# These only help if there is someone, or an old policy version, with more access to take over:
TAKEOVER_ACTIONS = {
    "iam:AddUserToGroup": "group",
    "iam:CreateAccessKey": "user",
    "iam:CreateLoginProfile": "user",
    "iam:SetDefaultPolicyVersion": "policy",
    "iam:UpdateAssumeRolePolicy": "role",
    "iam:UpdateLoginProfile": "user",
}
# Stands for "any name" when testing a Resource pattern. IAM names can't contain "!", so only a
# wildcard matches it.
_ANY_NAME = "!!!!!!!!"

# Ways to run a new Lambda function: directly, by letting someone else invoke it, or by connecting
# it to a source of events such as a queue.
LAMBDA_RUN_ACTIONS = (
    "lambda:InvokeFunction",
    "lambda:AddPermission",
    "lambda:CreateEventSourceMapping",
)
# Condition keys, in lowercase, that only some actions support.
_ACTION_SPECIFIC_KEYS = (
    "ec2:instanceprofile",
    "iam:passedtoservice",
    "iam:permissionsboundary",
    "iam:policyarn",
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

# At least part of a policy name: "arn:aws:iam::*:policy/team-*", but not "arn:aws:iam::*:policy/*".
_SAFE_POLICY_ARN = re.compile(r"arn:[^:]*:iam::[^:]*:policy/.*[^*?/]")

_ACCOUNT_ID = re.compile(r"(\d{12})$")
_ARN_ACCOUNT = re.compile(r"arn:[^:]*:(?:iam|sts)::(\d{12}):")


class Identity(NamedTuple):
    """A user, group or role, with the policies that grant it permissions."""

    kind: str  # "User", "Group" or "Role"
    name: str
    arn: str
    inline_policies: list[dict]
    attached_policies: list[dict]
    groups: list[str]  # the names of a user's groups


class PermissionsPolicy(NamedTuple):
    """A customer-managed policy, or an inline policy on a user, group or role."""

    resource_type: str  # "IAMPolicy" or "IAMInlinePolicy"
    name: str
    arn: str  # an inline policy has no ARN of its own, so this is its user, group or role
    document: dict
    usage: str  # who has it, e.g., "attached to 2 identities"
    metadata: dict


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
    """The statement's conditions that can restrict who or what it applies to.

    Negated operators, ...IfExists and ForAllValues are left out: they also pass when the key is
    missing from the request, so they don't restrict anything.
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


def _matches(pattern: str, value: str) -> bool:
    """IAM wildcard matching, where only * and ? are special."""
    return fnmatchcase(value, pattern.replace("[", "[[]"))


def _limits_target(constraints: list[_Constraint], partition: str) -> bool:
    """Whether conditions limit what an escalation action can change, or which policy it attaches.

    An action that doesn't support one of these keys is denied by the condition, so there is no
    need to check which action the condition is for.
    """
    if _limits(constraints, "iam:permissionsboundary", _SAFE_POLICY_ARN):
        return True
    full_access = [f"arn:{partition}:iam::aws:policy/{name}" for name in FULL_ACCESS_POLICIES]
    for c in constraints:
        if c.key.startswith(("aws:resourcetag/", "iam:resourcetag/")) and _limits([c], c.key, None):
            return True
        if c.key == "iam:policyarn" and not any(
            _matches(value, arn) if c.allows_wildcards else value == arn
            for value in c.values
            for arn in full_access
        ):
            return True
    return False


def _can_escalate(action: str, resource: str, holder_arn: str) -> bool:
    """Whether `action` on `resource` covers every resource of its type, or the holder's own."""
    account, _, holder = holder_arn.rpartition(":")
    holder_type = holder.split("/")[0]
    resource_type = (SELF_GRANTING_ACTIONS | TAKEOVER_ACTIONS)[action]
    any_resource = f"{account}:{resource_type}/{_ANY_NAME}"
    if _matches(resource, any_resource):
        return True
    if action not in SELF_GRANTING_ACTIONS:
        return False  # Changing your own password or access keys gains nothing.
    if resource_type == "user" and holder_type != "role":
        # "${aws:username}" is whoever makes the request.
        if _matches(resource.replace("${aws:username}", _ANY_NAME), any_resource):
            return True
    return resource_type == holder_type and _matches(resource, holder_arn)


def find_escalation_statements(policy_doc: dict, holder_arn: str) -> list[dict]:
    """Allow statements with a permission that can be enough to become an administrator.

    `holder_arn` is the user, group or role an inline policy is on, or a managed policy's own ARN.
    Statements that AWS-IAM-001 already rates CRITICAL, such as "iam:*", are left out.
    """
    risky = []
    for statement in normalize_to_list(policy_doc.get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        wildcards = find_wildcard_statements({"Statement": statement})
        if wildcards and _worst(wildcards) is Severity.CRITICAL:
            continue
        if _limits_target(_constraints(statement), holder_arn.split(":")[1]):
            continue
        patterns = [a.lower() for a in normalize_to_list(statement.get("Action"))]
        # NotResource covers everything except a list, so treat it as everything.
        resources = normalize_to_list(statement.get("Resource")) or ["*"]
        actions = [
            action
            for action in sorted(SELF_GRANTING_ACTIONS | TAKEOVER_ACTIONS)
            if any(_matches(pattern, action.lower()) for pattern in patterns)
            and any(_can_escalate(action, resource, holder_arn) for resource in resources)
        ]
        if not actions:
            continue
        self_granting = any(action in SELF_GRANTING_ACTIONS for action in actions)
        risky.append(
            {
                "sid": statement.get("Sid", "NoSid"),
                "severity": (Severity.CRITICAL if self_granting else Severity.HIGH).value,
                "actions": actions,
                "resources": resources,
            }
        )
    return risky


def _describe_escalation(risky: list[dict]) -> str:
    actions = sorted({action for statement in risky for action in statement["actions"]})
    groups = (
        (SELF_GRANTING_ACTIONS, "which can be used to gain any permission"),
        (TAKEOVER_ACTIONS, "which can be used to take over someone else's access"),
    )
    parts = []
    for group, effect in groups:
        if allowed := [action for action in actions if action in group]:
            parts.append(f"Allows {', '.join(allowed)}, {effect}")
    return "; ".join(parts)


def _overlap(a: str, b: str) -> bool:
    """Whether any value matches both of these IAM wildcard patterns."""
    # row[j] says whether the part of `a` read so far and the first j characters of `b` overlap.
    row = [True]
    for char in b:
        row.append(row[-1] and char == "*")
    for char_a in a:
        above, row = row, [row[0] and char_a == "*"]
        for j, char_b in enumerate(b, start=1):
            if char_a == "*" or char_b == "*":
                row.append(above[j] or row[j - 1])
            else:
                row.append(above[j - 1] and (char_a == char_b or "?" in (char_a, char_b)))
    return row[-1]


def _arns_overlap(a: str, b: str) -> bool:
    """Whether any ARN matches both of these Resource patterns.

    Each part is compared by itself. Otherwise the "*" in "arn:aws:lambda:*:123456789012:function:a"
    could stand for a region, an account and a name together.
    """

    def split(pattern: str) -> list[str]:
        parts = pattern.split(":", 5)
        # A "*" at the end of a shorter pattern, such as "*" itself, covers the remaining parts.
        return parts + ["*"] * (6 - len(parts)) if pattern.endswith("*") else parts

    parts_a, parts_b = split(a), split(b)
    return len(parts_a) == len(parts_b) and all(map(_overlap, parts_a, parts_b))


def _allows_action(statement: dict, action: str) -> bool:
    """Whether an Allow statement covers `action`, by naming it or by not excluding it."""

    def is_listed(element: str) -> bool:
        patterns = normalize_to_list(statement.get(element))
        return any(_matches(pattern.lower(), action.lower()) for pattern in patterns)

    return not is_listed("NotAction") if "NotAction" in statement else is_listed("Action")


def _blocks_use(constraints: list[_Constraint], needed: dict[str, str]) -> bool:
    """Whether conditions stop an action from being used to give a role to a service.

    `needed` has the condition keys that the action supports, each with a value that the condition
    must accept. A condition on a key that the action doesn't support denies the action.
    """
    for c in constraints:
        if c.key in needed:
            value = needed[c.key].lower()
            allowed = [v.lower() for v in c.values]
            if not any(_matches(v, value) if c.allows_wildcards else v == value for v in allowed):
                return True
        elif c.key in _ACTION_SPECIFIC_KEYS:
            return True
    return False


class _HeldStatement(NamedTuple):
    """An Allow statement, with the name of the policy it is in."""

    policy: str
    statement: dict
    resources: list[str]


def _held_statements(policies: list[tuple[str, dict]], any_role: str) -> list[_HeldStatement]:
    """The Allow statements in `policies`, or [] if they give full control of IAM.

    Someone with full control of IAM gains nothing by running code as another role.
    """
    held = []
    for name, document in policies:
        for statement in normalize_to_list(document.get("Statement")):
            if statement.get("Effect") != "Allow":
                continue
            # NotResource covers everything except a list, so treat it as everything.
            resources = normalize_to_list(statement.get("Resource")) or ["*"]
            wildcards = find_wildcard_statements({"Statement": statement})
            if wildcards and _worst(wildcards) is Severity.CRITICAL:
                if any(_matches(resource, any_role) for resource in resources):
                    if not statement.get("Condition"):
                        return []
                    # Full control for some requests only, so look at the other statements.
                    continue
            held.append(_HeldStatement(name, statement, resources))
    return held


def _grants(
    held: list[_HeldStatement],
    action: str,
    covers: Callable[[str], bool],
    needed: dict[str, str] | None = None,
) -> list[dict]:
    """Where `action` is allowed on a resource that `covers` accepts.

    `needed` is explained in _blocks_use.
    """
    found = []
    for policy, statement, resources in held:
        covered = [resource for resource in resources if covers(resource)]
        if (
            covered
            and _allows_action(statement, action)
            and not _blocks_use(_constraints(statement), needed or {})
        ):
            found.append(
                {
                    "action": action,
                    "policy": policy,
                    "sid": statement.get("Sid", "NoSid"),
                    "resources": covered,
                }
            )
    return found


def _pass_role_grants(held: list[_HeldStatement], any_role: str, service: str) -> list[dict]:
    """Where the holder is allowed to give any role to `service`."""
    return _grants(
        held,
        "iam:PassRole",
        lambda resource: _matches(resource, any_role),
        {"iam:passedtoservice": service},
    )


def find_lambda_escalation(policies: list[tuple[str, dict]], holder_arn: str) -> list[dict]:
    """The grants that together let a user, group or role run code as any role Lambda can use.

    `policies` has the name and document of every policy the holder has, because the permissions
    can come from different ones. The result is empty if a permission is missing, or if the holder
    already has full control of IAM.
    """
    _, partition, _, _, account_id, _ = holder_arn.split(":", 5)
    any_role = f"arn:{partition}:iam::{account_id}:role/{_ANY_NAME}"
    any_function = f"arn:{partition}:lambda:*:{account_id}:function:*"

    held = _held_statements(policies, any_role)
    pass_role = _pass_role_grants(held, any_role, "lambda.amazonaws.com")
    # The holder names the new function, so permission for some names is enough.
    create = _grants(
        held, "lambda:CreateFunction", lambda resource: _arns_overlap(resource, any_function)
    )
    new_functions = [resource for grant in create for resource in grant["resources"]]

    def covers_new_function(resource: str) -> bool:
        return _arns_overlap(resource, any_function) and any(
            _arns_overlap(resource, function) for function in new_functions
        )

    run = []
    for action in LAMBDA_RUN_ACTIONS:
        if action == "lambda:CreateEventSourceMapping":
            # It has no resource type, so it is only allowed on "*".
            run += _grants(held, action, lambda resource: _matches(resource, _ANY_NAME))
        else:
            run += _grants(held, action, covers_new_function)
    return pass_role + create + run if pass_role and create and run else []


def find_ec2_escalation(policies: list[tuple[str, dict]], holder_arn: str) -> list[dict]:
    """The grants that together let a user, group or role run code as any role EC2 can use.

    Takes and returns the same as find_lambda_escalation. There is no separate permission to run
    the code: a new instance runs the startup script it is given.
    """
    _, partition, _, _, account_id, _ = holder_arn.split(":", 5)
    any_role = f"arn:{partition}:iam::{account_id}:role/{_ANY_NAME}"
    any_profile = f"arn:{partition}:iam::{account_id}:instance-profile/{_ANY_NAME}"
    ec2 = f"arn:{partition}:ec2:*:{account_id}"
    image = f"arn:{partition}:ec2:*::image/*"  # images have no account ID
    # What each action must be allowed on. AWS picks the IDs of the resources it creates, so those
    # need permission for any ID. The holder picks the image and subnet, so any one is enough.
    launches = {
        "ec2:RunInstances": (
            image,
            f"{ec2}:instance/{_ANY_NAME}",
            f"{ec2}:network-interface/{_ANY_NAME}",
            f"{ec2}:subnet/*",
        ),
        "ec2:RequestSpotInstances": (image, f"{ec2}:spot-instances-request/{_ANY_NAME}"),
    }
    conditions = {"ec2:RunInstances": {"ec2:instanceprofile": any_profile}}

    held = _held_statements(policies, any_role)
    pass_role = _pass_role_grants(held, any_role, "ec2.amazonaws.com")
    launch = []
    for action, targets in launches.items():
        # One list of grants for each target, because they can come from different statements.
        by_target = [
            _grants(held, action, partial(_arns_overlap, target), conditions.get(action))
            for target in targets
        ]
        if all(by_target):
            for grant in (grant for grants in by_target for grant in grants):
                if grant not in launch:
                    launch.append(grant)
    return pass_role + launch if pass_role and launch else []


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
        self._caller: dict | None = None
        self._account_summary: dict[str, int] | None = None
        self._users: list[dict] | None = None
        self._identities: list[Identity] | None = None
        self._managed_policies: list[PermissionsPolicy] | None = None
        self._aws_managed_documents: dict[str, dict] = {}  # by policy ARN

    @property
    def provider_name(self) -> str:
        return "aws"

    def run_all_checks(self) -> list[Finding]:
        checks = (
            self.check_permissions_policies,
            self.check_role_trust_policies,
            self.check_users_without_mfa,
            self.check_access_keys,
            self.check_administrator_access,
            self.check_iam_full_access,
            self.check_privilege_escalation,
            self.check_power_user_access,
            self.check_lambda_escalation,
            self.check_ec2_escalation,
            self.check_root_access_keys,
            self.check_root_mfa,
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
                                groups=detail.get("GroupList", []),
                            )
                        )
        except ClientError as err:
            # Not cached, so the failure is also recorded for the other rules that need this.
            self._record_error(rule_id, err)
            return identities
        logger.debug("Found %d IAM identities", len(identities))
        self._identities = identities
        return identities

    def _list_managed_policies(self, rule_id: str) -> list[PermissionsPolicy]:
        """Customer-managed policies, each with its default version's document."""
        if self._managed_policies is not None:
            return self._managed_policies
        errors_before = len(self.errors)
        policies = []
        for policy in self._list_resources(rule_id, "list_policies", "Policies", Scope="Local"):
            arn = policy["Arn"]
            try:
                version = self.iam.get_policy_version(
                    PolicyArn=arn, VersionId=policy["DefaultVersionId"]
                )
            except ClientError as err:
                self._record_error(rule_id, err, arn)
                continue
            attachments = policy.get("AttachmentCount", 0)
            policies.append(
                PermissionsPolicy(
                    resource_type="IAMPolicy",
                    name=policy["PolicyName"],
                    arn=arn,
                    document=parse_policy_document(version["PolicyVersion"]["Document"]),
                    usage=f"attached to {attachments} identities",
                    metadata={"attachment_count": attachments},
                )
            )
        if len(self.errors) == errors_before:
            # As in _list_users, so a failure is recorded for every rule it affects.
            self._managed_policies = policies
        return policies

    def _list_permissions_policies(self, rule_id: str) -> list[PermissionsPolicy]:
        """Every customer-managed policy, and every inline policy on a user, group or role."""
        policies = list(self._list_managed_policies(rule_id))
        for identity in self._list_identities(rule_id):
            for policy in identity.inline_policies:
                policies.append(
                    PermissionsPolicy(
                        resource_type="IAMInlinePolicy",
                        name=f"{identity.name}/{policy['PolicyName']}",
                        arn=identity.arn,
                        document=parse_policy_document(policy["PolicyDocument"]),
                        usage=f"inline on {identity.kind.lower()} {identity.name}",
                        metadata={
                            "identity_type": f"IAM{identity.kind}",
                            "policy_name": policy["PolicyName"],
                        },
                    )
                )
        return policies

    def _policies_by_identity(
        self, rule_id: str, identities: list[Identity]
    ) -> dict[str, list[tuple[str, dict]]]:
        """The name and document of every policy that each identity has, by the identity's ARN.

        A user's list doesn't include the policies of its groups.
        """
        documents: dict[str, dict | None] = {
            p.arn: p.document for p in self._list_managed_policies(rule_id)
        }
        policies = {}
        for identity in identities:
            held = [
                (policy["PolicyName"], parse_policy_document(policy["PolicyDocument"]))
                for policy in identity.inline_policies
            ]
            for policy in identity.attached_policies:
                arn = policy["PolicyArn"]
                if arn not in documents and arn.split(":")[4] == "aws":
                    documents[arn] = self._read_aws_managed_policy(rule_id, arn)
                # Missing if the read failed, which is already recorded.
                if document := documents.get(arn):
                    held.append((policy["PolicyName"], document))
            policies[identity.arn] = held
        return policies

    def _read_aws_managed_policy(self, rule_id: str, arn: str) -> dict | None:
        if arn in self._aws_managed_documents:
            return self._aws_managed_documents[arn]
        try:
            version_id = self.iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            version = self.iam.get_policy_version(PolicyArn=arn, VersionId=version_id)
        except ClientError as err:
            # Not cached, so the failure is recorded for every rule it affects.
            self._record_error(rule_id, err, arn)
            return None
        document = parse_policy_document(version["PolicyVersion"]["Document"])
        self._aws_managed_documents[arn] = document
        return document

    def _caller_identity(self, rule_id: str) -> dict | None:
        """The account ID and ARN that the scan runs as."""
        if self._caller is None:
            try:
                self._caller = self.session.client("sts").get_caller_identity()
            except (ClientError, BotoCoreError) as err:
                # Not cached, so the failure is recorded for every rule it affects.
                self._record_error(rule_id, err)
        return self._caller

    def _account_id(self, rule_id: str) -> str | None:
        caller = self._caller_identity(rule_id)
        if caller is None:
            logger.warning(
                "Could not determine the account ID; every root principal in a trust "
                "policy will be treated as cross-account."
            )
            return None
        return caller["Account"]

    def _read_account_summary(self, rule_id: str) -> dict[str, int] | None:
        if self._account_summary is None:
            try:
                self._account_summary = self.iam.get_account_summary()["SummaryMap"]
            except ClientError as err:
                # Not cached, so the failure is recorded for every rule it affects.
                self._record_error(rule_id, err)
        return self._account_summary

    def _finding(self, **kwargs: Any) -> Finding:
        return Finding(provider=self.provider_name, **kwargs)

    # -- AWS-IAM-001 -----------------------------------------------------------------------

    def check_permissions_policies(self) -> list[Finding]:
        findings = []
        for policy in self._list_permissions_policies("AWS-IAM-001"):
            risky = find_wildcard_statements(policy.document)
            if not risky:
                continue
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-001",
                    severity=_worst(risky),
                    resource_type=policy.resource_type,
                    resource_name=policy.name,
                    resource_id=policy.arn,
                    title="Permissions policy is over-permissive",
                    description=f"{_describe_grants(risky)}; {policy.usage}.",
                    remediation=POLICY_REMEDIATION,
                    metadata=policy.metadata | {"statements": risky},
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

    # -- AWS-IAM-005, AWS-IAM-006 and AWS-IAM-008 ------------------------------------------

    def check_administrator_access(self) -> list[Finding]:
        return self._find_attachments(
            rule_id="AWS-IAM-005",
            severity=Severity.CRITICAL,
            policy_name="AdministratorAccess",
            effect="has full access to the AWS account",
            remediation="Detach AdministratorAccess and attach a policy limited to the actions "
            "needed. Keep administrator access to a few closely monitored roles.",
        )

    def check_iam_full_access(self) -> list[Finding]:
        # A separate rule, so accepting this doesn't also accept AdministratorAccess.
        return self._find_attachments(
            rule_id="AWS-IAM-006",
            severity=Severity.CRITICAL,
            policy_name="IAMFullAccess",
            effect="has full control of IAM, which is enough to become an administrator",
            remediation="Detach IAMFullAccess and attach a policy limited to the IAM actions "
            "needed. Use a permissions boundary for anyone who must create roles or policies.",
        )

    def check_power_user_access(self) -> list[Finding]:
        # HIGH, as AWS-IAM-001 rates a customer's own policy with the same permissions.
        return self._find_attachments(
            rule_id="AWS-IAM-008",
            severity=Severity.HIGH,
            policy_name="PowerUserAccess",
            effect="has full access to almost every AWS service except IAM",
            remediation="Detach PowerUserAccess and attach a policy limited to the services and "
            "actions needed. If developers need broad access, give it in a separate account "
            "that holds no production resources.",
        )

    def _find_attachments(
        self, *, rule_id: str, severity: Severity, policy_name: str, effect: str, remediation: str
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
                        severity=severity,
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

    # -- AWS-IAM-007 -----------------------------------------------------------------------

    def check_privilege_escalation(self) -> list[Finding]:
        findings = []
        for policy in self._list_permissions_policies("AWS-IAM-007"):
            risky = find_escalation_statements(policy.document, policy.arn)
            if not risky:
                continue
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-007",
                    severity=_worst(risky),
                    resource_type=policy.resource_type,
                    resource_name=policy.name,
                    resource_id=policy.arn,
                    title="Policy allows privilege escalation",
                    description=f"{_describe_escalation(risky)}; {policy.usage}.",
                    remediation="Limit Resource to the users, groups, roles or policies that need "
                    "managing, and leave out the policy's own holders. To delegate IAM "
                    "administration, require an iam:PermissionsBoundary condition.",
                    metadata=policy.metadata | {"statements": risky},
                )
            )
        return findings

    # -- AWS-IAM-009 and AWS-IAM-010 -------------------------------------------------------

    def check_lambda_escalation(self) -> list[Finding]:
        return self._find_role_passing(
            rule_id="AWS-IAM-009",
            find=find_lambda_escalation,
            service="Lambda",
            launch="create a Lambda function",
            launched="Lambda functions",
        )

    def check_ec2_escalation(self) -> list[Finding]:
        return self._find_role_passing(
            rule_id="AWS-IAM-010",
            find=find_ec2_escalation,
            service="EC2",
            launch="start an EC2 instance",
            launched="EC2 instances",
        )

    def _find_role_passing(
        self,
        *,
        rule_id: str,
        find: Callable[[list[tuple[str, dict]], str], list[dict]],
        service: str,
        launch: str,
        launched: str,
    ) -> list[Finding]:
        """Users, groups and roles whose policies together have the combination `find` looks for."""
        # Only AWS can use or change service-linked roles.
        identities = [
            identity
            for identity in self._list_identities(rule_id)
            if ":role/aws-service-role/" not in identity.arn
        ]
        policies = self._policies_by_identity(rule_id, identities)
        group_arns = {i.name: i.arn for i in identities if i.kind == "Group"}
        findings = []
        for identity in identities:
            own = policies[identity.arn]
            groups = [policies[group_arns[name]] for name in identity.groups if name in group_arns]
            grants = find(sum(groups, own), identity.arn)
            if not grants:
                continue
            if own_grants := find(own, identity.arn):
                grants = own_grants
            elif any(find(group, identity.arn) for group in groups):
                continue  # The finding for that group is enough.
            subject = f"{identity.kind} {identity.name}"
            if identity.kind == "Group":
                subject = f"Every member of group {identity.name}"
            sources = dict.fromkeys(f"{g['action']} (in {g['policy']})" for g in grants)
            findings.append(
                self._finding(
                    rule_id=rule_id,
                    severity=Severity.HIGH,
                    resource_type=f"IAM{identity.kind}",
                    resource_name=identity.name,
                    resource_id=identity.arn,
                    title=f"Can run code as another role through {service}",
                    description=f"{subject} can {launch} with any role that {service} can use, "
                    "and run code with that role's permissions. Allowed by "
                    f"{', '.join(sources)}.",
                    remediation="Limit iam:PassRole to the specific roles that this identity's "
                    f"{launched} need. An iam:PassedToService condition is not enough by itself.",
                    metadata={"grants": grants},
                )
            )
        return findings

    # -- AWS-IAM-011 and AWS-IAM-012 -------------------------------------------------------

    def check_root_access_keys(self) -> list[Finding]:
        summary = self._read_account_summary("AWS-IAM-011")
        if summary is None or not summary.get("AccountAccessKeysPresent"):
            return []
        return [
            self._root_finding(
                rule_id="AWS-IAM-011",
                title="Root user has an access key",
                description="The account's root user has an access key. Anyone who gets the key "
                "has full access to the account, and IAM policies can't limit it.",
                remediation="Move anything that uses the key to an IAM role, then delete the key.",
            )
        ]

    def check_root_mfa(self) -> list[Finding]:
        summary = self._read_account_summary("AWS-IAM-012")
        if summary is None or summary.get("AccountMFAEnabled"):
            return []
        # Accounts in an AWS organization can have no root password, so there is no sign-in to
        # protect. If AWS doesn't say, assume there is one.
        if not summary.get("AccountPasswordPresent", 1):
            return []
        return [
            self._root_finding(
                rule_id="AWS-IAM-012",
                title="Root user has no MFA device",
                description="The account's root user, which has full access to the account, can "
                "sign in with only a password.",
                remediation="Enable an MFA device for the root user, preferably a passkey or "
                "security key. For a member account of an AWS organization, consider removing "
                "its root user credentials instead.",
            )
        ]

    def _root_finding(self, *, rule_id: str, **kwargs: Any) -> Finding:
        caller = self._caller_identity(rule_id)
        resource_id = "root"  # if the account ID can't be read, which is already recorded
        if caller:
            partition = caller["Arn"].split(":")[1]
            resource_id = f"arn:{partition}:iam::{caller['Account']}:root"
        return self._finding(
            rule_id=rule_id,
            severity=Severity.CRITICAL,
            resource_type="IAMRootUser",
            resource_name="root",
            resource_id=resource_id,
            **kwargs,
        )
