"""AWS IAM provider (v1): least-privilege and hygiene checks AWS-IAM-001 to AWS-IAM-004."""

import json
import logging
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.providers.base import CloudProvider

logger = logging.getLogger(__name__)

STALE_KEY_DAYS = 90
UNUSED_KEY_DAYS = 30

# An account's root principal: "arn:aws:iam::123456789012:root", or the bare account ID.
_ROOT_PRINCIPAL = re.compile(r"^(?:arn:aws[\w-]*:iam::)?(\d{12})(?::root)?$")


def normalize_to_list(value: Any) -> list:
    """IAM policy JSON allows Statement, Action, Resource and Principal to be a value or a list."""
    if value is None:
        return []
    if isinstance(value, (str, dict)):
        return [value]
    return list(value)


def parse_policy_document(document: str | dict) -> dict:
    """boto3 usually decodes policy documents, but the raw API returns URL-encoded JSON."""
    if isinstance(document, str):
        return json.loads(unquote(document))
    return document


def find_wildcard_statements(policy_doc: dict) -> list[dict]:
    """Allow statements granting every action ("*") or every action of a service ("s3:*")."""
    risky = []
    for stmt in normalize_to_list(policy_doc.get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        actions = normalize_to_list(stmt.get("Action"))
        full = [a for a in actions if a in ("*", "*:*")]
        service = [a for a in actions if a not in full and a.endswith(":*")]
        if not (full or service):
            continue
        risky.append(
            {
                "sid": stmt.get("Sid", "NoSid"),
                "severity": (Severity.CRITICAL if full else Severity.HIGH).value,
                "wildcard_actions": full + service,
                "resources": normalize_to_list(stmt.get("Resource")),
            }
        )
    return risky


def _has_external_id(stmt: dict) -> bool:
    conditions = stmt.get("Condition") or {}
    return any(
        key.lower() == "sts:externalid"
        for operator_block in conditions.values()
        for key in operator_block
    )


def find_risky_trust_statements(trust_doc: dict, own_account_id: str | None) -> list[dict]:
    """Trust policy statements letting anyone, or another account without an ExternalId, assume."""
    risky = []
    for stmt in normalize_to_list(trust_doc.get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        aws_principals = (
            normalize_to_list(principal.get("AWS")) if isinstance(principal, dict) else []
        )
        sid = stmt.get("Sid", "NoSid")

        if principal == "*" or "*" in aws_principals:
            risky.append(
                {
                    "sid": sid,
                    "severity": Severity.CRITICAL.value,
                    "principal": "*",
                    "reason": "Any AWS principal can assume this role",
                }
            )
            continue

        if _has_external_id(stmt):
            continue
        for p in aws_principals:
            match = _ROOT_PRINCIPAL.match(p)
            if match and match.group(1) != own_account_id:
                risky.append(
                    {
                        "sid": sid,
                        "severity": Severity.HIGH.value,
                        "principal": p,
                        "reason": f"Account {match.group(1)} can assume this role "
                        "without an sts:ExternalId condition",
                    }
                )
    return risky


def _worst(statements: list[dict]) -> Severity:
    severities = [Severity(stmt["severity"]) for stmt in statements]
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

    @property
    def provider_name(self) -> str:
        return "aws"

    def run_all_checks(self) -> list[Finding]:
        checks = (
            self.check_customer_managed_policies,
            self.check_role_trust_policies,
            self.check_users_without_mfa,
            self.check_access_keys,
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
            actions = sorted({action for stmt in risky for action in stmt["wildcard_actions"]})
            attachments = policy.get("AttachmentCount", 0)
            findings.append(
                self._finding(
                    rule_id="AWS-IAM-001",
                    severity=_worst(risky),
                    resource_type="IAMPolicy",
                    resource_name=policy["PolicyName"],
                    resource_id=arn,
                    title="Customer-managed policy grants wildcard actions",
                    description=f"Allows {', '.join(actions)}; "
                    f"attached to {attachments} identities.",
                    remediation="Replace wildcard actions with the specific actions the "
                    "workload needs. IAM Access Analyzer can generate a policy from "
                    "CloudTrail activity.",
                    metadata={"attachment_count": attachments, "statements": risky},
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
                    "third-party access, require an sts:ExternalId condition.",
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
