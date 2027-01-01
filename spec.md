# Project Specification: `iam-outpost` (v1)

## 1. Overview & Purpose
`iam-outpost` is a multi-cloud IAM governance and least-privilege auditing CLI built in Python and Bash.
- **v1 Scope:** Full AWS IAM auditing engine, standardized provider-agnostic data models, rich terminal/JSON reporting, Bash CI/execution wrappers, and offline `moto` unit tests.
- **v2 Readiness:** Must implement a pluggable `CloudProvider` abstract base class so an Azure RBAC/Entra ID provider (`--provider azure`) can be added in v2 without refactoring the CLI, models, or reporter.

## 2. Tech Stack & Dependencies
- **Language:** Python 3.11+ & Bash (`#!/usr/bin/env bash` with `set -euo pipefail`)
- **Build System:** `pyproject.toml` using `setuptools` with `src/` layout (`src/iam_outpost/`)
- **Core Runtime Dependencies:**
  - `boto3>=1.35.0` (AWS SDK)
  - `rich>=13.7.0` (CLI table formatting and colorized output)
- **Optional Extras:**
  - `azure = ["azure-identity>=1.17.0", "azure-mgmt-authorization>=4.0.0"]` (Stubbed for v2)
  - `dev = ["pytest>=8.0.0", "moto[iam,sts]>=5.0.0", "ruff>=0.6.0"]`
- **CLI Entrypoint:** `iam_outpost = "iam_outpost.cli:main"`

## 3. Directory Structure
Create and adhere strictly to the following repository layout:

```text
iam-outpost/
├── SPEC.md
├── pyproject.toml
├── .gitignore
├── README.md
├── scripts/
│   └── run_audit.sh           # Bash entrypoint: validates AWS auth, runs ruff & pytest, executes CLI
├── src/
│   └── iam_outpost/
│       ├── __init__.py
│       ├── cli.py             # argparse CLI entrypoint
│       ├── models.py          # Standardized Finding dataclass & Severity enum
│       ├── reporter.py        # Outputs findings as Rich table or structured JSON
│       └── providers/
│           ├── __init__.py
│           ├── base.py        # Abstract Base Class (CloudProvider)
│           ├── aws.py         # v1 AWS IAM scanner implementation
│           └── azure.py       # v2 placeholder raising NotImplementedError with clear message
└── tests/
    ├── __init__.py
    └── test_aws_provider.py   # Offline unit tests using moto
```

## 4. Data Models (`src/iam_outpost/models.py`)
All providers must normalize their scan results into a unified schema so `reporter.py` remains 100% cloud-agnostic:

```python
from dataclasses import dataclass, field, asdict
from enum import Enum

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass
class Finding:
    provider: str              # e.g., "aws" or "azure"
    rule_id: str               # e.g., "AWS-IAM-001"
    severity: Severity
    resource_type: str         # e.g., "IAMPolicy", "IAMRole", "IAMUser"
    resource_name: str
    resource_id: str           # ARN for AWS, Resource ID for Azure
    title: str
    description: str
    remediation: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data
```

## 5. Provider Interface (`src/iam_outpost/providers/base.py`)
Define an abstract base class `CloudProvider`:
- `provider_name` (property -> `str`)
- `run_all_checks() -> list[Finding]` (orchestrates all individual checks and returns a combined, sorted list of `Finding` objects)

## 6. AWS Provider Requirements (`src/iam_outpost/providers/aws.py`)
Implement `AWSProvider(CloudProvider)` accepting an optional `profile: str | None = None` to initialize `boto3.Session(profile_name=profile)`. Always use `boto3` paginators where applicable and catch `botocore.exceptions.ClientError` gracefully using Python's `logging` module.

Implement these four core v1 security & hygiene rules:
1. **`AWS-IAM-001` (CRITICAL/HIGH) — Over-Permissive Customer-Managed Policies:**
   - Paginate `iam.list_policies(Scope="Local")` and inspect default policy versions (`iam.get_policy_version()`).
   - Normalize `Action` and `Resource` fields (handle both `str` and `list[str]`).
   - Flag `Effect == "Allow"` statements containing `"*"` (`CRITICAL`) or service-wide wildcards like `"iam:*"` or `"s3:*"` (`HIGH`).
2. **`AWS-IAM-002` (CRITICAL/HIGH) — Over-Permissive Role Trust Policies:**
   - Paginate `iam.list_roles()` and inspect `AssumeRolePolicyDocument`.
   - Flag statements allowing `"Principal": "*"` (`CRITICAL`) or cross-account root principals (`arn:aws:iam::<account>:root`) without an `sts:ExternalId` condition (`HIGH`).
3. **`AWS-IAM-003` (HIGH) — IAM Users Without MFA:**
   - Paginate `iam.list_users()`. Check `iam.list_mfa_devices(UserName=...)`.
   - Flag console-enabled users (check `iam.get_login_profile()`; ignore `NoSuchEntity` as API-only users) who have zero MFA devices attached.
4. **`AWS-IAM-004` (MEDIUM/HIGH) — Stale or Unused IAM Access Keys:**
   - For each user, call `iam.list_access_keys()`.
   - Flag `Active` keys older than 90 days (`HIGH`) or active keys that have never been used (`iam.get_access_key_last_used()` has no `LastUsedDate`) and were created over 30 days ago (`MEDIUM`).

## 7. CLI Requirements (`src/iam_outpost/cli.py`)
Use `argparse` to support:
- `--provider`: Choices `["aws", "azure"]`, default `"aws"`.
- `--profile`: Optional AWS CLI profile name (passed to `AWSProvider`).
- `--output`: Choices `["table", "json"]`, default `"table"`.
- `--fail-on`: Optional severity threshold (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`). If any finding meets or exceeds this severity, exit with code `1` (useful for CI/CD gates); otherwise exit `0`.
- `--verbose`: Enables `DEBUG` level logging; default logging level is `WARNING` so clean output isn't polluted unless requested.

## 8. Bash Orchestration Script (`scripts/run_audit.sh`)
Create an executable Bash script (`chmod +x`) that:
1. Accepts optional arguments for `--profile` and `--output`.
2. Checks if `aws sts get-caller-identity` succeeds for the target profile; prints a clear error message and exits `1` if credentials are missing/expired.
3. Runs `ruff check src tests` and `pytest -q` before scanning.
4. Executes `iam_outpost --provider aws ...`.

## 9. Testing & Quality Criteria
- **Zero Live AWS Calls in Tests:** `tests/test_aws_provider.py` must use `@mock_aws` from `moto` to create synthetic vulnerable and compliant IAM policies, roles, trust policies, and users (with/without MFA and aged access keys).
- **Test Coverage:** Verify each rule (`AWS-IAM-001` through `AWS-IAM-004`) catches positive violations and ignores compliant resources.
- **Linter Clean:** All Python files must pass `ruff check` with zero errors.

## 10. Implementation Instructions for Claude Code
1. Scaffold the directory structure, `pyproject.toml`, and `.gitignore` first.
2. Implement `models.py`, `providers/base.py`, `providers/azure.py`, and `reporter.py`.
3. Implement `providers/aws.py` and `cli.py`.
4. Implement `tests/test_aws_provider.py` and `scripts/run_audit.sh`.
5. Run `pip install -e ".[dev]"`, `ruff check .`, and `pytest -v` to verify everything passes before finishing.

## 11. v1.1: Trustworthy AWS Results
v1.1 closes three gaps in v1: a scan could pass after failing to read part of the account, permissions granted outside customer-managed policies were not audited, and trust policy conditions were mostly ignored. Where this section differs from sections 4-9, this section applies.

### 11.1 Incomplete Scan Reporting (implemented)
A scan that could not read everything must never look like a clean scan.
- **Model:** `models.py` defines a cloud-agnostic `ScanError` dataclass: `provider`, `rule_id` (the affected rule), `operation`, `resource_id` (`None` when listing the resources failed), `code`, `message`, and `to_dict()`.
- **Provider interface:** `CloudProvider` has an `errors: list[ScanError]` attribute, reset by each `run_all_checks()`. The signature of `run_all_checks()` is unchanged.
- **AWS provider:**
  - Record every `ClientError` from a read in `errors` as well as logging it, then continue with the remaining resources and rules. Keep findings from pages read before a failure.
  - If listing users fails, record it for both `AWS-IAM-003` and `AWS-IAM-004`.
  - `NoSuchEntity` for a resource that was already listed means it was deleted during the scan. It is not an error.
  - Never infer a finding from a failed read. If a key's last use cannot be read, do not report it as never used, and omit `last_used` from the metadata of any other finding for that key.
- **JSON output:** An object, `{"complete": bool, "findings": [...], "errors": [...]}`. This replaces the v1 top-level array.
- **Table output:** After the findings, print a "Scan incomplete" notice and a table of the failed reads. Do not print the green "No findings." message for an incomplete scan.
- **Exit codes:** `0` complete and below the threshold, `1` complete and `--fail-on` met, `2` failed or incomplete. `2` takes precedence over `1` and applies without `--fail-on`.

### 11.2 Full Permission Coverage (implemented)
- **Data source:** Use the `iam.get_account_authorization_details()` paginator to read users, groups, roles, their inline policies and their attached managed policies.
- **Inline policies:** Apply `AWS-IAM-001` to inline policies on users, groups and roles, with the same severities. Use `resource_type` `IAMInlinePolicy`, a `resource_name` of `<identity>/<policy>`, and the identity's ARN as `resource_id`.
- **`NotAction`:** `AWS-IAM-001` also flags `Allow` statements that use `NotAction` (`HIGH`), because they grant every action except those listed. Ignore `NotAction: "*"`, which grants nothing.
- **`AWS-IAM-005` (CRITICAL) - Administrator Access Attachments:** Flag each user, group or role with the AWS-managed `AdministratorAccess` policy attached, in any AWS partition. A customer-managed policy with the same name does not count.
- **Failed reads:** If `get_account_authorization_details()` fails, record it for both `AWS-IAM-001` and `AWS-IAM-005`.

### 11.3 Condition-Aware Trust Policies (implemented)
`AWS-IAM-002` evaluates each statement's conditions before flagging it.
- **Conditions that count:** `StringEquals`, `StringEqualsIgnoreCase`, `StringLike`, `ArnEquals` and `ArnLike`, alone or with `ForAnyValue:`. Negated operators, `...IfExists` and `ForAllValues:` never count, because they also pass when the key is missing. Keys are case-insensitive. If a condition lists several values, every value must be specific enough.
- **Any principal (`"*"`):**
  - Not flagged if limited by `aws:PrincipalOrgID`, `aws:PrincipalOrgPaths`, or an `aws:PrincipalArn` with a fixed account and at least part of a name.
  - If limited only to certain accounts (`aws:PrincipalAccount` or `aws:PrincipalArn`), treat it as trusting those accounts' roots.
  - Otherwise `CRITICAL`. Network, MFA and `sts:ExternalId` conditions do not lower it, because they do not limit which accounts can call.
- **Cross-account root (`HIGH`):** Not flagged if limited by `sts:ExternalId` (not only wildcards), or by an organization or principal condition as above.
- **Shared OIDC providers (`CRITICAL`):** Some providers, such as GitHub Actions, GitLab and Terraform Cloud, use one issuer for all customers. Flag a role that trusts one unless a condition limits the claim that identifies the customer, usually `<provider>:sub`. A wildcard may only come after a complete owner name: `repo:my-org/*` passes, `repo:*` and `repo:my-org*` do not.
  - Use the provider and claim list from the AWS IAM User Guide, "Identity-provider controls for shared OIDC providers", except IBM Turbonomic, whose issuer URLs change. AWS enforces these claims only when a role is created or updated, so older roles can still be open.
  - Trust in any other OIDC or SAML provider is not evaluated.

### 11.4 Testing
- Simulate denied reads offline with `moto`. Cover a denied read for each rule, a listing that fails partway, exit code precedence, and both output formats.
- For 11.2, cover a violating and a compliant case for each identity type.
- For 11.3, cover conditions that restrict the caller and look-alikes that do not.
- `.github/workflows/ci.yml` runs `ruff check .` and `pytest -v` on every push and pull request. It needs no AWS credentials.

## 12. v1.2: Suppressions (implemented)
Lets a team accept known findings so `--fail-on` stays usable, without hiding them. Implemented in `src/iam_outpost/suppressions.py`, which is cloud-agnostic, and tested in `tests/test_suppressions.py`.
- **CLI:** `--suppressions FILE`. There is no default file, so a scan never applies suppressions it was not asked to.
- **File format:** TOML with `[[suppress]]` entries. Every entry needs `rule_id`, `resource_id`, `resource_name`, `severity`, `reason` and `expires` (a TOML date).
- **Matching:** Exact on `rule_id`, `resource_id` and `resource_name`, with no wildcards. Both resource fields are needed because all inline policies on an identity share its ARN as their `resource_id`.
- **Severity:** `severity` is the highest severity accepted. If the finding becomes more severe, it counts again, and a warning is logged. A less severe finding stays suppressed.
- **Expiry:** An entry applies through its `expires` date in UTC. After that the finding counts again, and a warning is logged.
- **Invalid files:** A missing or malformed file, a missing or unknown field, an empty value or a wrong type is an error, reported before the scan starts, with exit code `2`.
- **Reporting:** Suppressed findings are left out of `findings` and `--fail-on`. JSON lists them under `suppressed`, each with a `suppression` object holding `reason` and `expires`. The table output shows them in a separate table.
- **Unused entries:** After a complete scan, log a warning for each entry that matches no finding.
- **Incomplete scans:** Suppressions never hide failed reads, and the exit code is still `2`.

## 13. v1.3: IAM Administration Is Administrator Access (implemented)
Anyone with full control of IAM can grant themselves any permission, so it is rated like `*`. Where this section differs from sections 6 and 11.2, this section applies.
- **`AWS-IAM-001`:** `iam:*` is `CRITICAL`, whatever its `Resource`. Other service-wide wildcards stay `HIGH`. `Allow` with `NotAction` is `CRITICAL` unless the list includes `iam:*`, and otherwise `HIGH`. Action names are case-insensitive.
- **`AWS-IAM-006` (CRITICAL) - IAM Full Access Attachments:** Flag each user, group or role with the AWS-managed `IAMFullAccess` policy attached, in any AWS partition. It is separate from `AWS-IAM-005` so that suppressing one does not suppress the other.
- **Failed reads:** If `get_account_authorization_details()` fails, record it for `AWS-IAM-006` too.

## 14. v1.4: SARIF Output (implemented)
`--output sarif` writes SARIF 2.1.0 for GitHub code scanning. Implemented in `src/iam_outpost/sarif.py`, which is cloud-agnostic, and tested in `tests/test_sarif.py`. Exit codes are the same as for the other formats.
- **Rules:** One SARIF rule per `rule_id` and severity, with the ID `<rule_id>/<severity>`, because GitHub reads severity from the rule. Only rules with findings are listed. Every finding with the same `rule_id` and severity must therefore have the same `title`, so both kinds of `AWS-IAM-001` finding are titled "Permissions policy is over-permissive".
- **Severity:** `level` is `error` for `CRITICAL` and `HIGH`, `warning` for `MEDIUM` and `note` for `LOW`. `security-severity` is a score in the range GitHub uses for the same severity.
- **Location:** GitHub requires a file path, so use the relative path `<provider>/<resource_type>/<resource_name>`, percent-encoded. `resource_id` goes in `logicalLocations`.
- **Fingerprint:** A hash of `rule_id`, `resource_id` and `resource_name`, so an alert keeps its identity when its description changes.
- **Suppressed findings:** Included as results with a `suppressions` entry of kind `external`, holding the reason and expiry date.
- **Incomplete scans:** `executionSuccessful` is `false`, and each failed read is listed in `toolExecutionNotifications`.

## 15. v1.5: Privilege Escalation (implemented)
**`AWS-IAM-007` (CRITICAL/HIGH) - Privilege Escalation Permissions** flags policies with an IAM permission that can be enough, without any other, to become an administrator. The list comes from https://pathfinding.cloud and Rhino Security Labs' "AWS IAM Privilege Escalation".
- **Policies:** The same as `AWS-IAM-001`: customer-managed policies, and inline policies on users, groups and roles.
- **`CRITICAL`, the holder can grant themselves any permission:** `iam:AttachUserPolicy`, `iam:AttachGroupPolicy`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`, `iam:PutGroupPolicy`, `iam:PutRolePolicy`, `iam:CreatePolicyVersion`.
- **`HIGH`, it depends on someone, or an old policy version, having more access to take over:** `iam:AddUserToGroup`, `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:SetDefaultPolicyVersion`, `iam:UpdateAssumeRolePolicy`.
- **Actions:** Case-insensitive, with `*` and `?` anywhere in the pattern. Leave out statements that `AWS-IAM-001` rates `CRITICAL`, such as `iam:*`, so they are not reported twice.
- **Resources:** Flag a statement if it covers every resource of the type the action needs, in the holder's account. Also flag `CRITICAL` actions on the holder's own user, group, role or policy, including `user/${aws:username}`. Do not flag `HIGH` actions on the holder's own user, because managing your own credentials is normal. Treat `NotResource` as every resource.
- **Conditions that count:** The operators are those in section 11.3. A statement is not flagged if limited by:
  - `iam:PolicyARN`, unless a value allows `AdministratorAccess` or `IAMFullAccess`
  - `iam:PermissionsBoundary`, with at least part of a policy name
  - `aws:ResourceTag/...` or `iam:ResourceTag/...`, with no wildcards
- **Not evaluated:** `Deny` statements, permissions boundaries, organization policies, other named resources, combinations such as `iam:PassRole` with `lambda:CreateFunction`, and permissions outside IAM. The first three can cause false alarms and the rest can cause missed findings, so the README lists them.
- **Failed reads:** A failed read of a policy, or of `get_account_authorization_details()`, is recorded for both `AWS-IAM-001` and `AWS-IAM-007`.

## 16. v1.6: Power User Access (implemented)
- **`AWS-IAM-008` (HIGH) - Power User Access Attachments:** Flag each user, group or role with the AWS-managed `PowerUserAccess` policy attached, in any AWS partition. A customer-managed policy with the same name does not count.
- **Severity:** `HIGH`, because the policy allows every action except managing IAM, AWS Organizations and account settings. `AWS-IAM-001` gives a customer's own policy with the same permissions the same severity.
- **Failed reads:** If `get_account_authorization_details()` fails, record it for `AWS-IAM-008` too.

## 17. v1.7: Dangerous Permission Combinations (implemented)
**`AWS-IAM-009` (HIGH) - Running Code as Another Role Through Lambda** flags each user, group or role that can create a Lambda function, give it any role, and run it. The function's code then has that role's permissions, which may be more than its creator has.
- **Combination:** All three of:
  - `iam:PassRole`, to give the function a role
  - `lambda:CreateFunction`
  - a way to run the function: `lambda:InvokeFunction`, `lambda:AddPermission` (lets someone else invoke it) or `lambda:CreateEventSourceMapping` (runs it when a message arrives, such as from a queue)
- **Checked for each user, group or role, not for each policy:** The permissions can come from different policies. Combine its inline, customer-managed and AWS-managed policies, and for a user, those of its groups. If a group has the combination, report the group, and not its members unless their own policies also have it. Policies that nobody has are not flagged.
- **Severity:** `HIGH`, because it depends on a role that Lambda can use having more access.
- **Resources:** `iam:PassRole` must cover every role in the account. `lambda:CreateFunction` can be limited to some function names, because the holder chooses the name of a new function, but the permission to run it must cover one of the same names. `lambda:CreateEventSourceMapping` only works with `*`. Treat `NotResource` as every resource. Compare ARNs one part at a time, so a `*` for the region cannot also match part of the name.
- **Actions:** As in section 15, and also `NotAction`, so `PowerUserAccess` with `iam:PassRole` is flagged.
- **Conditions that count:** The operators are those in section 11.3.
  - `iam:PassedToService`, if it leaves out `lambda.amazonaws.com`
  - A condition key that the action does not support, because AWS then denies the action
  - Resource tags do not count for `iam:PassRole`, because AWS documents them as unreliable for it
- **Left out:** Anyone who already has full control of IAM, with no conditions, and service-linked roles, which only AWS can change. A statement that gives full control of IAM with a condition does not count towards the combination.
- **Not evaluated:** `Deny` statements, permissions boundaries, organization policies, whether Lambda can use a more powerful role, `iam:PassRole` on named roles, other services that run code as a role (section 18 covers EC2), and changes to existing functions.
- **Failed reads:** A failed read of a policy, or of `get_account_authorization_details()`, is recorded for `AWS-IAM-009` too.

## 18. v1.8: Running Code as Another Role Through EC2 (implemented)
**`AWS-IAM-010` (HIGH) - Running Code as Another Role Through EC2** flags each user, group or role that can start an EC2 instance with any role. An instance runs the startup script it is given, so that script has the role's permissions, which may be more than the person who started it has. It works like `AWS-IAM-009` (section 17), with these differences:
- **Combination:** Both of:
  - `iam:PassRole`, to give the instance a role
  - a way to start one: `ec2:RunInstances` or `ec2:RequestSpotInstances`
- **A separate rule:** Accepting one service in a suppressions file does not accept the other. Someone with both combinations gets a finding for each.
- **Resources:** AWS checks a launch against several resources, so each must be covered, by one statement or by several:
  - `ec2:RunInstances`: an image, a subnet, and any new instance and network interface
  - `ec2:RequestSpotInstances`: an image and any new Spot request
  - Volumes, security groups and key pairs are not checked, because not every launch needs them
- **Conditions that count:**
  - `iam:PassedToService`, if it leaves out `ec2.amazonaws.com`
  - `ec2:InstanceProfile` on `ec2:RunInstances`, unless it allows every instance profile
  - A condition key that the action does not support
- **Not evaluated:** As in section 17, and also whether the more powerful role has an instance profile, which EC2 needs, and changes to existing instances, such as with `ec2:AssociateIamInstanceProfile`. In AWS China, an `iam:PassedToService` condition that only lists `ec2.amazonaws.com.cn` is treated as leaving EC2 out.
- **Failed reads:** As in section 17, recorded for `AWS-IAM-010` too.

## 19. v1.9: Root User (implemented)
The root user has full access to the account, and IAM policies can't limit it. Both rules read `iam.get_account_summary()`.
- **`AWS-IAM-011` (CRITICAL) - Root Access Keys:** Flag the account if `AccountAccessKeysPresent` is not `0`. AWS doesn't document whether that includes inactive keys, so the finding doesn't say that the key is active.
- **`AWS-IAM-012` (CRITICAL) - Root User Without MFA:** Flag the account if `AccountMFAEnabled` is `0`, unless `AccountPasswordPresent` is `0`. Member accounts of an AWS organization can have no root credentials, so there is no sign-in to protect. AWS Security Hub's control IAM.9 also passes accounts without root credentials. If `AccountPasswordPresent` is missing, assume there is a password.
- **Separate rules:** Accepting one in a suppressions file does not accept the other.
- **Resource:** `resource_type` is `IAMRootUser`, `resource_name` is `root` and `resource_id` is the root user's ARN, in the account's own partition. If the account ID can't be read, report the finding with `root` as its `resource_id`, and record the failed read.
- **Not evaluated:** Root signing certificates, the type of MFA device, and when the root user last signed in.
- **Failed reads:** If `get_account_summary()` fails, record it for both rules.
