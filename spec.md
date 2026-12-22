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