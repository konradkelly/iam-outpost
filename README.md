# iam-outpost

A multi-cloud IAM governance and least-privilege auditing CLI built in Python and Bash. v1 audits AWS IAM; Azure RBAC / Entra ID is planned for v2.

![Example scan of a made-up account: a table with one critical, two high and one medium finding, each with its remediation, followed by one suppressed finding](docs/example-output.svg)

*Example output from a made-up AWS account.*

## Checks (AWS)

| Rule | Severity | What it flags |
|---|---|---|
| `AWS-IAM-001` | CRITICAL / HIGH | Customer-managed policies, and inline policies on users, groups and roles, that allow `*` or `iam:*` (CRITICAL), another whole service such as `s3:*` (HIGH), or everything except a list, using `NotAction` (HIGH, or CRITICAL if `iam:*` isn't on the list) |
| `AWS-IAM-002` | CRITICAL / HIGH | Role trust policies that any AWS principal, or any customer of a shared OIDC provider such as GitHub Actions, can assume (CRITICAL), or that another account's root can assume without `sts:ExternalId` (HIGH). Conditions that limit the caller, such as `aws:PrincipalOrgID`, are taken into account |
| `AWS-IAM-003` | HIGH | Users with a console password and no MFA device |
| `AWS-IAM-004` | HIGH / MEDIUM | Active access keys older than 90 days (HIGH), or never used and older than 30 days (MEDIUM) |
| `AWS-IAM-005` | CRITICAL | Users, groups and roles with the AWS-managed `AdministratorAccess` policy attached |
| `AWS-IAM-006` | CRITICAL | Users, groups and roles with the AWS-managed `IAMFullAccess` policy attached, which lets them grant themselves any permission |
| `AWS-IAM-007` | CRITICAL / HIGH | The same policies as `AWS-IAM-001`, if one narrower IAM permission can be enough to become an administrator: because the holder can grant themselves any permission, such as with `iam:PutUserPolicy` (CRITICAL), or can take over someone else's access, such as with `iam:CreateAccessKey` (HIGH) |
| `AWS-IAM-008` | HIGH | Users, groups and roles with the AWS-managed `PowerUserAccess` policy attached, which allows almost everything except managing IAM |
| `AWS-IAM-009` | HIGH | Users, groups and roles that can run code as another role: they can give any role to a new Lambda function (`iam:PassRole` and `lambda:CreateFunction`) and run it, even if the permissions come from different policies |
| `AWS-IAM-010` | HIGH | The same, through EC2: users, groups and roles that can start a new instance with any role (`iam:PassRole` and `ec2:RunInstances` or `ec2:RequestSpotInstances`) |
| `AWS-IAM-011` | CRITICAL | A root user with an access key |
| `AWS-IAM-012` | CRITICAL | A root user with a password and no MFA device. Accounts in an AWS organization whose root password was removed are not flagged |

`AWS-IAM-007` looks for permissions that cover every user, group, role or policy, or the holder's own. It has limits:

- It doesn't check whether a `Deny` statement, a permissions boundary or an organization policy blocks the permission, so it can flag someone who can't use it.
- It doesn't flag permissions on other named resources, such as `iam:CreateAccessKey` on `user/bob`, even if `bob` is an administrator.
- It doesn't look for permissions outside IAM, such as `lambda:UpdateFunctionCode`.

`AWS-IAM-009` and `AWS-IAM-010` have the first limit too. They also don't check whether the service can use a role with more access, and don't flag `iam:PassRole` on named roles, changes to existing functions or instances, or other services that run code as a role, such as ECS.

## Install

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate        # Git Bash on Windows: source .venv/Scripts/activate
pip install -e ".[dev]"
```

## Usage

```bash
iam_outpost                                  # default AWS credentials, table output
iam_outpost --profile prod --output json
iam_outpost --output sarif                   # for GitHub code scanning
iam_outpost --fail-on HIGH                   # exit 1 if any finding is HIGH or CRITICAL
iam_outpost --suppressions accepted.toml     # leave accepted findings out of --fail-on
iam_outpost --verbose                        # debug logging to stderr
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | The scan completed, with no finding at or above `--fail-on` |
| `1` | The scan completed, and a finding met the `--fail-on` threshold |
| `2` | The scan failed or is incomplete, for example because of missing credentials or access denied |

If some reads fail, the scan carries on, reports what it found and lists the failed reads. It then exits `2`, even without `--fail-on`, because findings may be missing.

JSON output is one object:

```json
{
  "complete": false,
  "findings": [],
  "suppressed": [],
  "errors": [
    {
      "provider": "aws",
      "rule_id": "AWS-IAM-001",
      "operation": "GetPolicyVersion",
      "resource_id": "arn:aws:iam::123456789012:policy/example",
      "code": "AccessDenied",
      "message": "..."
    }
  ]
}
```

The scan only reads IAM. It needs `iam:List*`, `iam:Get*` and `sts:GetCallerIdentity`; the AWS-managed `SecurityAudit` policy covers these.

### Signing in with `aws login`

The scan uses your usual AWS credentials. To avoid long-lived access keys, sign in through the browser with `aws login`, which needs AWS CLI 2.32.0 or later. Python also needs an extra package to read those credentials:

```bash
pip install "botocore[crt]"
aws login --profile audit
iam_outpost --profile audit
```

Use a profile that has no access keys in `~/.aws/credentials`, because those are used first. A sign-in lasts up to 12 hours. Unless you are an administrator, you also need the AWS-managed `SignInLocalDevelopmentAccess` policy.

### Suppressing accepted findings

To accept a finding, such as an intentional admin role, add it to a TOML file and pass the file with `--suppressions`:

```toml
[[suppress]]
rule_id = "AWS-IAM-005"
resource_id = "arn:aws:iam::123456789012:role/BreakGlassAdmin"
resource_name = "BreakGlassAdmin"
severity = "CRITICAL"
reason = "Emergency access role, reviewed by the security team"
expires = 2027-06-30
```

Copy `rule_id`, `resource_id`, `resource_name` and `severity` from the JSON output. All six fields are required, and each entry matches one exact finding.

Suppressed findings are still reported, in their own section with the reason, but they don't count for `--fail-on`. An entry applies through its `expires` date (UTC), and then the finding counts again. It also counts again if it becomes more severe than the `severity` you accepted. You get a warning in both cases, and about entries that no longer match anything. A mistake in the file is an error (exit code `2`).

A change that keeps the same severity is not noticed. For example, a policy accepted for `s3:*` stays suppressed if it changes to `ec2:*`, since both are HIGH. Keep expiry dates short.

### GitHub code scanning

`--output sarif` writes [SARIF](https://sarifweb.azurewebsites.net/) 2.1.0, which GitHub can show under **Security and quality > Code scanning**. Private repositories need GitHub Code Security enabled. In a workflow job that already has AWS credentials and `security-events: write` permission:

```yaml
- run: iam_outpost --output sarif > iam-outpost.sarif
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: iam-outpost.sarif
    category: iam-outpost
```

- **Leave out `--fail-on` here.** Exit code `1` would stop the job before the upload.
- **Don't upload an incomplete scan.** GitHub closes alerts that are missing from the latest upload, so findings that couldn't be read would look fixed. The steps above are safe because exit code `2` stops the job. Don't add `if: always()` to the upload.
- **Paths aren't real files.** GitHub requires one, so each finding gets a path such as `aws/IAMUser/alice`. The ARN is in the SARIF file.
- **Rule IDs include the severity**, such as `AWS-IAM-001/HIGH`, because GitHub sets severity per rule. If a finding's severity changes, the old alert closes and a new one opens.
- **Suppressed findings are marked as suppressed**, with the reason. GitHub doesn't list this among the SARIF properties it supports, so expect them to appear as open alerts, and dismiss them there.

The file contains account IDs, user names and access key IDs. Don't save it as a workflow artifact in a public repository.

### Full audit script

`scripts/run_audit.sh` checks your AWS credentials, runs `ruff` and `pytest`, then runs the scan:

```bash
scripts/run_audit.sh --profile prod --output json -- --fail-on HIGH
```

## Development

```bash
ruff check .
pytest -v
```

Tests use [moto](https://github.com/getmoto/moto) and make no calls to real AWS.

GitHub Actions runs both commands on every push and pull request, on Python 3.11 and 3.13.

If the table output changes, run `python scripts/example_output.py` to update the example image at the top of this page.

## License

Released under the [MIT License](https://opensource.org/license/mit). Copyright (c) 2026 Konrad Kelly.

This project was built for educational purposes and is provided as is, without warranty.
