"""Render findings as SARIF 2.1.0, the format GitHub code scanning reads.

https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support-for-code-scanning
"""

import hashlib
import json
from importlib.metadata import version
from urllib.parse import quote

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.suppressions import SuppressedFinding

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
PROJECT_URL = "https://github.com/konradkelly/iam-outpost"

LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

# GitHub turns these scores back into critical (over 9), high (7+), medium (4+) and low.
SECURITY_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}


def render_sarif(
    findings: list[Finding], suppressed: list[SuppressedFinding], errors: list[ScanError]
) -> str:
    rules: dict[str, dict] = {}
    for finding in findings + [s.finding for s in suppressed]:
        rules.setdefault(_sarif_rule_id(finding), _rule(finding))

    tool_version = version("iam_outpost")
    run = {
        "tool": {
            "driver": {
                "name": "iam-outpost",
                "version": tool_version,
                "semanticVersion": tool_version,
                "informationUri": PROJECT_URL,
                "rules": list(rules.values()),
            }
        },
        "invocations": [
            {
                "executionSuccessful": not errors,
                "toolExecutionNotifications": [_notification(e) for e in errors],
            }
        ],
        "results": [_result(f) for f in findings] + [_suppressed_result(s) for s in suppressed],
    }
    return json.dumps({"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)


def _sarif_rule_id(finding: Finding) -> str:
    """One SARIF rule per severity, because GitHub reads the severity from the rule."""
    return f"{finding.rule_id}/{finding.severity.value}"


def _rule(finding: Finding) -> dict:
    return {
        "id": _sarif_rule_id(finding),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.title},
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": LEVELS[finding.severity]},
        "properties": {
            "tags": ["security"],
            "security-severity": SECURITY_SCORES[finding.severity],
        },
    }


def _result(finding: Finding) -> dict:
    return {
        "ruleId": _sarif_rule_id(finding),
        "level": LEVELS[finding.severity],
        "message": {"text": f"{finding.resource_name}: {finding.description}"},
        "locations": [
            {
                # GitHub needs a file path, so make one up that stays the same between scans.
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": quote(
                            f"{finding.provider}/{finding.resource_type}/{finding.resource_name}"
                        )
                    },
                    "region": {"startLine": 1},
                },
                "logicalLocations": [
                    {
                        "name": finding.resource_name,
                        "fullyQualifiedName": finding.resource_id,
                        "kind": "resource",
                    }
                ],
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": _fingerprint(finding)},
    }


def _suppressed_result(suppressed: SuppressedFinding) -> dict:
    suppression = suppressed.suppression
    return _result(suppressed.finding) | {
        "suppressions": [
            {
                "kind": "external",  # recorded outside the scanned resource
                "status": "accepted",
                "justification": suppression.reason,
                "properties": {"expires": suppression.expires.isoformat()},
            }
        ]
    }


def _fingerprint(finding: Finding) -> str:
    """Identifies the same finding in later scans. Leaves out text that changes, like key ages."""
    identity = json.dumps([finding.rule_id, finding.resource_id, finding.resource_name])
    return hashlib.sha256(identity.encode()).hexdigest()


def _notification(error: ScanError) -> dict:
    return {
        "level": "error",
        "message": {
            "text": f"{error.operation} failed for {error.resource_id or 'all resources'}, so "
            f"{error.rule_id} may have missed findings. {error.code}: {error.message}"
        },
        "properties": error.to_dict(),
    }
