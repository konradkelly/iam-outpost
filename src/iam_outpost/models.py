"""Provider-agnostic data models shared by every cloud provider and the reporter."""

from dataclasses import asdict, dataclass, field
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Higher is more severe. Used for sorting and for --fail-on thresholds."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


@dataclass
class Finding:
    provider: str  # e.g., "aws" or "azure"
    rule_id: str  # e.g., "AWS-IAM-001"
    severity: Severity
    resource_type: str  # e.g., "IAMPolicy", "IAMRole", "IAMUser"
    resource_name: str
    resource_id: str  # ARN for AWS, Resource ID for Azure
    title: str  # the same for every finding with this rule_id and severity
    description: str
    remediation: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanError:
    """A read that failed during a scan, so the named rule may have missed findings."""

    provider: str
    rule_id: str  # the rule whose results are affected
    operation: str  # the API call that failed, e.g., "GetPolicyVersion"
    resource_id: str | None  # None when listing the resources itself failed
    code: str  # e.g., "AccessDenied"
    message: str

    def to_dict(self) -> dict:
        return asdict(self)
