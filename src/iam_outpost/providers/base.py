"""The interface every cloud provider implements, so the CLI and reporter stay cloud-agnostic."""

from abc import ABC, abstractmethod

from iam_outpost.models import Finding


class CloudProvider(ABC):
    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Short provider identifier, e.g. "aws". Used as Finding.provider."""

    @abstractmethod
    def run_all_checks(self) -> list[Finding]:
        """Run every check and return the combined findings, most severe first."""

    @staticmethod
    def sort_findings(findings: list[Finding]) -> list[Finding]:
        return sorted(findings, key=lambda f: (-f.severity.rank, f.rule_id, f.resource_name))
