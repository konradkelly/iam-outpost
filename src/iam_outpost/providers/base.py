"""The interface every cloud provider implements, so the CLI and reporter stay cloud-agnostic."""

from abc import ABC, abstractmethod

from iam_outpost.models import Finding, ScanError


class CloudProvider(ABC):
    def __init__(self) -> None:
        # Reads that failed during the last run_all_checks(). Non-empty means the scan is
        # incomplete: a provider must record a failed read here, never just log and skip it.
        self.errors: list[ScanError] = []

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Short provider identifier, e.g. "aws". Used as Finding.provider."""

    @abstractmethod
    def run_all_checks(self) -> list[Finding]:
        """Run every check and return the combined findings, most severe first.

        Failed reads go in `self.errors`; the findings that could be determined are still returned.
        """

    @staticmethod
    def sort_findings(findings: list[Finding]) -> list[Finding]:
        return sorted(findings, key=lambda f: (-f.severity.rank, f.rule_id, f.resource_name))
