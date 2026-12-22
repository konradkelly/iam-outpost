"""Azure RBAC / Entra ID provider: a placeholder until v2."""

from iam_outpost.models import Finding
from iam_outpost.providers.base import CloudProvider


class AzureProvider(CloudProvider):
    @property
    def provider_name(self) -> str:
        return "azure"

    def run_all_checks(self) -> list[Finding]:
        raise NotImplementedError(
            "The Azure provider (RBAC / Entra ID) is planned for v2 and is not available yet. "
            "Use --provider aws."
        )
