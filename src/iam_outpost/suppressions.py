"""Accepted findings: load them from a TOML file and set them apart from the rest."""

import logging
import tomllib
from dataclasses import dataclass, fields
from datetime import date, datetime
from pathlib import Path

from iam_outpost.models import Finding, Severity

logger = logging.getLogger(__name__)


class SuppressionError(ValueError):
    """The suppressions file is missing or invalid."""


@dataclass(frozen=True)
class Suppression:
    """One accepted finding. The first three fields identify it exactly, without wildcards."""

    rule_id: str
    resource_id: str
    resource_name: str
    severity: Severity  # the highest severity accepted
    reason: str
    expires: date  # the last day the suppression applies

    def matches(self, finding: Finding) -> bool:
        return (self.rule_id, self.resource_id, self.resource_name) == (
            finding.rule_id,
            finding.resource_id,
            finding.resource_name,
        )


@dataclass(frozen=True)
class SuppressedFinding:
    finding: Finding
    suppression: Suppression

    def to_dict(self) -> dict:
        return self.finding.to_dict() | {
            "suppression": {
                "reason": self.suppression.reason,
                "expires": self.suppression.expires.isoformat(),
            }
        }


def load_suppressions(path: str) -> list[Suppression]:
    """Read [[suppress]] entries. Any mistake is an error, so no entry is silently ignored."""
    try:
        # utf-8-sig: Windows PowerShell adds a byte order mark, which tomllib rejects.
        document = tomllib.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as err:
        raise SuppressionError(f"cannot read suppressions file: {err}") from err

    entries = document.pop("suppress", [])
    if document or not isinstance(entries, list):
        raise SuppressionError(f"{path}: expected only [[suppress]] entries")
    return [_parse_entry(entry, f"{path}: entry {n}") for n, entry in enumerate(entries, 1)]


def _parse_entry(entry: object, where: str) -> Suppression:
    if not isinstance(entry, dict):
        raise SuppressionError(f"{where}: expected a [[suppress]] table")
    names = [f.name for f in fields(Suppression)]
    if missing := [name for name in names if name not in entry]:
        raise SuppressionError(f"{where}: missing {', '.join(missing)}")
    if unknown := sorted(set(entry) - set(names)):
        raise SuppressionError(f"{where}: unknown field {', '.join(unknown)}")
    for name in names:
        value = entry[name]
        if name == "expires":
            # A datetime is also a date in Python, but comparing the two fails.
            if not isinstance(value, date) or isinstance(value, datetime):
                raise SuppressionError(f"{where}: expires must be an unquoted date: 2027-06-30")
        elif not isinstance(value, str) or not value.strip():
            raise SuppressionError(f"{where}: {name} must be non-empty text")
    try:
        severity = Severity(entry["severity"].upper())
    except ValueError:
        raise SuppressionError(f"{where}: severity must be one of {', '.join(Severity)}") from None
    return Suppression(**entry | {"severity": severity})


def apply_suppressions(
    findings: list[Finding], suppressions: list[Suppression], today: date
) -> tuple[list[Finding], list[SuppressedFinding]]:
    """Split findings into those that still count and those that are suppressed."""
    active, suppressed = [], []
    for finding in findings:
        matching = [s for s in suppressions if s.matches(finding)]
        applicable = [
            s for s in matching if s.expires >= today and s.severity.rank >= finding.severity.rank
        ]
        if applicable:
            suppressed.append(SuppressedFinding(finding, applicable[0]))
            continue
        active.append(finding)
        for s in matching:
            if s.expires < today:
                problem = f"expired on {s.expires}"
            else:
                problem = f"accepts up to {s.severity}, but the finding is now {finding.severity}"
            logger.warning("Suppression of %s for %s %s", s.rule_id, s.resource_name, problem)
    return active, suppressed


def warn_unused(suppressions: list[Suppression], findings: list[Finding]) -> None:
    """Point out entries that match nothing: the problem is fixed, or the entry has a typo."""
    for s in suppressions:
        if not any(s.matches(f) for f in findings):
            logger.warning("Suppression of %s for %s matches nothing", s.rule_id, s.resource_name)
