"""Render findings as a Rich table, JSON or SARIF. Knows nothing about individual clouds."""

import json
import sys
from collections import Counter

from rich.console import Console
from rich.table import Table
from rich.text import Text

from iam_outpost.models import Finding, ScanError, Severity
from iam_outpost.sarif import render_sarif
from iam_outpost.suppressions import SuppressedFinding

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def render_json(
    findings: list[Finding], suppressed: list[SuppressedFinding], errors: list[ScanError]
) -> str:
    document = {
        "complete": not errors,
        "findings": [f.to_dict() for f in findings],
        "suppressed": [s.to_dict() for s in suppressed],
        "errors": [e.to_dict() for e in errors],
    }
    return json.dumps(document, indent=2, default=str)


def render_table(
    findings: list[Finding],
    suppressed: list[SuppressedFinding],
    errors: list[ScanError],
    console: Console | None = None,
) -> None:
    console = console or Console()
    if findings:
        _print_findings(findings, console)
    elif errors:
        console.print("[yellow]No findings in what could be read.[/yellow]")
    elif suppressed:
        console.print("[bold green]No findings, apart from suppressed ones.[/bold green]")
    else:
        console.print("[bold green]No findings.[/bold green]")
    if suppressed:
        _print_suppressed(suppressed, console)
    if errors:
        _print_errors(errors, console)


def _print_findings(findings: list[Finding], console: Console) -> None:
    table = Table(title=f"IAM Outpost findings ({len(findings)})", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Resource", overflow="fold")
    table.add_column("Finding", overflow="fold")
    table.add_column("Remediation", overflow="fold")

    for f in findings:
        table.add_row(
            Text(f.severity.value, style=SEVERITY_STYLES[f.severity]),
            f.rule_id,
            Text(f"{f.resource_type}\n{f.resource_name}"),
            Text(f"{f.title}\n", style="bold") + Text(f.description),
            Text(f.remediation),
        )
    console.print(table)

    counts = Counter(f.severity for f in findings)
    summary = Text("Summary: ")
    for i, severity in enumerate(Severity):
        if i:
            summary.append("  ")
        summary.append(
            f"{severity.value} {counts.get(severity, 0)}", style=SEVERITY_STYLES[severity]
        )
    console.print(summary)


def _print_suppressed(suppressed: list[SuppressedFinding], console: Console) -> None:
    table = Table(title=f"\nSuppressed findings ({len(suppressed)})", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Resource", overflow="fold")
    table.add_column("Reason", overflow="fold")
    table.add_column("Expires", no_wrap=True)
    for s in suppressed:
        table.add_row(
            s.finding.severity.value,
            s.finding.rule_id,
            Text(f"{s.finding.resource_type}\n{s.finding.resource_name}"),
            Text(s.suppression.reason),
            s.suppression.expires.isoformat(),
        )
    console.print(table)


def _print_errors(errors: list[ScanError], console: Console) -> None:
    console.print(
        f"\n[bold red]Scan incomplete.[/bold red] Failed reads: {len(errors)}. "
        "Findings may be missing."
    )
    table = Table(show_lines=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Operation", overflow="fold")
    table.add_column("Resource", overflow="fold")
    table.add_column("Error", overflow="fold")
    for e in errors:
        table.add_row(
            e.rule_id,
            e.operation,
            Text(e.resource_id or "(all)"),
            Text(f"{e.code}\n", style="bold") + Text(e.message),
        )
    console.print(table)


def report(
    findings: list[Finding],
    suppressed: list[SuppressedFinding],
    errors: list[ScanError],
    output_format: str,
    console: Console | None = None,
) -> None:
    if output_format == "json":
        sys.stdout.write(render_json(findings, suppressed, errors) + "\n")
    elif output_format == "sarif":
        sys.stdout.write(render_sarif(findings, suppressed, errors) + "\n")
    else:
        render_table(findings, suppressed, errors, console)
