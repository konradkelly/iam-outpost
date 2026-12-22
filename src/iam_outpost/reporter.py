"""Render findings as a Rich table or as JSON. Knows nothing about individual clouds."""

import json
import sys
from collections import Counter

from rich.console import Console
from rich.table import Table
from rich.text import Text

from iam_outpost.models import Finding, Severity

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


def render_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2, default=str)


def render_table(findings: list[Finding], console: Console | None = None) -> None:
    console = console or Console()
    if not findings:
        console.print("[bold green]No findings.[/bold green]")
        return

    table = Table(title=f"IAM Outpost findings ({len(findings)})", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Resource")
    table.add_column("Finding")
    table.add_column("Remediation")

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


def report(findings: list[Finding], output_format: str, console: Console | None = None) -> None:
    if output_format == "json":
        sys.stdout.write(render_json(findings) + "\n")
    else:
        render_table(findings, console)
