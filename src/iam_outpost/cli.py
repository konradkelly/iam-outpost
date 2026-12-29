"""Command-line entrypoint: pick a provider, run its checks, report, and set the exit code."""

import argparse
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime

from botocore.exceptions import BotoCoreError, ClientError

from iam_outpost.models import Finding, Severity
from iam_outpost.providers.aws import AWSProvider
from iam_outpost.providers.azure import AzureProvider
from iam_outpost.providers.base import CloudProvider
from iam_outpost.reporter import report
from iam_outpost.suppressions import (
    SuppressionError,
    apply_suppressions,
    load_suppressions,
    warn_unused,
)

EXIT_OK = 0
EXIT_THRESHOLD_MET = 1
EXIT_ERROR = 2

# Adding a provider means adding an entry here; nothing else in the CLI changes.
PROVIDERS: dict[str, Callable[[argparse.Namespace], CloudProvider]] = {
    "aws": lambda args: AWSProvider(profile=args.profile),
    "azure": lambda args: AzureProvider(),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam_outpost",
        description="Audit cloud IAM configuration for least-privilege and hygiene issues.",
    )
    parser.add_argument("--provider", choices=list(PROVIDERS), default="aws")
    parser.add_argument("--profile", help="AWS CLI profile name (default: the usual AWS chain)")
    parser.add_argument("--output", choices=["table", "json", "sarif"], default="table")
    parser.add_argument(
        "--fail-on",
        type=str.upper,
        choices=[sev.value for sev in Severity],
        metavar="SEVERITY",
        help="exit 1 if any finding is at or above this severity "
        "(CRITICAL, HIGH, MEDIUM, LOW)",
    )
    parser.add_argument(
        "--suppressions",
        metavar="FILE",
        help="TOML file of accepted findings, which are reported but don't count for --fail-on",
    )
    parser.add_argument("--verbose", action="store_true", help="enable DEBUG logging")
    return parser


def meets_threshold(findings: list[Finding], fail_on: str | None) -> bool:
    if fail_on is None:
        return False
    threshold = Severity(fail_on).rank
    return any(f.severity.rank >= threshold for f in findings)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    if args.verbose:
        # Our own debug output only; boto's DEBUG logging is too noisy to be useful here.
        logging.getLogger("iam_outpost").setLevel(logging.DEBUG)

    try:
        # Before the scan, so a mistake in the file shows up immediately.
        suppressions = load_suppressions(args.suppressions) if args.suppressions else []
        provider = PROVIDERS[args.provider](args)
        findings = provider.run_all_checks()
    except (NotImplementedError, SuppressionError) as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
    except (ClientError, BotoCoreError) as err:
        print(f"error: AWS request failed: {err}", file=sys.stderr)
        return EXIT_ERROR

    if not provider.errors:
        # After an incomplete scan, an unused entry may only mean its resource wasn't read.
        warn_unused(suppressions, findings)
    active, suppressed = apply_suppressions(findings, suppressions, datetime.now(UTC).date())

    report(active, suppressed, provider.errors, args.output)
    if provider.errors:
        # Takes precedence over --fail-on: an incomplete scan can't show the threshold wasn't met.
        return EXIT_ERROR
    return EXIT_THRESHOLD_MET if meets_threshold(active, args.fail_on) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
