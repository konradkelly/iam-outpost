"""Command-line entrypoint: pick a provider, run its checks, report, and set the exit code."""

import argparse
import logging
import sys
from collections.abc import Callable

from botocore.exceptions import BotoCoreError, ClientError

from iam_outpost.models import Finding, Severity
from iam_outpost.providers.aws import AWSProvider
from iam_outpost.providers.azure import AzureProvider
from iam_outpost.providers.base import CloudProvider
from iam_outpost.reporter import report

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
    parser.add_argument("--output", choices=["table", "json"], default="table")
    parser.add_argument(
        "--fail-on",
        type=str.upper,
        choices=[sev.value for sev in Severity],
        metavar="SEVERITY",
        help="exit 1 if any finding is at or above this severity "
        "(CRITICAL, HIGH, MEDIUM, LOW)",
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
        provider = PROVIDERS[args.provider](args)
        findings = provider.run_all_checks()
    except NotImplementedError as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
    except (ClientError, BotoCoreError) as err:
        print(f"error: AWS request failed: {err}", file=sys.stderr)
        return EXIT_ERROR

    report(findings, provider.errors, args.output)
    if provider.errors:
        # Takes precedence over --fail-on: an incomplete scan can't show the threshold wasn't met.
        return EXIT_ERROR
    return EXIT_THRESHOLD_MET if meets_threshold(findings, args.fail_on) else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
