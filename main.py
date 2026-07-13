"""
main.py

CLI entrypoint for compliance-evidence-mapper.

Usage:
    python main.py                  # demo mode, sample data, no AWS creds needed
    python main.py --mode live      # live mode, requires configured AWS credentials
    python main.py --output reports/my_report.md
"""

import argparse
import os

from collectors import iam_collector, cloudtrail_collector, guardduty_collector, config_collector
from mapper import evaluate_all_controls
from report_generator import generate_report


def main():
    parser = argparse.ArgumentParser(
        description="Collect AWS evidence and map it to NIST 800-53 / SOC 2 controls."
    )
    parser.add_argument(
        "--mode",
        choices=["demo", "live"],
        default="demo",
        help="demo uses bundled sample data (default); live calls real AWS APIs via boto3",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path to write the Markdown report (default: reports/evidence_report_<mode>.md)",
    )
    args = parser.parse_args()

    print(f"[compliance-evidence-mapper] Collecting evidence in '{args.mode}' mode...")

    evidence = {
        "iam": iam_collector.collect(args.mode),
        "cloudtrail": cloudtrail_collector.collect(args.mode),
        "guardduty": guardduty_collector.collect(args.mode),
        "config": config_collector.collect(args.mode),
    }

    print("[compliance-evidence-mapper] Evaluating controls against evidence...")
    results = evaluate_all_controls(evidence)

    print("[compliance-evidence-mapper] Generating report...")
    report = generate_report(results, args.mode)

    output_path = args.output or os.path.join("reports", f"evidence_report_{args.mode}.md")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write(report)

    passed = sum(1 for r in results if r["status"] == "PASS")
    total = len(results)
    print(f"[compliance-evidence-mapper] Done. {passed}/{total} controls passing.")
    print(f"[compliance-evidence-mapper] Report written to: {output_path}")


if __name__ == "__main__":
    main()
