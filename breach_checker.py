#!/usr/bin/env python3
"""Data Breach Notification Checker for Morocco v1 — command-line interface.

Defensive / legal only. Check whether a company domain appears in known
data breaches, so the company can notify people and fix the problem.
Public / legal data only.

Usage:
    python breach_checker.py check example-shop.ma
    python breach_checker.py check example-shop.ma --demo
    python breach_checker.py check mycompany.ma --report report.md
    python breach_checker.py list        # domains in the demo dataset

The real Have I Been Pwned API is used ONLY when HIBP_API_KEY is set.
"""
import argparse
import sys
from pathlib import Path

from checker import check_domain, load_demo_breaches, report_markdown


def _print_result(result):
    print(f"Domain          : {result['domain']}")
    print(f"Source          : {'Have I Been Pwned API (real data)' if result['source'] == 'hibp' else 'Bundled demo dataset'}")
    print(f"Breaches found  : {result['breach_count']}")
    print(f"Accounts affected: {result['total_affected']:,}")
    print(f"Note            : {result['note']}")
    print()
    for b in result["breaches"]:
        print(f"  - {b['title']} ({b['breach_date']}) — "
              f"{b['pwn_count']:,} accounts — {', '.join(b['data_classes'])}")
        if b.get("leaked_emails"):
            for e in b["leaked_emails"]:
                print(f"      leaked (demo): {e}")
    if not result["breaches"]:
        print("  No breach found for this domain in the checked source.")
    print("\nAction plan (English):")
    for step in result["action_plan_en"]:
        print(f"  {step}")
    print("\nPlan d'action (français) :")
    for step in result["action_plan_fr"]:
        print(f"  {step}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Breach Notification Checker v1")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Check one company domain")
    p_check.add_argument("domain", help="Company domain, e.g. example-shop.ma")
    p_check.add_argument("--demo", action="store_true",
                         help="Use the demo dataset even if HIBP_API_KEY is set")
    p_check.add_argument("--report", help="Write a Markdown report to this file")

    sub.add_parser("list", help="List domains in the demo dataset")

    args = parser.parse_args(argv)

    if args.command == "list":
        for domain in sorted(load_demo_breaches()):
            print(domain)
        return 0

    try:
        result = check_domain(args.domain, force_demo=args.demo)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    _print_result(result)
    if args.report:
        Path(args.report).write_text(report_markdown(result), encoding="utf-8")
        print(f"\nReport written to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
