"""CLI entry point for SSH Incident Investigator."""

import argparse
import sys

from src.ingestion import IngestionError, LocalLogFileSource
from src.investigator import run_investigation


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SSH Incident Investigator - Evidence-Aware Reconstruction of SSH Attack Sequences"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=str,
        help="Path to a Linux SSH authentication log file (/var/log/auth.log, /var/log/secure, etc.)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run using the bundled synthetic suspicious sequence demo log (clearly marked as simulated).",
    )
    parser.add_argument(
        "--reports-dir",
        type=str,
        default="reports",
        help="Directory where JSON, HTML, and PDF reports will be saved (default: reports).",
    )
    return parser


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.file:
        source = LocalLogFileSource(args.file, is_simulated=False)
    elif args.demo:
        source = LocalLogFileSource(
            "data/test_cases/suspicious_sequence_test.log",
            is_simulated=True,
            source_type="synthetic_demo",
        )
    else:
        parser.print_help()
        print("\nTip: Run 'python main.py --file <path-to-auth.log>' or 'python main.py --demo' or launch the web dashboard with 'python run_dashboard.py'.")
        return 0

    try:
        ingested = source.ingest()
    except IngestionError as exc:
        print(f"Input validation error: {exc}", file=sys.stderr)
        return 1

    result = run_investigation(
        ingested,
        reports_dir=args.reports_dir,
        write_legacy_reports=True,
    )

    stats = result["parsing_stats"]
    risk = result["risk_assessment"]
    integrity = result["evidence_integrity"]
    expl = result["ai_explanation"]

    print("\n========== INVESTIGATION OVERVIEW ==========")
    print("Investigation ID :", result["investigation_id"])
    print("Source           :", result["input_metadata"]["source_name"])
    print("Simulated Data   :", "YES (Demo)" if result["input_metadata"]["is_simulated"] else "NO (Real/Local Log)")
    print("Total Lines      :", stats["total_lines"])
    print("Parsed Lines     :", stats["parsed_lines"])
    print("SSH Events       :", stats["recognized_ssh_events"])
    print("Unknown Lines    :", stats["unknown_lines"])
    print("Malformed Lines  :", stats["malformed_lines"])

    print("\n========== RISK & CONFIDENCE ==========")
    print(f"Risk Score       : {risk['risk_score']}/100 ({risk['risk_level']})")
    print(f"Confidence       : {result['confidence_assessment']['overall_level']} ({result['confidence_assessment']['overall_score']}/100)")
    for reason in risk["reasons"]:
        print(f"  - {reason}")

    print("\n========== MITRE ATT&CK ==========")
    if result["mitre_techniques"]:
        for tech in result["mitre_techniques"]:
            print(f"  - {tech['technique_id']} ({tech['technique_name']}) [{tech['confidence']}]: {tech['evidence']}")
    else:
        print("  - No MITRE techniques met evidence threshold.")

    print("\n========== EVIDENCE INTEGRITY ==========")
    print("SHA-256          :", integrity["sha256_hash"])
    print("Status           :", integrity["integrity_status"])

    print("\n========== ANALYST SUMMARY ==========")
    print(expl["investigation_summary"])

    print("\n========== GENERATED REPORTS ==========")
    for fmt, path in result["reports"].items():
        print(f"  - {fmt.upper()}: {path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
