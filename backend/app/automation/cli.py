import argparse
import json

from app.automation.api_tester import run_api_security_checks
from app.automation.log_analyzer import DetectionThresholds
from app.automation.report_generator import generate_vulnerability_report


def main() -> None:
    parser = argparse.ArgumentParser(description="ClearShield Python Security Automation Toolkit")
    parser.add_argument("--log-path", default="logs/security_events.jsonl", help="Path to JSONL security log")
    parser.add_argument("--output", default=None, help="Optional JSON report output path")
    parser.add_argument("--bf-threshold", type=int, default=10, help="Brute-force failed login threshold")
    parser.add_argument("--bf-window", type=int, default=5, help="Brute-force window in minutes")
    parser.add_argument("--test-api", default=None, help="Optional running API base URL to probe locally")
    args = parser.parse_args()

    thresholds = DetectionThresholds(
        brute_force_attempts=args.bf_threshold,
        brute_force_window_minutes=args.bf_window,
    )
    report = generate_vulnerability_report(args.log_path, output_path=args.output, thresholds=thresholds)

    if args.test_api:
        report["api_security_probes"] = run_api_security_checks(args.test_api)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
