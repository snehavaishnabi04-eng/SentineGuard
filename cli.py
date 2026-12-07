"""Command-line interface."""
import argparse
import sys

from .analyzer import analyze_events, alerts_as_dicts
from .io_utils import load_events, write_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelguard",
        description="Analyze authentication logs for suspicious activity (offline, defensive use).",
    )
    parser.add_argument("input", help="Path to a CSV or JSONL log file")
    parser.add_argument("-o", "--output", default="reports/alerts.json", help="JSON report path")
    parser.add_argument("--threshold", type=int, default=5, help="Failed logins required for brute-force alert")
    parser.add_argument("--window", type=int, default=10, help="Brute-force time window in minutes")
    parser.add_argument("--off-hours-start", type=int, default=0, help="Off-hours start hour in UTC (inclusive)")
    parser.add_argument("--off-hours-end", type=int, default=5, help="Off-hours end hour in UTC (exclusive)")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        events = load_events(args.input)
        alerts = alerts_as_dicts(analyze_events(
            events,
            threshold=args.threshold,
            window_minutes=args.window,
            off_hours_start=args.off_hours_start,
            off_hours_end=args.off_hours_end,
        ))
        write_report(alerts, args.output)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Analyzed {len(events)} events.")
    print(f"Generated {len(alerts)} alert(s).")
    print(f"Report saved to: {args.output}")
    for alert in alerts:
        print(f"[{alert['severity']}] {alert['rule']} | {alert['source_ip']} | {alert['username']} | {alert['description']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
