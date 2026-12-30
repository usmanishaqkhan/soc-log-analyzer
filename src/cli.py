"""CLI: python -m src.cli <logfile> [--report out.md] [--json out.json]"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .detector import DetectorConfig, detect, suspicious_ips
from .parser import parse_file
from .report import build_report, render_markdown


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyse auth/web logs for attacks")
    ap.add_argument("logfile")
    ap.add_argument("--report", help="Write Markdown incident report here")
    ap.add_argument("--json", help="Write JSON report here")
    ap.add_argument("--brute-force-threshold", type=int, default=5)
    ap.add_argument("--window-minutes", type=int, default=10)
    args = ap.parse_args()

    events, skipped = parse_file(args.logfile)
    cfg = DetectorConfig(
        brute_force_threshold=args.brute_force_threshold,
        window_minutes=args.window_minutes,
    )
    report = build_report(events, skipped, detect(events, cfg),
                          suspicious_ips(events))
    markdown = render_markdown(report)
    print(markdown)
    if args.report:
        Path(args.report).write_text(markdown, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
