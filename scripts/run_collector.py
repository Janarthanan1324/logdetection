"""Standalone runner for Component 2 Collector & Detector."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.collector import LogCollector
from live_log_monitor.config import load_config


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the read-only incremental Log Collector and Rule Detector."
    )
    parser.add_argument(
        "--config", default=None, help="Optional path to config.json."
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one incremental poll cycle and exit.",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    collector = LogCollector(config)

    if args.once:
        try:
            stats = collector.poll_once()
            print(f"Poll complete: {stats}")
        finally:
            collector.close()
        return 0

    print(f"Read-only Collector watching: {config.log_dir}")
    print(f"SQLite DB path: {config.db_path}")
    print("Press Ctrl+C to stop.")
    collector.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

