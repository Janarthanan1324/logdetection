"""Standalone runner for Component 1: Synthetic Demo Log Source."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.config import load_config
from live_log_monitor.demo_source import DemoLogGenerator, create_demo_server


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the independent Synthetic Demo Log Source."
    )
    parser.add_argument(
        "--config", default=None, help="Optional path to config.json."
    )
    parser.add_argument(
        "--demo-100",
        action="store_true",
        help="Write one 100-event demo batch (95 ordinary + 5 denials) and exit.",
    )
    parser.add_argument(
        "--control-4",
        action="store_true",
        help="Write a 100-event control batch with only 4 qualifying denials and exit.",
    )
    parser.add_argument(
        "--live-seconds",
        type=float,
        default=None,
        help="Run live feed headlessly for N seconds and exit.",
    )
    args = parser.parse_args()

    config = load_config(args.config)
    generator = DemoLogGenerator(config)

    if args.demo_100:
        res = generator.run_100_event_demo(denial_count=5)
        print(f"100-event demo complete: {res}")
        return 0

    if args.control_4:
        res = generator.run_100_event_demo(denial_count=4)
        print(f"4-denial control run complete: {res}")
        return 0

    if args.live_seconds is not None:
        generator.start_live_feed()
        try:
            time.sleep(max(0.1, args.live_seconds))
        finally:
            generator.stop_live_feed()
        print(f"Live feed stopped: {generator.status_snapshot()}")
        return 0

    server, gen = create_demo_server(config, generator)
    url = f"http://{config.demo_host}:{config.demo_port}"
    print(f"Demo Log Source control panel listening on {url}")
    print(f"Writing synthetic logs to: {config.log_dir}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Demo Log Source...")
    finally:
        gen.stop_live_feed()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

