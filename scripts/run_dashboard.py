"""Standalone runner for Component 2 Security Dashboard (Starlette + Uvicorn)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.config import load_config
from live_log_monitor.dashboard import run_dashboard


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the read-only Live Log Monitor ASGI Security Dashboard."
    )
    parser.add_argument(
        "--config", default=None, help="Optional path to config.json."
    )
    args = parser.parse_args()

    config = load_config(args.config)
    url = f"http://{config.dashboard_host}:{config.dashboard_port}{config.dashboard_base_path}/"
    print(f"Security Dashboard listening on {url}")
    print(f"Reading SQLite DB (read-only): {config.db_path}")
    print("Press Ctrl+C to stop.")
    run_dashboard(config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
