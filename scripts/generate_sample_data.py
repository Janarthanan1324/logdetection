"""Generate reproducible synthetic 100-event sample logs into sample_data/."""

from __future__ import annotations

import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from live_log_monitor.config import load_config
from live_log_monitor.demo_source import DemoLogGenerator


def main() -> int:
    cfg = load_config()
    sample_dir = ROOT / "sample_data"
    if sample_dir.exists():
        shutil.rmtree(sample_dir)
    sample_dir.mkdir(parents=True, exist_ok=True)

    sample_cfg = type(cfg)(
        **{
            **cfg.__dict__,
            "log_dir": sample_dir,
        }
    )
    gen = DemoLogGenerator(sample_cfg, seed=20261130)
    fixed_base = datetime(2026, 11, 30, 5, 0, 0, tzinfo=timezone.utc)
    res = gen.run_100_event_demo(base_time=fixed_base, denial_count=5)
    print(f"Generated sample_data/: {res}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

