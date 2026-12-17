import argparse
import json
import sys
from typing import Dict, List

from db import BaselineDB
from hasher import collect_snapshot


def load_config(config_path: str) -> dict:
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def compare_snapshots(baseline: Dict[str, dict], current: Dict[str, dict]) -> Dict[str, List[str]]:
    added = sorted(set(current.keys()) - set(baseline.keys()))
    deleted = sorted(set(baseline.keys()) - set(current.keys()))
    modified = []
    mode_changed = []

    for path in sorted(set(baseline.keys()) & set(current.keys())):
        old = baseline[path]
        new = current[path]
        if old["sha256"] != new["sha256"]:
            modified.append(path)
        elif old["mode"] != new["mode"]:
            mode_changed.append(path)

    return {
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "mode_changed": mode_changed,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Simple File Integrity Monitor")
    parser.add_argument("--config", default="config.json", help="Path to config JSON")
    parser.add_argument("--db", default="data/baseline.db", help="Path to SQLite baseline DB")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Create or overwrite the baseline snapshot")
    subparsers.add_parser("check", help="Compare current files against baseline")

    args = parser.parse_args()
    cfg = load_config(args.config)

    watch_paths = cfg.get("watch_paths", [])
    ignore_patterns = cfg.get("ignore_patterns", [])
    follow_symlinks = bool(cfg.get("follow_symlinks", False))
    chunk_size = int(cfg.get("chunk_size", 65536))

    db = BaselineDB(args.db)
    try:
        current = collect_snapshot(
            watch_paths=watch_paths,
            ignore_patterns=ignore_patterns,
            follow_symlinks=follow_symlinks,
            chunk_size=chunk_size,
        )

        if args.command == "init":
            db.replace_baseline(current)
            print(f"[OK] Baseline saved with {len(current)} entries.")
            return 0

        if args.command == "check":
            baseline = db.load_baseline()
            diff = compare_snapshots(baseline, current)

            total_alerts = sum(len(v) for v in diff.values())
            for category, paths in diff.items():
                for p in paths:
                    print(f"[{category.upper()}] {p}")

            if total_alerts == 0:
                print("[CLEAN] No integrity drift detected.")
                return 0

            print(f"[ALERT] {total_alerts} change(s) detected.")
            return 1
    finally:
        db.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
