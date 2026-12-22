"""One-job worker for independent manifest-only privacy scans."""

import argparse
import time
from pathlib import Path

from androidsafe.config import load_analysis_limits, load_settings
from androidsafe.database.connection import DatabaseError, check_connection
from androidsafe.privacy_analysis import analyze_privacy
from androidsafe.privacy_store import PrivacyScanStore
from androidsafe.storage import PrivateStorage


def process_one(
    storage: PrivateStorage,
    store: PrivacyScanStore,
    apktool_jar: Path,
    *,
    parse=analyze_privacy,
) -> dict | None:
    snapshot = store.claim_next()
    if snapshot is None:
        return None
    scan_id = snapshot["scan_id"]
    try:
        store.verify_input(storage.root.parent.parent, snapshot)
        report = parse(storage, snapshot["sample"]["sha256"], apktool_jar)
        if report["status"] == "failed":
            code = report.get("error")
            if code not in {"parse_failed", "runtime_failed", "invalid_result", "scan_timeout"}:
                code = "invalid_result"
            return store.finish(scan_id, error=code)
        if report["status"] != "succeeded":
            return store.finish(scan_id, error="invalid_result")
        return store.finish(scan_id, privacy=report["privacy"])
    except DatabaseError:
        raise
    except TimeoutError:
        return store.finish(scan_id, error="scan_timeout")
    except Exception:
        return store.finish(scan_id, error="runtime_failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--local-files", action="store_true")
    parser.add_argument("--policy", type=Path)
    parser.add_argument(
        "--apktool-jar", type=Path, default=Path(".private/tools/apktool_2.12.1.jar")
    )
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("once")
    actions.add_parser("watch")
    args = parser.parse_args()
    try:
        database_url = None
        if not args.local_files:
            settings = load_settings()
            check_connection(settings.database_url)
            database_url = settings.database_url
        limits = load_analysis_limits(args.policy)
        storage = PrivateStorage(args.workspace, limits)
        store = PrivacyScanStore(
            storage.root.parent.parent,
            retention_days=limits.retention_days,
            database_url=database_url,
        )
        while True:
            result = process_one(storage, store, args.apktool_jar)
            if result is not None:
                print(f"scan_id={result['scan_id']} status={result['status']}", flush=True)
            if args.action == "once":
                if result is None:
                    print("No queued privacy scan")
                break
            if result is None:
                time.sleep(1)
    except Exception:
        print("Privacy scan operation unavailable; check storage, policy and worker recovery state")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
