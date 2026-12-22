"""Local intake CLI. Only SHA-256 identifiers and aggregate counts are printed."""

import argparse
from pathlib import Path

from s5.AndroidSafe.tests.androidsafe.apk_validation import InvalidApk
from s5.AndroidSafe.tests.androidsafe.config import load_analysis_limits
from s5.AndroidSafe.tests.androidsafe.storage import PrivateStorage, StorageError


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--policy", type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("init")
    add = actions.add_parser("add")
    add.add_argument("apk", type=Path)
    add.add_argument("--require-dex", action="store_true")
    cleanup = actions.add_parser("cleanup")
    cleanup.add_argument("--apply", action="store_true", help="Default is dry-run")
    args = parser.parse_args()
    try:
        storage = PrivateStorage(args.workspace, load_analysis_limits(args.policy))
        if args.action == "add":
            result = storage.intake(args.apk, require_dex=args.require_dex)
            print(f"Accepted sha256={result.sha256} bytes={result.size_bytes}")
        elif args.action == "cleanup":
            expired = storage.cleanup(dry_run=not args.apply)
            print(f"{'Removed' if args.apply else 'Eligible'} files={len(expired)}")
        else:
            print("Private storage initialized")
    except (InvalidApk, StorageError) as error:
        print(str(error))
        return 1
    except (OSError, ValueError):
        print("Storage or policy unavailable; check local permissions and configuration")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
