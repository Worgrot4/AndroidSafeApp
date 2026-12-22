"""Explicit one-job orchestration; durable distributed scheduling remains T19."""

import argparse
import json
import time
from collections.abc import Callable
from pathlib import Path

from jsonschema import ValidationError

from androidsafe.analysis import analyze
from androidsafe.config import load_analysis_limits, load_settings
from androidsafe.database.connection import DatabaseError, check_connection
from androidsafe.feature_schema import ExtractedVector
from androidsafe.scan_store import ScanStore
from androidsafe.storage import PrivateStorage

Classifier = Callable[[ExtractedVector], dict]


def process_one(storage: PrivateStorage, store: ScanStore, apktool_jar: Path,
                *, classify: Classifier | None = None, parse: Callable = analyze,
                explanation_policy: dict | None = None, explanation_budget=None) -> dict | None:
    """Claim once, parse and classify, persist a fixed terminal result.

    No model is shipped yet. A caller must supply a real, versioned classifier
    adapter before parsing is attempted; otherwise the scan fails explicitly.
    Local parsing retains the account's privileges; do not expose it to untrusted
    remote clients until the T05 worker environment is verified.
    """
    snapshot = store.claim_next()
    if snapshot is None:
        return None
    scan_id = snapshot["scan_id"]
    if classify is None:
        return store.finish(scan_id, error="model_unavailable")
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
        vector = ExtractedVector.from_json(json.dumps(report["vector"]))
        classification = classify(vector)
        explanation_job, explanation_error = None, None
        if explanation_policy is not None:
            from androidsafe.explanation_jobs import ExplanationBudget, create_job

            try:
                explanation_job = create_job(vector, classification, explanation_policy,
                                             budget=explanation_budget or ExplanationBudget())
            except Exception:
                # Routing failure affects the explanation, never a valid ML verdict.
                explanation_error = 'internal_error'
        try:
            return store.finish(scan_id, classification=classification,
                                explanation_job=explanation_job,
                                explanation_error=explanation_error)
        except (ValueError, TypeError, KeyError, ValidationError):
            return store.finish(scan_id, error="invalid_result")
    except DatabaseError:
        raise
    except TimeoutError:
        return store.finish(scan_id, error="scan_timeout")
    except Exception:
        # Do not persist paths, APK strings, provider diagnostics or exception text.
        # Metadata publication failures still propagate if this final write fails.
        return store.finish(scan_id, error="runtime_failed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--local-files", action="store_true",
                        help="Use the local development API's file store without SQL mirroring")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--apktool-jar", type=Path,
                        default=Path(".private/tools/apktool_2.12.1.jar"))
    parser.add_argument('--model', choices=('random_forest', 'rbf_svm', 'gaussian_nb',
                                            'logistic_regression'))
    parser.add_argument('--calibration-root', type=Path,
                        default=Path('.private/models/calibration/v1'))
    parser.add_argument('--explanations', action='store_true')
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("once")
    actions.add_parser("watch", help="Process queued scans until Ctrl+C")
    cleanup = actions.add_parser("cleanup")
    cleanup.add_argument("--apply", action="store_true")
    actions.add_parser("sync-database")
    interrupted = actions.add_parser("fail-interrupted")
    interrupted.add_argument("scan_id")
    args = parser.parse_args()
    if args.explanations and not args.model:
        parser.error('--explanations requires an explicitly selected --model')
    try:
        database_url = None
        if args.local_files and args.action == "sync-database":
            parser.error("sync-database requires PostgreSQL")
        if args.action != "cleanup" and not args.local_files:
            settings = load_settings()
            check_connection(settings.database_url)
            database_url = settings.database_url
        limits = load_analysis_limits(args.policy)
        storage = PrivateStorage(args.workspace, limits)
        store = ScanStore(args.workspace, retention_days=limits.retention_days,
                          database_url=database_url)
        if args.action == "cleanup":
            paths = store.cleanup(dry_run=not args.apply)
            print(f"{'Removed' if args.apply else 'Eligible'} scan records={len(paths)}")
        elif args.action == "sync-database":
            count = store.sync_database()
            print(f"Mirrored scan snapshots={count}")
        elif args.action == "fail-interrupted":
            result = store.finish(args.scan_id, error="runtime_failed")
            print(f"scan_id={result['scan_id']} status={result['status']}")
        else:
            classify, routing_policy = None, None
            if args.model:
                from androidsafe.inference import CalibratedClassifier
                from androidsafe.tools import verify_apktool

                verify_apktool(args.apktool_jar)
                classify = CalibratedClassifier(args.calibration_root, args.model)
                if args.explanations:
                    routing_policy = classify.routing_policy
            while True:
                result = process_one(storage, store, args.apktool_jar, classify=classify,
                                     explanation_policy=routing_policy)
                if result is not None:
                    print(f"scan_id={result['scan_id']} status={result['status']}", flush=True)
                if args.action == "once":
                    if result is None:
                        print("No queued scan")
                    break
                if result is None:
                    time.sleep(1)
    except Exception:
        print("Scan operation unavailable; check storage, policy and worker recovery state")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
