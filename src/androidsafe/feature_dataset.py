"""T16 resumable private extraction, immutable feature release and accounting audit."""

import argparse
import csv
import hashlib
import json
import math
import os
import shutil
import tempfile
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from androidsafe.analysis import validate_result
from androidsafe.config import load_analysis_limits
from androidsafe.corpus import verify_lock
from androidsafe.corpus_sources import (
    CorpusError,
    corpus_operation,
    private_path,
    read_private,
    write_private,
)
from androidsafe.feature_schema import CONTRACT, ExtractedVector, FeatureValidationError
from androidsafe.permissions import restrict_permissions
from androidsafe.runtime import AnalysisRuntimeError, run_analyzer
from androidsafe.storage import PrivateStorage
from androidsafe.tools import verify_apktool

ERRORS = {
    "parse_failed", "runtime_failed", "analysis_timeout", "scratch_limit", "protocol_limit",
    "invalid_result", "missing_fields", "invalid_fields", "input_changed",
}
PARTITIONS = ("train", "validation", "test")
COLUMNS = ("sha256", "label", "label_kind", "partition", "group_id", *CONTRACT.names)
EXTRACTION_SOURCES = (
    "__init__.py", "_analysis_worker.py", "_intake_worker.py", "analysis.py", "apk_validation.py",
    "config.py", "extractor.py", "feature_schema.py", "feature_dataset.py", "permissions.py",
    "process_limits.py", "runtime.py", "storage.py", "tools.py",
    "contracts/feature-contract-1.0.0.json",
)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def extraction_identity() -> str:
    digest = hashlib.sha256()
    base = Path(__file__).parent
    for name in sorted(EXTRACTION_SOURCES):
        digest.update(name.encode())
        digest.update(b"\0")
        digest.update((base / name).read_bytes())
    return digest.hexdigest()


def prepare(root: Path, corpus: Path, jar: Path, policy: Path, dataset_version: str) -> dict:
    root, corpus = private_path(root), private_path(corpus)
    if root == corpus or corpus in root.parents or root in corpus.parents:
        raise CorpusError("output_must_be_separate_from_corpus")
    if dataset_version.count(".") != 2 or any(not x.isdigit() for x in dataset_version.split(".")):
        raise CorpusError("dataset_version")
    manifest = verify_lock(corpus)
    verify_apktool(jar)
    identity = {
        "format_version": 1, "dataset_version": dataset_version,
        "corpus_version": manifest["corpus_version"],
        "corpus_manifest_sha256": sha256(corpus / "manifest.json"),
        "corpus_lock_sha256": sha256(corpus / "lock.json"),
        "schema_version": CONTRACT.schema_version, "schema_fingerprint": CONTRACT.fingerprint,
        "extraction_source_sha256": extraction_identity(), "apktool_sha256": sha256(jar),
        "dependencies": {n: version(n) for n in ("androguard", "defusedxml")},
        "analysis_limits": asdict(load_analysis_limits(policy)),
        "failure_policy": "Failures are excluded, never imputed, replaced or repartitioned.",
    }
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    restrict_permissions(root, directory=True)
    with corpus_operation(root):
        config = root / "config.json"
        if config.exists():
            if read_private(config) != identity:
                raise CorpusError("dataset_identity_changed_use_new_version")
        else:
            if any(root.iterdir()) and set(p.name for p in root.iterdir()) != {".operation.lock"}:
                raise CorpusError("output_not_empty")
            write_private(config, identity, exclusive=True)
        for name in ("records", "work", "runs"):
            directory = root / name
            directory.mkdir(exist_ok=True, mode=0o700)
            restrict_permissions(directory, directory=True)
    return manifest


def validate_record(result: dict, sample: dict) -> None:
    expected = {k: sample[k] for k in ("sha256", "label", "label_kind", "partition", "group_id")}
    if any(result.get(k) != value for k, value in expected.items()):
        raise CorpusError("record_identity_changed")
    if set(result) != {*expected, "status", "error", "vector", "elapsed_seconds",
                        "missing_features", "invalid_features"}:
        raise CorpusError("record_fields")
    elapsed = result["elapsed_seconds"]
    if type(elapsed) not in (float, int) or not math.isfinite(elapsed) or elapsed < 0:
        raise CorpusError("record_elapsed")
    for field in ("missing_features", "invalid_features"):
        values = result[field]
        if type(values) is not list or len(values) != len(set(values)):
            raise CorpusError("record_diagnostics")
        if any(name not in CONTRACT.names for name in values):
            raise CorpusError("record_diagnostics")
    if result["status"] == "succeeded":
        ExtractedVector.from_json(json.dumps(result["vector"]))
        if result["error"] is not None or result["missing_features"] or result["invalid_features"]:
            raise CorpusError("successful_record_has_errors")
    elif (result["status"] != "failed" or result["error"] not in ERRORS
          or result["vector"] is not None):
        raise CorpusError("failed_record_has_vector_or_invalid_error")


def vector_diagnostics(payload: bytes) -> tuple[list, list]:
    """Only inspect bounded numeric-vector shape, never persist partial vectors."""
    try:
        document = json.loads(payload)
        if not isinstance(document, dict) or document.get("status") != "succeeded":
            return [], []
        vector = document.get("vector")
        if not isinstance(vector, dict):
            return list(CONTRACT.names), []
        names, values = vector.get("feature_names"), vector.get("values")
        if not isinstance(names, list) or not isinstance(values, list):
            return list(CONTRACT.names), []
        missing = [name for i, name in enumerate(CONTRACT.names)
                   if name not in names or names.index(name) >= len(values)]
        invalid = []
        for feature in CONTRACT.features:
            if feature.name in names and feature.name not in missing:
                value = values[names.index(feature.name)]
                try:
                    CONTRACT._validate_value(feature, value)
                except FeatureValidationError:
                    invalid.append(feature.name)
        return missing, invalid
    except (ValueError, TypeError, RecursionError):
        return [], []


def extract_one(sample: dict, corpus: Path, root: Path, jar: Path, policy: Path) -> dict:
    started = time.monotonic()
    result = {k: sample[k] for k in ("sha256", "label", "label_kind", "partition", "group_id")}
    result.update(status="failed", error="runtime_failed", vector=None,
                  missing_features=[], invalid_features=[])
    limits = load_analysis_limits(policy)
    # Each worker owns a short-lived intake copy; no hard links or edits to the corpus.
    with tempfile.TemporaryDirectory(prefix="sample-", dir=root / "work") as temporary:
        storage = PrivateStorage(Path(temporary), limits)
        admitted = storage.intake(corpus / sample["apk_path"])
        if admitted.sha256 != sample["sha256"] or admitted.size_bytes != sample["size_bytes"]:
            result["error"] = "input_changed"
        else:
            try:
                payload = run_analyzer(admitted.path, jar, limits)
                missing, invalid = vector_diagnostics(payload)
                result.update(missing_features=missing, invalid_features=invalid)
                if missing or invalid:
                    result["error"] = "missing_fields" if missing else "invalid_fields"
                else:
                    report = validate_result(payload, sample["sha256"])
                    result.update(status=report["status"], error=report.get("error"),
                                  vector=report.get("vector"))
            except AnalysisRuntimeError as error:
                result["error"] = {
                    "Analyzer timed out": "analysis_timeout",
                    "Analyzer scratch exceeded policy": "scratch_limit",
                    "Analyzer protocol exceeded its limit": "protocol_limit",
                    "Analyzer protocol exceeded its limit or was unreadable": "protocol_limit",
                }.get(str(error), "runtime_failed")
            except (ValueError, TypeError, KeyError, RecursionError, UnicodeError):
                result["error"] = "invalid_result"
    result["elapsed_seconds"] = round(time.monotonic() - started, 6)
    validate_record(result, sample)
    return result


def read_records(root: Path, manifest: dict, *, complete: bool = False) -> dict:
    samples = {r["sha256"]: r for r in manifest["records"]}
    records = {}
    for path in sorted((root / "records").iterdir()):
        digest = path.stem
        if path.suffix != ".json" or digest not in samples or digest in records:
            raise CorpusError("unexpected_or_duplicate_record")
        result = read_private(path, maximum=1024 * 1024)
        validate_record(result, samples[digest])
        records[digest] = result
    if complete and set(records) != set(samples):
        raise CorpusError("dataset_incomplete")
    return records


def extract(root: Path, corpus: Path, jar: Path, policy: Path, manifest: dict,
            workers: int, limit: int | None = None) -> dict:
    if not 1 <= workers <= 8:
        raise CorpusError("workers_must_be_1_to_8")
    with corpus_operation(root):
        if (root / "lock.json").exists():
            raise CorpusError("dataset_already_frozen")
        completed = read_records(root, manifest)
        pending = [s for s in manifest["records"] if s["sha256"] not in completed]
        if limit is not None:
            pending = pending[:limit]
        started = time.monotonic()
        started_at = datetime.now(UTC).isoformat()
        initial = len(completed)
        print(f"Resuming {initial}/{len(manifest['records'])}; workers={workers}", flush=True)
        iterator = iter(pending)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {}

            def submit():
                sample = next(iterator, None)
                if sample is not None:
                    future = pool.submit(extract_one, sample, corpus, root, jar, policy)
                    futures[future] = sample

            for _ in range(workers * 2):
                submit()
            last_print = time.monotonic()
            while futures:
                if shutil.disk_usage(root).free < 1024**3:
                    raise CorpusError("disk_reserve_below_1_gib")
                ready, _ = wait(futures, timeout=10, return_when=FIRST_COMPLETED)
                for future in ready:
                    sample = futures.pop(future)
                    result = future.result()
                    write_private(root / "records" / f"{sample['sha256']}.json", result,
                                  exclusive=True)
                    completed[sample["sha256"]] = result
                    submit()
                if len(completed) % 100 == 0 or time.monotonic() - last_print >= 15:
                    counts = Counter(r["status"] for r in completed.values())
                    print(f"Progress {len(completed)}/{len(manifest['records'])} "
                          f"success={counts['succeeded']} failed={counts['failed']} "
                          f"elapsed={time.monotonic() - started:.0f}s", flush=True)
                    last_print = time.monotonic()
        summary = {"started_at": started_at, "workers": workers,
                   "previously_completed": initial, "new_records": len(completed) - initial,
                   "elapsed_seconds": round(time.monotonic() - started, 6)}
        write_private(root / "runs" / f"{time.time_ns()}.json", summary, exclusive=True)
        return summary


def audit_records(records: dict) -> dict:
    rows = list(records.values())

    def counts(items):
        total = len(items)
        successes = sum(r["status"] == "succeeded" for r in items)
        failures = total - successes
        errors = Counter(r["error"] for r in items if r["status"] == "failed")
        return {"total": total, "successful": successes, "failed": failures,
                "failure_rate": failures / total if total else 0,
                "errors": {code: {"count": n, "rate_of_all_inputs": n / total,
                                  "rate_of_failures": n / failures}
                           for code, n in sorted(errors.items())}}

    groups = {}
    for field in ("partition", "label"):
        groups[f"by_{field}"] = {value: counts([r for r in rows if r[field] == value])
                                 for value in sorted({r[field] for r in rows})}
    groups["by_partition_and_label"] = {
        partition: {label: counts([r for r in rows
                                  if r["partition"] == partition and r["label"] == label])
                    for label in ("benign", "malicious")}
        for partition in PARTITIONS
    }
    missing, invalid = Counter(), Counter()
    for row in rows:
        missing.update(row["missing_features"])
        invalid.update(row["invalid_features"])
    return {
        **counts(rows), **groups, "features_per_successful_row": 30,
        "successful_rows_with_missing_or_invalid_fields": 0,
        "missing_feature_counts": {name: missing[name] for name in CONTRACT.names},
        "invalid_feature_counts": {name: invalid[name] for name in CONTRACT.names},
        "feature_values_unavailable_due_to_failed_extraction": 30 * sum(
            r["status"] == "failed" for r in rows),
        "diagnostic_scope": "Field diagnostics apply only to emitted successful-shaped payloads; "
                            "parse/runtime failures expose no partial fields and remain "
                            "unavailable.",
        "failure_taxonomy_limit": "The parser worker reports parse_failed for parser failures; "
                                  "this audit does not infer finer causes from suppressed logs.",
        "duplicate_sample_rows": 0, "split_reassigned": False,
        "test_feature_distributions_inspected": False,
        "limitations": ["Historical weak labels, source selection bias and grouping limits are "
                        "inherited from the corpus.", "Aggregate missingness/failure accounting is "
                        "not model evaluation; no test-set feature summaries or tuning performed."],
    }


def finalize(root: Path, manifest: dict) -> dict:
    with corpus_operation(root):
        if (root / "lock.json").exists():
            raise CorpusError("dataset_already_frozen")
        records = read_records(root, manifest, complete=True)
        if any(r["error"] == "input_changed" for r in records.values()):
            raise CorpusError("corpus_changed_during_extraction")
        audit = audit_records(records)
        config = read_private(root / "config.json")
        for partition in PARTITIONS:
            target = root / f"{partition}.csv"
            with target.open("w", newline="", encoding="utf-8") as stream:
                restrict_permissions(target, directory=False)
                writer = csv.writer(stream)
                writer.writerow(COLUMNS)
                for sample in manifest["records"]:
                    record = records[sample["sha256"]]
                    if record["partition"] == partition and record["status"] == "succeeded":
                        vector = ExtractedVector.from_json(json.dumps(record["vector"]))
                        writer.writerow([record[k] for k in COLUMNS[:5]] + list(vector.values))
                stream.flush()
                os.fsync(stream.fileno())
        failures = root / "failures.jsonl"
        with failures.open("w", encoding="utf-8") as stream:
            restrict_permissions(failures, directory=False)
            for sample in manifest["records"]:
                row = records[sample["sha256"]]
                if row["status"] == "failed":
                    stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        write_private(root / "audit.json", audit)
        artifacts = {name: sha256(root / name) for name in (
            "train.csv", "validation.csv", "test.csv", "failures.jsonl", "audit.json")}
        dataset = {**config, "created_at": datetime.now(UTC).isoformat(), "artifacts": artifacts,
                   "columns": COLUMNS, "summary": {k: audit[k] for k in
                                                   ("total", "successful", "failed",
                                                    "failure_rate")},
                   "record_sha256": {key: sha256(root / "records" / f"{key}.json")
                                     for key in sorted(records)}}
        write_private(root / "dataset.json", dataset)
        # Publication marker is last. Incomplete exports have no lock and can be regenerated.
        write_private(root / "lock.json", {"format_version": 1,
                      "dataset_sha256": sha256(root / "dataset.json")}, exclusive=True)
        return audit


def verify_dataset(root: Path, manifest: dict) -> dict:
    lock = read_private(root / "lock.json")
    if sha256(root / "dataset.json") != lock["dataset_sha256"]:
        raise CorpusError("dataset_manifest_changed")
    dataset = read_private(root / "dataset.json")
    config = read_private(root / "config.json")
    if any(dataset.get(k) != value for k, value in config.items()):
        raise CorpusError("dataset_configuration_changed")
    records = read_records(root, manifest, complete=True)
    if set(dataset["record_sha256"]) != set(records):
        raise CorpusError("dataset_membership_changed")
    for key, expected in dataset["record_sha256"].items():
        if sha256(root / "records" / f"{key}.json") != expected:
            raise CorpusError("record_content_changed")
    for name, expected in dataset["artifacts"].items():
        if sha256(root / name) != expected:
            raise CorpusError("dataset_artifact_changed")
    seen = set()
    for partition in PARTITIONS:
        with (root / f"{partition}.csv").open(newline="", encoding="utf-8") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != list(COLUMNS):
                raise CorpusError("dataset_columns_changed")
            for row in reader:
                key = row["sha256"]
                if key in seen or key not in records:
                    raise CorpusError("duplicate_or_unknown_dataset_row")
                record = records[key]
                if record["status"] != "succeeded" or record["partition"] != partition:
                    raise CorpusError("dataset_partition_or_status_changed")
                if any(row[k] != record[k] for k in COLUMNS[:5]):
                    raise CorpusError("dataset_metadata_changed")
                values = tuple(int(row[name]) for name in CONTRACT.names)
                CONTRACT.validate_ordered(CONTRACT.names, values)
                if list(values) != record["vector"]["values"]:
                    raise CorpusError("dataset_values_changed")
                seen.add(key)
    if seen != {key for key, record in records.items() if record["status"] == "succeeded"}:
        raise CorpusError("dataset_success_membership_changed")
    failed = [json.loads(line) for line in (root / "failures.jsonl").read_text().splitlines()]
    expected = [records[s["sha256"]] for s in manifest["records"]
                if records[s["sha256"]]["status"] == "failed"]
    if failed != expected:
        raise CorpusError("dataset_failure_membership_changed")
    audit = audit_records(records)
    if audit != read_private(root / "audit.json"):
        raise CorpusError("dataset_audit_changed")
    return audit


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, default=Path(".private/corpus/v1"))
    parser.add_argument("--apktool-jar", type=Path,
                        default=Path(".private/tools/apktool_2.12.1.jar"))
    parser.add_argument("--policy", type=Path, default=Path("analysis-policy.toml"))
    parser.add_argument("--dataset-version", default="1.0.0")
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("extract")
    run.add_argument("--workers", type=int, default=4)
    run.add_argument("--limit", type=int)
    actions.add_parser("finalize")
    actions.add_parser("verify")
    args = parser.parse_args()
    try:
        manifest = prepare(args.root, args.corpus, args.apktool_jar, args.policy,
                           args.dataset_version)
        root, corpus, jar = (Path(os.path.abspath(p)) for p in
                             (args.root, args.corpus, args.apktool_jar))
        if args.action == "extract":
            if args.limit is not None and args.limit < 1:
                raise CorpusError("limit_must_be_positive")
            summary = extract(root, corpus, jar, args.policy, manifest, args.workers, args.limit)
        elif args.action == "finalize":
            finalize(root, manifest)
            summary = verify_dataset(root, manifest)
        else:
            summary = verify_dataset(root, manifest)
        print(json.dumps(summary, sort_keys=True), flush=True)
        return 0
    except KeyboardInterrupt:
        print("Interrupted; published records are resumable. Active tasks may need time to stop.")
        return 130
    except (OSError, ValueError, KeyError, TypeError) as error:
        code = str(error) if isinstance(error, CorpusError) else type(error).__name__
        print(f"Feature dataset unavailable: {code}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
