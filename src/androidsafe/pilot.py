"""T06 pilot provenance, content-integrity and duplicate audit; no corpus splitting."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import asdict
from datetime import UTC, date, datetime
from importlib.resources import files
from pathlib import Path

from androidsafe.apk_validation import valid_digest
from androidsafe.config import AnalysisLimits
from androidsafe.permissions import restrict_permissions
from androidsafe.storage import StorageError, check_path

METADATA_URLS = {
    "https://androzoo.uni.lu/static/lists/latest.csv.gz",
    "https://androzoo.uni.lu/static/lists/latest_with-added-date.csv.gz",
}


class PilotValidationError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def load_pilot_policy() -> dict:
    return json.loads(files("androidsafe").joinpath(
        "contracts", "pilot-policy-1.0.0.json",
    ).read_text(encoding="utf-8"))


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise PilotValidationError(code)


def _integer(value: object, code: str) -> int:
    _require(
        type(value) is int or (type(value) is str and value.isascii() and value.isdigit()), code,
    )
    number = int(value)
    _require(number >= 0, code)
    return number


def _timestamp(value: object, code: str, *, aware: bool = False) -> datetime:
    _require(type(value) is str and bool(value.strip()), code)
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise PilotValidationError(code) from None
    _require(not aware or result.tzinfo is not None, code)
    return result


def validate_record(record: dict, *, as_of: date) -> dict:
    """Rehash local APK bytes; retain source/label evidence without inferring ground truth."""
    _require(type(record) is dict, "record_format")
    digest = record.get("sha256")
    _require(type(digest) is str and valid_digest(digest), "sha256")
    source = record.get("source")
    metadata = record.get("source_record")
    _require(type(source) is dict and type(metadata) is dict, "missing_source")
    _require(type(source.get("url")) is str and source["url"] in METADATA_URLS, "source_url")
    snapshot = _timestamp(source.get("retrieved_at"), "snapshot_date", aware=True)
    retrieved = _timestamp(record.get("retrieved_at"), "retrieval_date", aware=True)
    _require(snapshot.date() <= as_of and retrieved.date() <= as_of, "future_retrieval")
    _require(any(type(source.get(key)) is str and bool(source[key].strip())
                 for key in ("etag", "last_modified")), "snapshot_identity")
    source_digest = metadata.get("sha256")
    _require(type(source_digest) is str and source_digest.lower() == digest, "source_hash")
    detections = _integer(metadata.get("vt_detection"), "detection_count")
    scan = _timestamp(metadata.get("vt_scan_date"), "scan_date")
    _require(scan.date() <= snapshot.date(), "future_scan")
    expected_label = "benign" if detections == 0 else "malicious" if detections >= 10 else None
    _require(expected_label is not None, "ambiguous_label")
    _require(record.get("label") == expected_label, "label_mismatch")
    _require(record.get("label_kind") == "weak_vt_proxy", "label_kind")
    package = metadata.get("pkg_name")
    _require(type(package) is str and bool(package.strip()), "package_name")
    related = record.get("related_group")
    _require(related is None or (
        type(related) is str and bool(related.strip())
        and related.strip().lower() not in {"unknown", "none", "unspecified", "n/a"}
    ), "related_group")
    _require(record.get("download_status") == "verified", "download_status")
    path_value = record.get("apk_path")
    _require(type(path_value) is str and bool(path_value), "apk_path")
    path = Path(os.path.abspath(path_value))
    check_path(path)
    _require(path.suffix.lower() == ".apk" and path.is_file(), "apk_file")
    _require(path.stat().st_nlink == 1, "apk_hardlink")
    size = path.stat().st_size
    _require(0 < size <= 100 * 1024**2, "apk_size")
    _require(size == _integer(metadata.get("apk_size"), "source_size"), "source_size")
    _require(size == _integer(record.get("size_bytes"), "inventory_size"), "inventory_size")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    _require(actual == digest, "content_hash")
    limits = AnalysisLimits()
    try:
        checked = subprocess.run(
            [sys.executable, "-I", "-m", "androidsafe._intake_worker", str(path),
             json.dumps(asdict(limits)), "0"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=limits.timeout_seconds, check=False,
            env={key: value for key, value in os.environ.items()
                 if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR"}},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise PilotValidationError("archive_validation_unavailable") from None
    _require(checked.returncode == 0, "archive_validation_failed")
    return {
        "sha256": digest, "label": expected_label, "label_kind": "weak_vt_proxy",
        "vt_detection": detections, "vt_scan_date": metadata["vt_scan_date"],
        "scan_age_days": (as_of - scan.date()).days,
        "package_name": package, "explicit_related_group": related,
        "size_bytes": size, "source_url": source["url"],
        "source_snapshot_retrieved_at": source["retrieved_at"],
        "source_etag": source.get("etag"), "source_last_modified": source.get("last_modified"),
        "source_record": metadata, "apk_path": str(path),
        "future_test_eligible": False,
    }


def related_groups(records: list[dict]) -> list[list[int]]:
    """Compute transitive groups from verified hash, package and supplied relatedness."""
    parents = list(range(len(records)))

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    seen = {}
    for index, record in enumerate(records):
        for key in ("sha256", "package_name", "explicit_related_group"):
            value = record.get(key)
            if value:
                marker = (key, value)
                if marker in seen:
                    parents[find(index)] = find(seen[marker])
                seen[marker] = index
    groups = {}
    for index in range(len(records)):
        groups.setdefault(find(index), []).append(index)
    return sorted(groups.values(), key=lambda group: group[0])


def audit_inventory(inventory: dict, *, as_of: date | None = None) -> dict:
    as_of = as_of or datetime.now(UTC).date()
    _require(type(inventory) is dict and type(inventory.get("records")) is list, "inventory_format")
    records, issues = [], []
    for index, record in enumerate(inventory["records"]):
        try:
            records.append(validate_record(record, as_of=as_of))
        except PilotValidationError as error:
            issues.append({"record_index": index, "code": error.code})
        except (OSError, StorageError):
            issues.append({"record_index": index, "code": "file_unavailable_or_unsafe"})
    hashes = Counter(record["sha256"] for record in records)
    duplicates = sum(count - 1 for count in hashes.values())
    if duplicates:
        issues.append({"code": "duplicate_hash", "count": duplicates})
    # Inspect supplied identities too, so a conflicting source label is reported
    # even when that record fails the independent labeling-rule check above.
    supplied = {}
    conflicts = set()
    for record in inventory["records"]:
        if (type(record) is not dict or type(record.get("sha256")) is not str
            or not valid_digest(record["sha256"])):
            continue
        digest, label = record["sha256"], record.get("label")
        if digest in supplied and label != supplied[digest]:
            conflicts.add(digest)
        supplied[digest] = label
    if conflicts:
        issues.append({"code": "conflicting_hash_labels", "count": len(conflicts)})
    labels = Counter(record["label"] for record in records)
    if not all(labels[label] for label in ("benign", "malicious")):
        issues.append({"code": "both_labels_required"})
    groups = related_groups(records)
    for indexes in groups:
        group_id = hashlib.sha256("\n".join(sorted(
            records[index]["sha256"] for index in indexes
        )).encode()).hexdigest()
        for index in indexes:
            records[index]["related_group_id"] = group_id
    policy = load_pilot_policy()
    return {
        "format_version": 1, "policy_version": policy["policy_version"],
        "as_of": as_of.isoformat(), "valid": not issues,
        "records_supplied": len(inventory["records"]), "records_verified": len(records),
        "labels": dict(labels), "label_kind": "weak_vt_proxy",
        "exact_duplicate_count": duplicates, "conflicting_label_count": len(conflicts),
        "related_group_count": len(groups),
        "repeated_package_count": len(records) - len({r["package_name"] for r in records}),
        "unknown_additional_relatedness": True,
        "oldest_scan_age_days": max((r["scan_age_days"] for r in records), default=None),
        "newest_scan_age_days": min((r["scan_age_days"] for r in records), default=None),
        "split_allocated": False, "policy": policy, "issues": issues, "records": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--output", type=Path, default=Path(".private/pilot/t06-audit.json"))
    args = parser.parse_args()
    try:
        check_path(args.inventory.absolute())
        _require(args.inventory.stat().st_size <= 8 * 1024**2, "inventory_size_limit")
        payload = args.inventory.read_bytes()
        _require(len(payload) <= 8 * 1024**2, "inventory_size_limit")
        report = audit_inventory(json.loads(payload))
        report["inventory_sha256"] = hashlib.sha256(payload).hexdigest()
        output = Path(os.path.abspath(args.output))
        _require(".private" in output.parts, "private_output_required")
        _require(output != Path(os.path.abspath(args.inventory)), "output_conflicts_with_input")
        check_path(output)
        output.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        restrict_permissions(output.parent, directory=True)
        if output.exists():
            _require(output.is_file() and output.stat().st_nlink == 1, "unsafe_output")
        descriptor, name = tempfile.mkstemp(dir=output.parent, suffix=".part")
        temporary = Path(name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                restrict_permissions(temporary, directory=False)
                json.dump(report, stream, indent=2, allow_nan=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, output)
        finally:
            temporary.unlink(missing_ok=True)
        print(f"Pilot valid={report['valid']} verified={report['records_verified']} "
              f"issues={len(report['issues'])}")
        return 0 if report["valid"] else 1
    except (OSError, ValueError, TypeError, StorageError):
        print("Pilot audit unavailable: check inventory, source records and private paths")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
