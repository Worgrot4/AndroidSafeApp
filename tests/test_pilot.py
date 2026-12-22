import copy
import hashlib
from datetime import date
from pathlib import Path
from zipfile import ZipFile

import pytest

from androidsafe.pilot import audit_inventory, load_pilot_policy, related_groups

AS_OF = date(2026, 11, 9)


def record(tmp_path: Path, detections: int, *, package: str = "example.app") -> dict:
    path = tmp_path / f"{detections}.apk"
    with ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", f"<manifest package='{package}'/>")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "sha256": digest, "label": "benign" if detections == 0 else "malicious",
        "label_kind": "weak_vt_proxy", "download_status": "verified",
        "retrieved_at": "2026-11-09T20:00:00+00:00", "apk_path": str(path),
        "size_bytes": path.stat().st_size,
        "source": {"url": "https://androzoo.uni.lu/static/lists/latest.csv.gz",
                   "retrieved_at": "2026-11-09T19:00:00+00:00", "etag": "synthetic-snapshot"},
        "source_record": {"sha256": digest.upper(), "pkg_name": package,
                          "apk_size": str(path.stat().st_size), "vt_detection": str(detections),
                          "vt_scan_date": "2016-11-09 12:00:00"},
    }


@pytest.fixture
def inventory(tmp_path: Path) -> dict:
    return {"records": [record(tmp_path, 0), record(tmp_path, 10, package="example.other")]}


def test_pilot_hashes_source_labels_and_age_are_verified(inventory: dict) -> None:
    result = audit_inventory(inventory, as_of=AS_OF)
    assert result["valid"]
    assert result["labels"] == {"benign": 1, "malicious": 1}
    assert result["related_group_count"] == 2
    assert result["oldest_scan_age_days"] > 3650
    assert result["split_allocated"] is False
    assert all(row["future_test_eligible"] is False for row in result["records"])


@pytest.mark.parametrize("detections", [1, 9, "", None, -1, True, "ten"])
def test_ambiguous_or_bad_label_evidence_rejected(inventory: dict, detections: object) -> None:
    inventory["records"][0]["source_record"]["vt_detection"] = detections
    result = audit_inventory(inventory, as_of=AS_OF)
    assert not result["valid"]
    assert result["issues"][0]["code"] in {"ambiguous_label", "detection_count"}


@pytest.mark.parametrize("section,key,value,code", [
    (None, "sha256", None, "sha256"),
    (None, "label", "malicious", "label_mismatch"),
    (None, "label_kind", "ground_truth", "label_kind"),
    (None, "size_bytes", 1, "inventory_size"),
    (None, "related_group", "unknown", "related_group"),
    ("source_record", "sha256", "a" * 64, "source_hash"),
    ("source_record", "vt_scan_date", "", "scan_date"),
    ("source_record", "vt_scan_date", "2027-01-01", "future_scan"),
    ("source_record", "pkg_name", "", "package_name"),
    ("source", "url", "https://example.invalid", "source_url"),
    ("source", "url", [], "source_url"),
    ("source", "retrieved_at", "2026-11-09", "snapshot_date"),
    ("source", "etag", None, "snapshot_identity"),
])
def test_source_and_inventory_errors_are_reported(
    inventory: dict, section: str | None, key: str, value: object, code: str,
) -> None:
    target = inventory["records"][0]
    if section:
        target = target[section]
    target[key] = value
    result = audit_inventory(inventory, as_of=AS_OF)
    assert not result["valid"]
    assert result["issues"][0]["code"] == code


def test_changed_apk_content_rejected(inventory: dict) -> None:
    path = Path(inventory["records"][0]["apk_path"])
    raw = path.read_bytes()
    path.write_bytes(b"x" + raw[1:])
    result = audit_inventory(inventory, as_of=AS_OF)
    assert result["issues"][0]["code"] == "content_hash"


def test_matching_hash_is_not_enough_for_invalid_archive(inventory: dict) -> None:
    row = inventory["records"][0]
    path = Path(row["apk_path"])
    raw = b"not an APK"
    path.write_bytes(raw)
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    row["source_record"]["sha256"] = row["sha256"]
    row["source_record"]["apk_size"] = row["size_bytes"] = len(raw)
    result = audit_inventory(inventory, as_of=AS_OF)
    assert result["issues"][0]["code"] == "archive_validation_failed"


def test_duplicate_hashes_and_conflicting_labels_fail(inventory: dict) -> None:
    inventory["records"].append(copy.deepcopy(inventory["records"][0]))
    result = audit_inventory(inventory, as_of=AS_OF)
    assert result["exact_duplicate_count"] == 1 and not result["valid"]
    inventory["records"][-1]["label"] = "malicious"
    result = audit_inventory(inventory, as_of=AS_OF)
    assert result["conflicting_label_count"] == 1 and not result["valid"]


def test_related_groups_are_transitive_and_namespaced() -> None:
    records = [
        {"sha256": "a", "package_name": "one", "explicit_related_group": "x"},
        {"sha256": "b", "package_name": "one", "explicit_related_group": "y"},
        {"sha256": "c", "package_name": "two", "explicit_related_group": "y"},
        {"sha256": "d", "package_name": "x", "explicit_related_group": None},
    ]
    assert related_groups(records) == [[0, 1, 2], [3]]


def test_policy_keeps_inspected_pilot_out_of_final_test() -> None:
    split = load_pilot_policy()["split"]
    assert split["status"] == "policy_only_not_allocated"
    assert split["seed"] == 42
    assert sum(split[key] for key in (
        "train_fraction", "validation_fraction", "test_fraction",
    )) == 1.0
    assert "must not enter" in split["pilot_reuse"]
