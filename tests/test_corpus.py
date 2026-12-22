import copy
import hashlib
import json
import random

import pytest

from androidsafe.corpus import (
    allocate_groups,
    audit_records,
    check_disjoint,
    freeze,
    group_records,
    verify_lock,
)
from androidsafe.corpus_sources import CorpusError, write_private


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def records(count=100):
    return [{"sha256": digest(f"sample-{i}"), "label": "benign" if i % 2 else "malicious",
             "package_name": f"example.app{i}", "primary_dex_sha256": digest(f"code-{i}"),
             "family": f"family{i % 4}" if not i % 2 else None}
            for i in range(count)]


def test_group_allocation_balanced_repeatable_and_order_independent():
    original = records()
    assigned = allocate_groups(original, {})
    check_disjoint(assigned)
    for partition, expected in (("train", 80), ("validation", 10), ("test", 10)):
        rows = [r for r in assigned if r["partition"] == partition]
        assert len(rows) == expected
        assert sum(r["label"] == "benign" for r in rows) == expected // 2
    random.Random(123).shuffle(original)
    assert allocate_groups(original, {}) == assigned


def test_transitive_package_and_code_groups_and_pilot_exclusion():
    rows = records()
    rows[1]["package_name"] = rows[0]["package_name"]
    rows[2]["primary_dex_sha256"] = rows[1]["primary_dex_sha256"]
    rows[3]["explicit_related_group"] = rows[2]["explicit_related_group"] = "repackaged"
    assert any(len(group) == 4 for group in group_records(rows))
    assigned = allocate_groups(rows, {"sha256": {rows[3]["sha256"]}})
    group = [r for r in assigned if r["sha256"] in {x["sha256"] for x in rows[:4]}]
    assert len({r["group_id"] for r in group}) == 1
    assert all(r["partition"] == "train" and r["inspected_pilot_related"] for r in group)
    check_disjoint(assigned)


@pytest.mark.parametrize("field", ["package_name", "primary_dex_sha256", "group_id"])
def test_relatedness_leakage_detected(field):
    assigned = allocate_groups(records(), {})
    first = assigned[0]
    other = next(r for r in assigned if r["partition"] != first["partition"])
    other[field] = first[field]
    with pytest.raises(CorpusError, match="leakage"):
        check_disjoint(assigned)


def test_secondary_signer_and_family_keep_pilot_relatives_in_training():
    rows = records()
    rows[0]["signer_sha256s"] = [digest("pilot"), digest("shared")]
    rows[2]["signer_sha256s"] = [digest("shared")]
    rows[2]["malware_family"] = rows[4]["malware_family"] = "example"
    assigned = allocate_groups(rows, {"signer_sha256": {digest("pilot")}})
    related = [r for r in assigned if r["sha256"] in {rows[i]["sha256"] for i in (0, 2, 4)}]
    assert len({r["group_id"] for r in related}) == 1
    assert all(r["partition"] == "train" and r["inspected_pilot_related"] for r in related)
    check_disjoint(assigned)
    outside = next(r for r in assigned if r["partition"] == "test")
    outside["signer_sha256s"] = [digest("shared")]
    with pytest.raises(CorpusError, match="related_group_leakage"):
        check_disjoint(assigned)


def test_duplicate_inputs_and_impossible_groups_rejected():
    rows = records(20)
    with pytest.raises(CorpusError, match="duplicate"):
        allocate_groups(rows + rows[:1], {})
    for row in rows:
        row["package_name"] = "one.group"
    with pytest.raises(CorpusError, match="insufficient"):
        allocate_groups(rows, {})


def test_reserve_minimum_independent_groups_for_training():
    rows = records(200)
    malicious = [r for r in rows if r["label"] == "malicious"]
    for index, row in enumerate(malicious):
        row["malware_family"] = str(min(index, 7))
    assigned = allocate_groups(rows, {}, minimum_train_groups=5)
    check_disjoint(assigned)
    for label in ("benign", "malicious"):
        training = {r["group_id"] for r in assigned
                    if r["label"] == label and r["partition"] == "train"}
        assert len(training) >= 5


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "corpus" / "v1"
    samples = root / "samples"
    samples.mkdir(parents=True)
    rows = []
    for i, row in enumerate(records(20)):
        payload = f"synthetic-{i}".encode()
        row["sha256"] = hashlib.sha256(payload).hexdigest()
        path = samples / f"{row['sha256']}.apk"
        path.write_bytes(payload)
        row.update({"source_record": {"pkg_name": row["package_name"],
                                      "apk_size": str(len(payload)),
                                      "vt_detection": "0" if row["label"] == "benign" else "10",
                                      "vt_scan_date": "2020-01-01 00:00:00"},
                    "apk_path": str(path), "size_bytes": len(payload), "status": "verified"})
        rows.append(row)
    plan = {"target": 20, "max_apk_bytes": 131072, "records": rows,
            "source": {"url": "https://example.invalid/synthetic"},
            "family_source": {"url": "https://example.invalid/synthetic-families"},
            "selection_bias": "synthetic tests only"}
    write_private(root / "selection.json", plan)
    sha = hashlib.sha256((root / "selection.json").read_bytes()).hexdigest()
    write_private(root / "acquisition-state.json", {"selection_sha256": sha})
    (root / "acquisition.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    monkeypatch.setattr("androidsafe.corpus._pilot_keys", lambda path: {})
    pilot = root / "synthetic-pilot.json"
    write_private(pilot, {"synthetic": True})
    return root, pilot, plan


def test_lock_freeze_roundtrip_and_refusal_to_overwrite(corpus):
    root, pilot, _ = corpus
    lock = freeze(root, pilot, version="1.0.0")
    assert lock["summary"]["accepted"] == 20
    assert lock["summary"]["cross_partition_relatedness_conflicts"] == 0
    assert len(verify_lock(root)["records"]) == 20
    with pytest.raises(CorpusError, match="already_frozen"):
        freeze(root, pilot, version="1.0.0")


def test_manifest_or_sample_tampering_rejected(corpus):
    root, pilot, _ = corpus
    freeze(root, pilot, version="1.0.0")
    path = root / "manifest.json"
    original = path.read_bytes()
    path.write_bytes(original + b" ")
    with pytest.raises(CorpusError, match="manifest_changed"):
        verify_lock(root)
    path.write_bytes(original)
    sample = next((root / "samples").iterdir())
    raw = sample.read_bytes()
    sample.write_bytes(b"X" + raw[1:])
    with pytest.raises(CorpusError, match="sample_content_changed"):
        verify_lock(root)


def test_shortfall_requires_explicit_acknowledgement(corpus):
    root, pilot, plan = corpus
    plan["target"] = 10000
    write_private(root / "selection.json", plan)
    sha = hashlib.sha256((root / "selection.json").read_bytes()).hexdigest()
    write_private(root / "acquisition-state.json", {"selection_sha256": sha})
    with pytest.raises(CorpusError, match="target_not_met"):
        freeze(root, pilot, version="1.0.0")
    summary = freeze(root, pilot, version="1.0.0", allow_shortfall=True)["summary"]
    assert summary["target_met"] is False


def test_duplicate_journal_entries_collapsed_but_conflicts_rejected(corpus):
    root, _, plan = corpus
    row = plan["records"][0]
    with (root / "acquisition.jsonl").open("a") as out:
        out.write(json.dumps(row) + "\n")
    rows, summary = audit_records(root, plan)
    assert len(rows) == 20 and summary["duplicate_journal_entries_collapsed"] == 1
    row = copy.deepcopy(row)
    row["label"] = "benign" if row["label"] == "malicious" else "malicious"
    with (root / "acquisition.jsonl").open("a") as out:
        out.write(json.dumps(row) + "\n")
    with pytest.raises(CorpusError, match="conflicting_hash_labels"):
        audit_records(root, plan)
