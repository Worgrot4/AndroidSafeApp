import copy
import csv
import json
from pathlib import Path

import pytest

from androidsafe.corpus_sources import CorpusError, write_private
from androidsafe.feature_dataset import (
    COLUMNS,
    audit_records,
    extract,
    finalize,
    read_records,
    validate_record,
    vector_diagnostics,
    verify_dataset,
)
from androidsafe.feature_schema import CONTRACT, ExtractedVector


def sample(number=1, partition="train"):
    return {"sha256": f"{number:064x}", "label": "benign", "label_kind": "weak_vt_proxy",
            "group_id": f"{number + 100:064x}", "partition": partition}


def result(row, error=None):
    vector = ExtractedVector.from_mapping(dict.fromkeys(CONTRACT.names, 0))
    return {**row, "status": "failed" if error else "succeeded", "error": error,
            "vector": None if error else json.loads(vector.to_json()), "elapsed_seconds": 1.5,
            "missing_features": [], "invalid_features": []}


@pytest.fixture
def dataset(tmp_path):
    root = tmp_path / ".private/features/v1"
    root.mkdir(parents=True)
    for name in ("records", "work", "runs"):
        (root / name).mkdir()
    manifest = {"records": [sample(1), sample(2, "validation"), sample(3, "test")]}
    write_private(root / "config.json", {"dataset_version": "1.0.0"})
    for i, row in enumerate(manifest["records"]):
        write_private(root / "records" / f"{row['sha256']}.json",
                      result(row, "parse_failed" if i == 1 else None))
    return root, manifest


def test_release_preserves_membership_and_counts_failure_denominators(dataset):
    root, manifest = dataset
    audit = finalize(root, manifest)
    assert audit["total"] == 3 and audit["successful"] == 2 and audit["failed"] == 1
    assert audit["failure_rate"] == 1 / 3
    assert audit["errors"]["parse_failed"] == {
        "count": 1, "rate_of_all_inputs": 1 / 3, "rate_of_failures": 1,
    }
    assert audit["by_partition"]["validation"]["failure_rate"] == 1
    assert audit["feature_values_unavailable_due_to_failed_extraction"] == 30
    assert verify_dataset(root, manifest) == audit
    with (root / "test.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert rows[0]["sha256"] == manifest["records"][2]["sha256"]
    assert tuple(rows[0]) == COLUMNS
    with pytest.raises(CorpusError, match="already_frozen"):
        finalize(root, manifest)


def test_partial_or_unknown_membership_cannot_be_published(dataset):
    root, manifest = dataset
    (root / "records" / f"{manifest['records'][0]['sha256']}.json").unlink()
    with pytest.raises(CorpusError, match="incomplete"):
        finalize(root, manifest)
    assert not (root / "lock.json").exists()
    write_private(root / "records/unknown.json", {})
    with pytest.raises(CorpusError, match="unexpected"):
        read_records(root, manifest)


@pytest.mark.parametrize("mutation", ["label", "partition", "group_id", "vector", "error"])
def test_corrupt_resume_records_rejected(dataset, mutation):
    root, manifest = dataset
    row = manifest["records"][0]
    path = root / "records" / f"{row['sha256']}.json"
    document = json.loads(path.read_text())
    if mutation == "vector":
        document["vector"]["values"][0] = 2
    else:
        document[mutation] = "changed"
    write_private(path, document)
    with pytest.raises(ValueError):
        read_records(root, manifest)


def test_failed_result_cannot_retain_partial_or_zero_filled_vector():
    row = sample()
    document = result(row, "parse_failed")
    document["vector"] = result(row)["vector"]
    with pytest.raises(CorpusError, match="failed_record"):
        validate_record(document, row)


def test_missing_and_invalid_feature_diagnostics_are_distinct():
    document = {"status": "succeeded", "vector": result(sample())["vector"]}
    document["vector"]["values"].pop()
    missing, invalid = vector_diagnostics(json.dumps(document).encode())
    assert missing == [CONTRACT.names[-1]] and not invalid
    document = {"status": "succeeded", "vector": result(sample())["vector"]}
    document["vector"]["values"][0] = 2
    assert vector_diagnostics(json.dumps(document).encode()) == ([], [CONTRACT.names[0]])
    assert vector_diagnostics(b'{"status":"failed","error":"parse_failed"}') == ([], [])


def test_resume_skips_every_published_record(dataset, monkeypatch):
    root, manifest = dataset
    calls = []
    monkeypatch.setattr("androidsafe.feature_dataset.extract_one", lambda *args: calls.append(args))
    summary = extract(root, Path("corpus"), Path("jar"), Path("policy"), manifest, 2)
    assert summary["previously_completed"] == 3 and summary["new_records"] == 0
    assert not calls


def test_content_tampering_after_publication_detected(dataset):
    root, manifest = dataset
    finalize(root, manifest)
    with (root / "train.csv").open("a") as stream:
        stream.write("tampered\n")
    with pytest.raises(CorpusError, match="artifact_changed"):
        verify_dataset(root, manifest)


def test_resume_and_new_samples_accounted_exactly_once(dataset, monkeypatch):
    root, manifest = dataset
    extra = sample(4)
    manifest = copy.deepcopy(manifest)
    manifest["records"].append(extra)
    calls = []

    def fake_extract(row, *args):
        calls.append(row["sha256"])
        return result(row)

    monkeypatch.setattr("androidsafe.feature_dataset.extract_one", fake_extract)
    summary = extract(root, Path("corpus"), Path("jar"), Path("policy"), manifest, 2)
    assert calls == [extra["sha256"]]
    assert summary["new_records"] == 1
    assert len(read_records(root, manifest, complete=True)) == 4


def test_changed_input_prevents_freeze(dataset):
    root, manifest = dataset
    row = manifest["records"][0]
    write_private(root / "records" / f"{row['sha256']}.json", result(row, "input_changed"))
    with pytest.raises(CorpusError, match="corpus_changed"):
        finalize(root, manifest)
    assert not (root / "lock.json").exists()


def test_invalid_values_never_appear_in_successful_audit():
    row = result(sample(), "invalid_fields")
    row["invalid_features"] = [CONTRACT.names[0]]
    audit = audit_records({row["sha256"]: row})
    assert audit["invalid_feature_counts"][CONTRACT.names[0]] == 1
    assert audit["successful"] == 0 and audit["failed"] == 1


def test_configuration_and_extractor_changes_require_new_version(tmp_path, monkeypatch):
    from androidsafe.config import AnalysisLimits
    from androidsafe.feature_dataset import prepare

    root = tmp_path / ".private/features/v1"
    corpus = tmp_path / ".private/corpus/v1"
    manifest = {"corpus_version": "1.0.0"}
    monkeypatch.setattr("androidsafe.feature_dataset.verify_lock", lambda path: manifest)
    monkeypatch.setattr("androidsafe.feature_dataset.verify_apktool", lambda path: path)
    monkeypatch.setattr("androidsafe.feature_dataset.sha256", lambda path: "a" * 64)
    monkeypatch.setattr("androidsafe.feature_dataset.version", lambda name: "1.0.0")
    monkeypatch.setattr("androidsafe.feature_dataset.load_analysis_limits",
                        lambda path: AnalysisLimits())
    monkeypatch.setattr("androidsafe.feature_dataset.extraction_identity", lambda: "b" * 64)
    args = (root, corpus, Path("jar"), Path("policy"), "1.0.0")
    assert prepare(*args) == manifest
    assert prepare(*args) == manifest
    monkeypatch.setattr("androidsafe.feature_dataset.extraction_identity", lambda: "c" * 64)
    with pytest.raises(CorpusError, match="identity_changed"):
        prepare(*args)
    with pytest.raises(CorpusError, match="private_path_required"):
        prepare(tmp_path / "public", *args[1:])
    with pytest.raises(CorpusError, match="separate_from_corpus"):
        prepare(corpus / "features", *args[1:])


@pytest.mark.parametrize("kind,expected", [
    ("parse", "parse_failed"), ("timeout", "analysis_timeout"),
    ("missing", "missing_fields"), ("invalid", "invalid_fields"),
])
def test_worker_failures_have_fixed_codes_and_no_partial_vectors(dataset, monkeypatch,
                                                               kind, expected):
    from types import SimpleNamespace

    from androidsafe.feature_dataset import extract_one
    from androidsafe.runtime import AnalysisRuntimeError

    root, manifest = dataset
    row = {**manifest["records"][0], "apk_path": "sample.apk", "size_bytes": 3}
    fake = SimpleNamespace(intake=lambda path: SimpleNamespace(
        sha256=row["sha256"], size_bytes=3, path=Path("sample.apk")),
    )
    monkeypatch.setattr("androidsafe.feature_dataset.PrivateStorage", lambda *args: fake)
    payload = {"format_version": 1, "status": "failed", "error": "parse_failed"}
    if kind in ("missing", "invalid"):
        payload = {"status": "succeeded", "vector": result(sample())["vector"]}
        if kind == "missing":
            payload["vector"]["values"].pop()
        else:
            payload["vector"]["values"][0] = 2

    def run(*args):
        if kind == "timeout":
            raise AnalysisRuntimeError("Analyzer timed out")
        return json.dumps(payload).encode()

    monkeypatch.setattr("androidsafe.feature_dataset.run_analyzer", run)
    actual = extract_one(row, Path("corpus"), root, Path("jar"), Path("analysis-policy.toml"))
    assert actual["status"] == "failed" and actual["error"] == expected
    assert actual["vector"] is None
