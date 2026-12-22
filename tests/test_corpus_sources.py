import gzip
import hashlib
import io
import json
from unittest.mock import Mock
from urllib.error import HTTPError

import pytest

from androidsafe.corpus_sources import (
    CorpusError,
    acquire,
    family_annotations,
    fetch_sample,
    inspect_sample,
    label_for_metadata,
    select_candidates,
    write_private,
)


def test_family_annotations_only_sha256_and_conflicts_excluded(tmp_path):
    path = tmp_path / "labels.txt"
    path.write_text(f"{'a'*64} first\n{'a'*64} second\n{'b'*64} known\n{'c'*32} md5\n")
    labels, source = family_annotations(path, "https://example.invalid/commit/labels")
    assert labels == {"b" * 64: "known"}
    assert source["conflicting_hashes_excluded"] == 1
    assert source["non_sha256_rows_ignored"] == 1
    assert source["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("count,label", [("0", "benign"), ("10", "malicious"),
                                       ("9", None), ("", None), ("-1", None), (True, None)])
def test_weak_label_thresholds(count, label):
    assert label_for_metadata({"vt_detection": count}) == label


def test_bounded_metadata_selection_and_family_conflict(monkeypatch):
    header = "sha256,apk_size,dex_size,pkg_name,vt_detection,vt_scan_date\n"
    lines = [f"{i:064x},32768,1000,example.app{i},{0 if i % 2 else 10},2020-01-01\n"
             for i in range(100)]
    payload = gzip.compress((header + "".join(lines)).encode())
    response = io.BytesIO(payload)
    response.headers = {"ETag": "synthetic"}
    monkeypatch.setattr("androidsafe.corpus_sources.urlopen", lambda *a, **k: response)
    families = {f"{i:064x}": f"family{i}" for i in range(8)}
    plan = select_candidates(target=20, max_apk_bytes=32768,
                             families=families, family_source={"synthetic": True})
    assert plan["candidate_counts"] == {"malicious": 12, "benign": 12}
    assert len(plan["candidate_family_counts"]) == 4
    assert plan["excluded_metadata"]["family_binary_label_conflict"] == 4
    assert plan["metadata_compressed_bytes"] <= len(payload)


def test_download_integrity_and_credentials_not_forwarded_to_worker(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "samples"
    root.mkdir(parents=True)
    payload = b"synthetic APK content"
    digest = hashlib.sha256(payload).hexdigest()
    row = {"sha256": digest, "label": "benign",
           "source_record": {"apk_size": str(len(payload)), "pkg_name": "test.app"}}
    opener = Mock()
    opener.open.return_value = io.BytesIO(payload)
    monkeypatch.setattr("androidsafe.corpus_sources.build_opener", lambda *a: opener)
    inspection = {"status": "verified", "package_name": "test.app", "primary_dex_sha256": "a"*64}
    inspector = Mock(return_value=inspection)
    monkeypatch.setattr("androidsafe.corpus_sources.inspect_sample", inspector)
    result = fetch_sample(row, root, "test-only-key", 1000)
    assert result["sha256"] == digest
    assert (root / f"{digest}.apk").read_bytes() == payload
    assert "test-only-key" not in json.dumps(result)
    assert not list(root.glob("*.part"))


def test_corrupt_download_not_published(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "samples"
    root.mkdir(parents=True)
    opener = Mock()
    opener.open.return_value = io.BytesIO(b"corrupt")
    monkeypatch.setattr("androidsafe.corpus_sources.build_opener", lambda *a: opener)
    row = {"sha256": "a"*64, "source_record": {"apk_size": "7"}}
    with pytest.raises(CorpusError, match="integrity"):
        fetch_sample(row, root, "test-only-key", 1000)
    assert not list(root.iterdir())


def test_acquisition_reserves_disk_and_freeze_blocks_resume(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "corpus"
    write_private(root / "selection.json", {"target": 20, "max_apk_bytes": 100,
                                            "records": []})
    monkeypatch.setattr("androidsafe.corpus_sources.shutil.disk_usage", lambda p: Mock(free=0))
    result = acquire(root / "selection.json", key="test-only-key")
    assert result["stop_reason"] == "disk_reserve"
    write_private(root / "manifest.json", {"frozen": True})
    with pytest.raises(CorpusError, match="frozen"):
        acquire(root / "selection.json", key="test-only-key")


def test_private_publication_is_exclusive(tmp_path):
    path = tmp_path / ".private" / "lock.json"
    write_private(path, {"one": 1}, exclusive=True)
    with pytest.raises(FileExistsError):
        write_private(path, {"two": 2}, exclusive=True)
    assert json.loads(path.read_text()) == {"one": 1}


def test_resume_pins_selection_and_does_not_trust_journal_without_bytes(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "corpus"
    write_private(root / "selection.json", {"target": 20, "max_apk_bytes": 100, "records": []})
    monkeypatch.setattr("androidsafe.corpus_sources.shutil.disk_usage", lambda p: Mock(free=0))
    acquire(root / "selection.json", key="test-only-key")
    write_private(root / "selection.json", {"target": 22, "max_apk_bytes": 100, "records": []})
    with pytest.raises(CorpusError, match="selection_changed"):
        acquire(root / "selection.json", key="test-only-key")


def test_bounded_metadata_stops_before_reading_entire_source(monkeypatch):
    header = b"sha256,apk_size,dex_size,pkg_name,vt_detection,vt_scan_date\n"
    response = io.BytesIO(gzip.compress(header))
    response.headers = {}
    monkeypatch.setattr("androidsafe.corpus_sources.urlopen", lambda *a, **k: response)
    plan = select_candidates(target=20, max_apk_bytes=32768, families={}, family_source={},
                             max_compressed_bytes=1)
    assert plan["stop_reason"] == "metadata_compressed_limit"
    assert plan["metadata_compressed_bytes"] == 1
    assert plan["records"] == []


def test_provider_error_does_not_expose_authenticated_url(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "samples"
    root.mkdir(parents=True)
    opener = Mock()
    opener.open.side_effect = HTTPError("https://example.invalid?apikey=test-secret", 403,
                                        "provider text", {}, None)
    monkeypatch.setattr("androidsafe.corpus_sources.build_opener", lambda *a: opener)
    row = {"sha256": "a"*64, "source_record": {"apk_size": "7"}}
    with pytest.raises(CorpusError, match="authentication_failed") as failure:
        fetch_sample(row, root, "test-secret", 1000)
    assert "test-secret" not in str(failure.value)
    assert not list(root.iterdir())


def test_archive_worker_never_receives_provider_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("ANDROZOO_API_KEY", "test-secret")
    monkeypatch.setenv("LLM_API_KEY", "test-secret")
    worker = Mock(return_value=Mock(returncode=0, stdout=json.dumps({
        "status": "verified", "primary_dex_sha256": "a"*64,
    }).encode()))
    monkeypatch.setattr("androidsafe.corpus_sources.subprocess.run", worker)
    inspect_sample(tmp_path / "synthetic.apk")
    assert "ANDROZOO_API_KEY" not in worker.call_args.kwargs["env"]
    assert "LLM_API_KEY" not in worker.call_args.kwargs["env"]


def test_explicit_class_shortfall_fill_resumes_without_duplicate_samples(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "corpus"
    rows = []
    for label, count in (("benign", 14), ("malicious", 7)):
        for i in range(count):
            payload = f"{label}-{i}".encode()
            digest = hashlib.sha256(payload).hexdigest()
            rows.append({"sha256": digest, "label": label, "test_payload": payload.decode()})
    write_private(root / "selection.json", {"target": 20, "max_apk_bytes": 100, "records": rows})
    monkeypatch.setattr("androidsafe.corpus_sources.shutil.disk_usage", lambda p: Mock(free=2**30))

    def fetch(row, directory, key, maximum):
        path = directory / f"{row['sha256']}.apk"
        path.write_bytes(row["test_payload"].encode())
        return {**row, "apk_path": str(path)}

    monkeypatch.setattr("androidsafe.corpus_sources.fetch_sample", fetch)
    first = acquire(root / "selection.json", key="test-only-key")
    assert first["labels"] == {"benign": 10, "malicious": 7}
    second = acquire(root / "selection.json", key="test-only-key", fill_class_shortfall=True)
    assert second["verified"] == 20
    assert second["labels"] == {"benign": 13, "malicious": 7}
    assert not second["balanced_class_targets_met"]
    assert len(list((root / "samples").glob("*.apk"))) == 20
    third = acquire(root / "selection.json", key="test-only-key")
    assert third["verified"] == 20


def test_completed_corpus_never_grows_on_retry_of_transient_rejections(tmp_path, monkeypatch):
    root = tmp_path / ".private" / "corpus"
    rows = []
    for label in ("benign", "malicious"):
        for i in range(14):
            payload = f"{label}-{i}".encode()
            rows.append({"sha256": hashlib.sha256(payload).hexdigest(), "label": label,
                         "index": i, "test_payload": payload.decode()})
    write_private(root / "selection.json", {"target": 20, "max_apk_bytes": 100, "records": rows})
    monkeypatch.setattr("androidsafe.corpus_sources.shutil.disk_usage", lambda p: Mock(free=2**30))
    failing = {"enabled": True}

    def fetch(row, directory, key, maximum):
        if failing["enabled"] and row["label"] == "malicious" and row["index"] < 5:
            raise CorpusError("download_network_failed")
        path = directory / f"{row['sha256']}.apk"
        path.write_bytes(row["test_payload"].encode())
        return {**row, "apk_path": str(path)}

    monkeypatch.setattr("androidsafe.corpus_sources.fetch_sample", fetch)
    assert acquire(root / "selection.json", key="test-only-key")["verified"] == 19
    assert acquire(root / "selection.json", key="test-only-key",
                   fill_class_shortfall=True)["verified"] == 20
    failing["enabled"] = False
    assert acquire(root / "selection.json", key="test-only-key")["verified"] == 20
