import hashlib
import io
import json
from pathlib import Path

import pytest

from androidsafe.aws_worker import (
    AwsWorkerError,
    ScanMessage,
    analyze_with_fallback,
    download_verified,
    stage_calibration,
)


def test_analyze_with_fallback_retries_apktool_after_parse_failure(monkeypatch, tmp_path):
    calls = []

    def fake_analyze(storage, digest, apktool_jar, *, use_apktool):
        calls.append(use_apktool)
        if not use_apktool:
            return {"status": "failed", "error": {"code": "parse_failed"}}
        return {"status": "succeeded", "scan_id": "scan-1"}

    monkeypatch.setattr("androidsafe.analysis.analyze", fake_analyze)
    result = analyze_with_fallback(object(), "digest", tmp_path / "apktool.jar")
    assert result["status"] == "succeeded"
    assert calls == [False, True]


def test_analyze_with_fallback_retries_string_parse_failure(monkeypatch, tmp_path):
    calls = []

    def fake_analyze(storage, digest, apktool_jar, *, use_apktool):
        calls.append(use_apktool)
        if not use_apktool:
            return {"status": "failed", "error": "parse_failed"}
        return {"status": "succeeded", "scan_id": "scan-2"}

    monkeypatch.setattr("androidsafe.analysis.analyze", fake_analyze)
    result = analyze_with_fallback(object(), "digest", tmp_path / "apktool.jar")
    assert result["status"] == "succeeded"
    assert calls == [False, True]


def test_analyze_with_fallback_does_not_retry_other_failure(monkeypatch, tmp_path):
    calls = []

    def fake_analyze(storage, digest, apktool_jar, *, use_apktool):
        calls.append(use_apktool)
        return {"status": "failed", "error": {"code": "invalid_apk"}}

    monkeypatch.setattr("androidsafe.analysis.analyze", fake_analyze)
    result = analyze_with_fallback(object(), "digest", tmp_path / "apktool.jar")
    assert result["error"]["code"] == "invalid_apk"
    assert calls == [False]

SCAN = "12345678-1234-4234-8234-123456789abc"
BUCKET = "androidsafe-artifacts"


def message(payload=b"apk-bytes"):
    digest = hashlib.sha256(payload).hexdigest()
    return json.dumps({
        "version": 1, "scan_id": SCAN, "owner_id": "aws-operator",
        "bucket": BUCKET, "key": f"incoming/{digest}.apk",
        "sha256": digest, "size_bytes": len(payload),
    }), payload


def test_message_requires_content_addressed_private_key():
    raw, _ = message()
    parsed = ScanMessage.from_json(raw, expected_bucket=BUCKET)
    assert parsed.key == f"incoming/{parsed.sha256}.apk"


@pytest.mark.parametrize("change", [
    {"bucket": "other-bucket"},
    {"key": "incoming/user.apk"},
    {"size_bytes": 0},
])
def test_message_rejects_tampering(change):
    raw, _ = message()
    value = json.loads(raw)
    value.update(change)
    with pytest.raises(AwsWorkerError):
        ScanMessage.from_json(json.dumps(value), expected_bucket=BUCKET)


class FakeS3:
    def __init__(self, payload):
        self.payload = payload

    def get_object(self, **kwargs):
        return {"Body": io.BytesIO(self.payload)}


def test_download_verifies_streamed_object(tmp_path):
    raw, payload = message()
    parsed = ScanMessage.from_json(raw, expected_bucket=BUCKET)
    target = tmp_path / "incoming" / "sample.apk"
    download_verified(FakeS3(payload), parsed, target)
    assert target.read_bytes() == payload


def test_download_rejects_digest_mismatch(tmp_path):
    raw, _ = message()
    parsed = ScanMessage.from_json(raw, expected_bucket=BUCKET)
    with pytest.raises(AwsWorkerError, match="digest"):
        download_verified(FakeS3(b"different"), parsed, tmp_path / "sample.apk")
    assert not (tmp_path / "sample.apk").exists()


def test_stage_calibration_copies_exact_bundle_into_private_workspace(tmp_path):
    source = tmp_path / "layer"
    source.mkdir()
    filenames = {
        "gaussian_nb.joblib", "lock.json", "logistic_regression.joblib",
        "policy.json", "protocol.json", "random_forest.joblib",
        "rbf_svm.joblib", "report.json",
    }
    for name in filenames:
        (source / name).write_bytes(name.encode())

    staged = stage_calibration(source, tmp_path / "scan")

    assert ".private" in staged.parts
    assert {item.name for item in staged.iterdir()} == filenames
    assert all((staged / name).read_bytes() == name.encode() for name in filenames)


def test_stage_calibration_rejects_unexpected_bundle_contents(tmp_path):
    source = tmp_path / "layer"
    source.mkdir()
    (source / "report.json").write_text("{}")

    with pytest.raises(AwsWorkerError, match="contents"):
        stage_calibration(source, tmp_path / "scan")


def test_process_event_removes_verified_temporary_file(monkeypatch, tmp_path):
    raw, payload = message()
    seen: list[Path] = []

    class FakeTemp:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            self.path = tmp_path / "worker"
            self.path.mkdir()
            return str(self.path)

        def __exit__(self, *_):
            for child in self.path.iterdir():
                child.unlink()
            self.path.rmdir()

    monkeypatch.setattr("androidsafe.aws_worker.tempfile.TemporaryDirectory", FakeTemp)
    from androidsafe.aws_worker import process_event

    result = process_event(
        {"Records": [{"body": raw}]}, s3=FakeS3(payload), expected_bucket=BUCKET,
        processor=lambda _message, path: seen.append(path),
    )
    assert result == {"processed": 1}
    assert seen[0].name == "sample.apk"
    assert not seen[0].exists()
