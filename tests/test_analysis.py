import hashlib
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from androidsafe.analysis import (
    ANDROGUARD_TOOLS,
    TOOLS,
    analyze,
    extract_apk_features,
    validate_result,
)
from androidsafe.feature_schema import FEATURE_NAMES, ExtractedVector
from androidsafe.runtime import MAX_RESULT_BYTES, AnalysisRuntimeError
from androidsafe.storage import PrivateStorage

JAR = Path("apktool.jar")
DIGEST = hashlib.sha256(b"synthetic").hexdigest()


def success() -> dict:
    vector = ExtractedVector.from_mapping(dict.fromkeys(FEATURE_NAMES, 0))
    return {
        "format_version": 1, "status": "succeeded", "sha256": DIGEST, "tools": TOOLS,
        "vector": json.loads(vector.to_json()),
        "manifest_xml": "<manifest><application/></manifest>",
        "apktool_manifest_xml": "<manifest><application/></manifest>", "dex": [],
    }


def test_protocol_success_and_fixed_failure() -> None:
    report = success()
    assert validate_result(json.dumps(report).encode(), DIGEST) == report
    failure = {"format_version": 1, "status": "failed", "error": "parse_failed"}
    assert validate_result(json.dumps(failure).encode(), DIGEST) == {**failure, "sha256": DIGEST}


def test_parser_diagnostic_is_allowlisted_and_not_part_of_saved_report(
    storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    payload = json.dumps({
        "format_version": 1, "status": "failed", "error": "parse_failed",
        "diagnostic": "extractor:dex_header",
    }).encode()
    monkeypatch.setattr("androidsafe.analysis.run_analyzer", Mock(return_value=payload))

    report = analyze(storage, DIGEST, JAR)

    assert report["error"] == "parse_failed"
    assert "safe diagnostic=extractor:dex_header" in caplog.text
    assert "diagnostic" not in report
    assert "diagnostic" not in (storage.root / "results" / f"{DIGEST}.analysis.json").read_text()


@pytest.mark.parametrize("diagnostic", ["/private/path", "extractor:raw APK contents", "unknown:x"])
def test_parser_diagnostic_rejects_untrusted_values(diagnostic: str) -> None:
    payload = json.dumps({
        "format_version": 1, "status": "failed", "error": "parse_failed",
        "diagnostic": diagnostic,
    }).encode()
    with pytest.raises(ValueError, match="diagnostic"):
        validate_result(payload, DIGEST)


def test_androguard_only_protocol_is_valid_without_apktool_claim() -> None:
    report = success()
    report["tools"] = ANDROGUARD_TOOLS
    report.pop("apktool_manifest_xml")
    assert validate_result(json.dumps(report).encode(), DIGEST) == report


@pytest.mark.parametrize("field,value", [
    ("sha256", "a" * 64), ("status", "unknown"), ("format_version", True),
    ("tools", {}), ("manifest_xml", ""), ("dex", "not a list"), ("extra", "unexpected"),
])
def test_bad_protocol_rejected(field: str, value: object) -> None:
    report = success()
    report[field] = value
    with pytest.raises(ValueError):
        validate_result(json.dumps(report).encode(), DIGEST)


@pytest.mark.parametrize("payload", [
    b"", b"x" * (MAX_RESULT_BYTES + 1), b"null", b"[]", b"{", b'{"status":1,"status":2}',
], ids=["empty", "oversized", "null", "array", "truncated", "duplicate_key"])
def test_invalid_wire_format(payload: bytes) -> None:
    with pytest.raises(ValueError):
        validate_result(payload, DIGEST)


def test_summary_cannot_disagree_with_vector() -> None:
    report = success()
    report["vector"]["values"][20] = 1
    with pytest.raises(ValueError, match="disagrees"):
        validate_result(json.dumps(report).encode(), DIGEST)


@pytest.fixture
def storage(tmp_path: Path) -> PrivateStorage:
    result = PrivateStorage(tmp_path)
    (result.root / "incoming" / f"{DIGEST}.apk").write_bytes(b"synthetic")
    return result


@pytest.mark.parametrize("output,code", [
    (AnalysisRuntimeError("raw diagnostics must not be saved"), "runtime_failed"),
    (b'{"status":"failed","error":"arbitrary text"}', "invalid_result"),
    (b'{"format_version":1,"status":"failed","error":"parse_failed"}', "parse_failed"),
])
def test_failure_persisted_without_vector(
    storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch, output: object, code: str,
) -> None:
    runner = (
        Mock(side_effect=output) if isinstance(output, Exception) else Mock(return_value=output)
    )
    monkeypatch.setattr("androidsafe.analysis.run_analyzer", runner)
    report = analyze(storage, DIGEST, JAR)
    assert report["status"] == "failed" and report["error"] == code
    assert "vector" not in report
    saved = storage.root / "results" / f"{DIGEST}.analysis.json"
    assert json.loads(saved.read_text()) == report
    assert "raw diagnostics" not in saved.read_text()
    with pytest.raises(ValueError, match=code):
        extract_apk_features(storage, DIGEST, JAR)
    assert not (storage.root / ".lock").exists()
    assert not list((storage.root / "tmp").iterdir())


def test_success_persisted_and_vector_returned(
    storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("androidsafe.analysis.run_analyzer", Mock(
        return_value=json.dumps(success()).encode(),
    ))
    vector = extract_apk_features(storage, DIGEST, JAR)
    assert vector.validate() == (0,) * 30
    saved = storage.root / "results" / f"{DIGEST}.analysis.json"
    assert json.loads(saved.read_text()) == success()
