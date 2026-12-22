import json
from datetime import datetime
from pathlib import Path
from uuid import UUID

import pytest

from androidsafe.database.repository import (
    INSERT_UNKNOWN_HASH,
    PRIVACY_SNAPSHOT_COLUMNS,
    SNAPSHOT_COLUMNS,
    UPSERT_PRIVACY_SNAPSHOT,
    UPSERT_SNAPSHOT,
    persist_latest_snapshot,
    persist_privacy_snapshot,
    privacy_snapshot_values,
    snapshot_values,
)

EXAMPLES = json.loads(
    (Path(__file__).parent / "fixtures/scan_api/examples-1.0.0.json").read_text(
        encoding="utf-8",
    ),
)["examples"]


@pytest.mark.parametrize("name", EXAMPLES)
def test_snapshot_values_cover_api_examples(name: str) -> None:
    snapshot = EXAMPLES[name]
    row = dict(zip(SNAPSHOT_COLUMNS, snapshot_values(snapshot), strict=True))

    assert row["sha256"] == snapshot["sample"]["sha256"]
    assert row["scan_api_version"] == snapshot["api_version"]
    assert row["scan_id"] == UUID(snapshot["scan_id"])
    assert row["sample_size_bytes"] == snapshot["sample"]["size_bytes"]
    assert row["scan_created_at"] == datetime.fromisoformat(
        snapshot["created_at"].replace("Z", "+00:00"),
    )
    assert row["scan_updated_at"] == datetime.fromisoformat(
        snapshot["updated_at"].replace("Z", "+00:00"),
    )
    assert row["scan_status"] == snapshot["status"]
    assert row["scan_error_code"] == (
        snapshot["error"]["code"] if snapshot["error"] is not None else None
    )
    assert row["explanation_status"] == snapshot["explanation"]["status"]
    assert row["explanation_text"] == snapshot["explanation"]["text"]
    assert row["explanation_error_code"] == (
        snapshot["explanation"]["error"]["code"]
        if snapshot["explanation"]["error"] is not None else None
    )

    classification = snapshot["classification"]
    if classification is None:
        assert all(row[column] is None for column in SNAPSHOT_COLUMNS[8:20])
    else:
        score = classification["score"]
        model = classification["model"]
        schema = classification["feature_schema"]
        assert row["classification_verdict"] == classification["verdict"]
        assert row["classification_score_kind"] == score["kind"]
        assert row["classification_score"] == score["value"]
        assert row["classification_positive_label"] == score["positive_label"]
        assert row["classification_threshold"] == score["threshold"]
        assert row["classification_threshold_policy_version"] == score[
            "threshold_policy_version"
        ]
        assert row["classification_calibration_version"] == score["calibration_version"]
        assert row["classification_model_name"] == model["name"]
        assert row["classification_model_version"] == model["version"]
        assert row["classification_model_artifact_sha256"] == model["artifact_sha256"]
        assert row["feature_schema_version"] == schema["schema_version"]
        assert row["feature_schema_fingerprint"] == schema["schema_fingerprint"]


class _Transaction:
    def __init__(self) -> None:
        self.entered = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class _Connection:
    def __init__(self) -> None:
        self.calls = []
        self.tx = _Transaction()

    def transaction(self):
        return self.tx

    def execute(self, query, parameters):
        self.calls.append((query, parameters))


def test_persist_latest_snapshot_inserts_parent_then_upserts_snapshot() -> None:
    connection = _Connection()
    snapshot = EXAMPLES["completed_without_explanation"]

    persist_latest_snapshot(connection, snapshot)

    assert connection.tx.entered
    assert connection.calls == [
        (INSERT_UNKNOWN_HASH, (snapshot["sample"]["sha256"],)),
        (UPSERT_SNAPSHOT, snapshot_values(snapshot)),
    ]


def test_privacy_snapshot_persistence_is_independent_of_ml_features() -> None:
    snapshot = {
        "api_version": "1.0.0",
        "scan_id": "00000000-0000-4000-8000-000000000001",
        "sample": {"sha256": "a" * 64, "size_bytes": 123},
        "created_at": "2026-12-12T20:00:00Z",
        "updated_at": "2026-12-12T20:00:00Z",
        "status": "completed",
        "privacy": {
            "schema": {
                "schema_version": "1.1.0",
                "schema_fingerprint": "b" * 64,
            },
            "location": {
                "requested": True,
                "permissions": ["android.permission.ACCESS_FINE_LOCATION"],
            },
            "camera": {
                "requested": True,
                "permissions": ["android.permission.CAMERA"],
            },
            "microphone": {
                "requested": True,
                "permissions": ["android.permission.RECORD_AUDIO"],
            },
        },
        "error": None,
    }
    row = dict(zip(PRIVACY_SNAPSHOT_COLUMNS, privacy_snapshot_values(snapshot), strict=True))

    assert row["location_requested"] is True
    assert row["location_permissions"] == [
        "android.permission.ACCESS_FINE_LOCATION"
    ]
    assert row["camera_requested"] is True
    assert row["camera_permissions"] == ["android.permission.CAMERA"]
    assert row["microphone_requested"] is True
    assert row["microphone_permissions"] == ["android.permission.RECORD_AUDIO"]
    assert "feature_schema_version" not in row
    assert "classification_verdict" not in row

    connection = _Connection()
    persist_privacy_snapshot(connection, snapshot)
    assert connection.calls == [
        (INSERT_UNKNOWN_HASH, ("a" * 64,)),
        (UPSERT_PRIVACY_SNAPSHOT, privacy_snapshot_values(snapshot)),
    ]


def test_snapshot_upsert_allows_terminal_failure_to_replace_queued_state() -> None:
    assert "EXCLUDED.scan_status = 'failed'" in UPSERT_SNAPSHOT
    assert "scan_status IN ('queued', 'analyzing')" in UPSERT_SNAPSHOT
