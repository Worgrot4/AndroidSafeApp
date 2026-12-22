"""Persistence adapter for the latest public scan snapshot per APK hash."""

import json
from datetime import datetime
from uuid import UUID

import psycopg
from psycopg import Connection

from androidsafe.database.connection import DatabasePersistenceError

SNAPSHOT_COLUMNS = (
    "sha256",
    "scan_api_version",
    "scan_id",
    "sample_size_bytes",
    "scan_created_at",
    "scan_updated_at",
    "scan_status",
    "scan_error_code",
    "feature_schema_version",
    "feature_schema_fingerprint",
    "classification_verdict",
    "classification_score_kind",
    "classification_score",
    "classification_positive_label",
    "classification_threshold",
    "classification_threshold_policy_version",
    "classification_calibration_version",
    "classification_model_name",
    "classification_model_version",
    "classification_model_artifact_sha256",
    "explanation_status",
    "explanation_text",
    "explanation_error_code",
)

UPSERT_SNAPSHOT = """
INSERT INTO llm_identification_apk_hashes (
    sha256, scan_api_version, scan_id, sample_size_bytes, scan_created_at,
    scan_updated_at, scan_status, scan_error_code, feature_schema_version,
    feature_schema_fingerprint, classification_verdict, classification_score_kind,
    classification_score, classification_positive_label, classification_threshold,
    classification_threshold_policy_version, classification_calibration_version,
    classification_model_name, classification_model_version,
    classification_model_artifact_sha256, explanation_status, explanation_text,
    explanation_error_code
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
    %s, %s, %s, %s, %s
)
ON CONFLICT (sha256) DO UPDATE SET
    scan_api_version = EXCLUDED.scan_api_version,
    scan_id = EXCLUDED.scan_id,
    sample_size_bytes = EXCLUDED.sample_size_bytes,
    scan_created_at = EXCLUDED.scan_created_at,
    scan_updated_at = EXCLUDED.scan_updated_at,
    scan_status = EXCLUDED.scan_status,
    scan_error_code = EXCLUDED.scan_error_code,
    feature_schema_version = EXCLUDED.feature_schema_version,
    feature_schema_fingerprint = EXCLUDED.feature_schema_fingerprint,
    classification_verdict = EXCLUDED.classification_verdict,
    classification_score_kind = EXCLUDED.classification_score_kind,
    classification_score = EXCLUDED.classification_score,
    classification_positive_label = EXCLUDED.classification_positive_label,
    classification_threshold = EXCLUDED.classification_threshold,
    classification_threshold_policy_version = EXCLUDED.classification_threshold_policy_version,
    classification_calibration_version = EXCLUDED.classification_calibration_version,
    classification_model_name = EXCLUDED.classification_model_name,
    classification_model_version = EXCLUDED.classification_model_version,
    classification_model_artifact_sha256 = EXCLUDED.classification_model_artifact_sha256,
    explanation_status = EXCLUDED.explanation_status,
    explanation_text = EXCLUDED.explanation_text,
    explanation_error_code = EXCLUDED.explanation_error_code
WHERE llm_identification_apk_hashes.scan_id = EXCLUDED.scan_id
   OR (
       EXCLUDED.scan_status = 'failed'
       AND llm_identification_apk_hashes.scan_status IN ('queued', 'analyzing')
   )
   OR llm_identification_apk_hashes.scan_created_at < EXCLUDED.scan_created_at
"""

INSERT_UNKNOWN_HASH = """
INSERT INTO known_apk_hashes (sha256, label)
VALUES (%s, 'unknown')
ON CONFLICT (sha256) DO NOTHING
"""


def _timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def snapshot_values(snapshot: dict) -> tuple:
    """Flatten a validated API snapshot into the columns in migration 002."""
    from androidsafe.scan_store import validate_snapshot

    validate_snapshot(snapshot)
    classification = snapshot["classification"]
    score = classification["score"] if classification is not None else None
    model = classification["model"] if classification is not None else None
    schema = classification["feature_schema"] if classification is not None else None
    error = snapshot["error"]
    explanation = snapshot["explanation"]
    explanation_error = explanation["error"]

    values = {
        "sha256": snapshot["sample"]["sha256"],
        "scan_api_version": snapshot["api_version"],
        "scan_id": UUID(snapshot["scan_id"]),
        "sample_size_bytes": snapshot["sample"]["size_bytes"],
        "scan_created_at": _timestamp(snapshot["created_at"]),
        "scan_updated_at": _timestamp(snapshot["updated_at"]),
        "scan_status": snapshot["status"],
        "scan_error_code": error["code"] if error is not None else None,
        "feature_schema_version": schema["schema_version"] if schema else None,
        "feature_schema_fingerprint": schema["schema_fingerprint"] if schema else None,
        "classification_verdict": classification["verdict"] if classification else None,
        "classification_score_kind": score["kind"] if score else None,
        "classification_score": score["value"] if score else None,
        "classification_positive_label": score["positive_label"] if score else None,
        "classification_threshold": score["threshold"] if score else None,
        "classification_threshold_policy_version":
            score["threshold_policy_version"] if score else None,
        "classification_calibration_version": score["calibration_version"] if score else None,
        "classification_model_name": model["name"] if model else None,
        "classification_model_version": model["version"] if model else None,
        "classification_model_artifact_sha256": model["artifact_sha256"] if model else None,
        "explanation_status": explanation["status"],
        "explanation_text": explanation["text"],
        "explanation_error_code": explanation_error["code"] if explanation_error else None,
    }
    return tuple(values[column] for column in SNAPSHOT_COLUMNS)


def persist_latest_snapshot(
    connection: Connection, snapshot: dict, *, owner_id: str | None = None
) -> None:
    """Insert the hash if needed and atomically replace its latest scan snapshot."""
    values = snapshot_values(snapshot)
    try:
        with connection.transaction():
            connection.execute(INSERT_UNKNOWN_HASH, (values[0],))
            connection.execute(UPSERT_SNAPSHOT, values)
            if owner_id is not None:
                connection.execute(
                    """INSERT INTO androidsafe_scan_history
                       (scan_id, owner_id, sha256, snapshot, created_at, updated_at)
                       VALUES (%s, %s, %s, %s::jsonb, %s, %s)
                       ON CONFLICT (scan_id) DO UPDATE SET
                         snapshot = EXCLUDED.snapshot, updated_at = EXCLUDED.updated_at""",
                    (UUID(snapshot["scan_id"]), owner_id, values[0], json.dumps(snapshot),
                     _timestamp(snapshot["created_at"]), _timestamp(snapshot["updated_at"])),
                )
    except psycopg.Error:
        raise DatabasePersistenceError("Could not persist scan snapshot") from None


def list_scan_history(connection: Connection, owner_id: str, *, limit: int = 100) -> list[dict]:
    """Return persisted snapshots for one authenticated owner, newest first."""
    if not owner_id or not 1 <= limit <= 500:
        raise ValueError("Invalid history query")
    rows = connection.execute(
        """SELECT snapshot FROM androidsafe_scan_history
           WHERE owner_id = %s ORDER BY created_at DESC LIMIT %s""",
        (owner_id, limit),
    ).fetchall()
    return [row[0] for row in rows if isinstance(row[0], dict)]


PRIVACY_SNAPSHOT_COLUMNS = (
    "sha256",
    "scan_api_version",
    "scan_id",
    "sample_size_bytes",
    "scan_created_at",
    "scan_updated_at",
    "scan_status",
    "scan_error_code",
    "privacy_schema_version",
    "privacy_schema_fingerprint",
    "location_requested",
    "location_permissions",
    "camera_requested",
    "camera_permissions",
    "microphone_requested",
    "microphone_permissions",
)

UPSERT_PRIVACY_SNAPSHOT = """
INSERT INTO privacy_scans (
    sha256, scan_api_version, scan_id, sample_size_bytes, scan_created_at,
    scan_updated_at, scan_status, scan_error_code, privacy_schema_version,
    privacy_schema_fingerprint, location_requested, location_permissions,
    camera_requested, camera_permissions, microphone_requested,
    microphone_permissions
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
)
ON CONFLICT (sha256) DO UPDATE SET
    scan_api_version = EXCLUDED.scan_api_version,
    scan_id = EXCLUDED.scan_id,
    sample_size_bytes = EXCLUDED.sample_size_bytes,
    scan_created_at = EXCLUDED.scan_created_at,
    scan_updated_at = EXCLUDED.scan_updated_at,
    scan_status = EXCLUDED.scan_status,
    scan_error_code = EXCLUDED.scan_error_code,
    privacy_schema_version = EXCLUDED.privacy_schema_version,
    privacy_schema_fingerprint = EXCLUDED.privacy_schema_fingerprint,
    location_requested = EXCLUDED.location_requested,
    location_permissions = EXCLUDED.location_permissions,
    camera_requested = EXCLUDED.camera_requested,
    camera_permissions = EXCLUDED.camera_permissions,
    microphone_requested = EXCLUDED.microphone_requested,
    microphone_permissions = EXCLUDED.microphone_permissions
WHERE privacy_scans.scan_id = EXCLUDED.scan_id
   OR privacy_scans.scan_created_at < EXCLUDED.scan_created_at
"""


def privacy_snapshot_values(snapshot: dict) -> tuple:
    from androidsafe.privacy_store import validate_snapshot

    validate_snapshot(snapshot)
    privacy = snapshot["privacy"]
    schema = privacy["schema"] if privacy is not None else None
    location = privacy["location"] if privacy is not None else None
    camera = privacy["camera"] if privacy is not None else None
    microphone = privacy["microphone"] if privacy is not None else None
    error = snapshot["error"]
    values = {
        "sha256": snapshot["sample"]["sha256"],
        "scan_api_version": snapshot["api_version"],
        "scan_id": UUID(snapshot["scan_id"]),
        "sample_size_bytes": snapshot["sample"]["size_bytes"],
        "scan_created_at": _timestamp(snapshot["created_at"]),
        "scan_updated_at": _timestamp(snapshot["updated_at"]),
        "scan_status": snapshot["status"],
        "scan_error_code": error["code"] if error is not None else None,
        "privacy_schema_version": schema["schema_version"] if schema else None,
        "privacy_schema_fingerprint": schema["schema_fingerprint"] if schema else None,
        "location_requested": location["requested"] if location else None,
        "location_permissions": location["permissions"] if location else None,
        "camera_requested": camera["requested"] if camera else None,
        "camera_permissions": camera["permissions"] if camera else None,
        "microphone_requested": microphone["requested"] if microphone else None,
        "microphone_permissions": microphone["permissions"] if microphone else None,
    }
    return tuple(values[column] for column in PRIVACY_SNAPSHOT_COLUMNS)


def persist_privacy_snapshot(connection: Connection, snapshot: dict) -> None:
    values = privacy_snapshot_values(snapshot)
    try:
        with connection.transaction():
            connection.execute(INSERT_UNKNOWN_HASH, (values[0],))
            connection.execute(UPSERT_PRIVACY_SNAPSHOT, values)
    except psycopg.Error:
        raise DatabasePersistenceError("Could not persist privacy scan snapshot") from None
