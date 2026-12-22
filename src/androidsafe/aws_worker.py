"""Safe SQS/S3 boundary primitives for the private AndroidSafe worker.

This module deliberately stops at verified, private bytes. The scan pipeline is
invoked only after the message identity, object key, size, and SHA-256 digest
have all been checked.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from androidsafe.apk_validation import InvalidApk
from androidsafe.config import AnalysisLimits

_HEX = re.compile(r"^[0-9a-f]{64}$")
_SCAN_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_CALIBRATION_FILES = frozenset({
    "gaussian_nb.joblib", "lock.json", "logistic_regression.joblib",
    "policy.json", "protocol.json", "random_forest.joblib",
    "rbf_svm.joblib", "report.json",
})


class AwsWorkerError(ValueError):
    """Reject an unsafe or inconsistent queue message/object."""


@dataclass(frozen=True)
class ScanMessage:
    scan_id: str
    owner_id: str
    bucket: str
    key: str
    sha256: str
    size_bytes: int

    @classmethod
    def from_json(cls, raw: str | bytes, *, expected_bucket: str) -> ScanMessage:
        try:
            value = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            raise AwsWorkerError("invalid queue message") from None
        if type(value) is not dict or value.get("version") != 1:
            raise AwsWorkerError("unsupported queue message")
        try:
            message = cls(
                scan_id=value["scan_id"], owner_id=value["owner_id"],
                bucket=value["bucket"], key=value["key"],
                sha256=value["sha256"], size_bytes=value["size_bytes"],
            )
        except (KeyError, TypeError):
            raise AwsWorkerError("incomplete queue message") from None
        if (
            type(message.scan_id) is not str or not _SCAN_ID.fullmatch(message.scan_id)
            or type(message.owner_id) is not str or not 0 < len(message.owner_id) <= 64
            or message.bucket != expected_bucket
            or type(message.sha256) is not str or not _HEX.fullmatch(message.sha256)
            or type(message.size_bytes) is not int
            or not 0 < message.size_bytes <= AnalysisLimits().max_apk_bytes
            or message.key != f"incoming/{message.sha256}.apk"
        ):
            raise AwsWorkerError("invalid queue message")
        return message


def download_verified(s3: Any, message: ScanMessage, destination: Path) -> None:
    """Stream one private S3 object to disk and verify its declared digest/size."""

    response = s3.get_object(Bucket=message.bucket, Key=message.key)
    body = response.get("Body")
    if body is None or not hasattr(body, "read"):
        raise AwsWorkerError("invalid object response")
    digest = hashlib.sha256()
    size = 0
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as stream:
        while chunk := body.read(64 * 1024):
            size += len(chunk)
            if size > message.size_bytes or size > AnalysisLimits().max_apk_bytes:
                raise AwsWorkerError("object exceeds declared size")
            digest.update(chunk)
            stream.write(chunk)
    if size != message.size_bytes or digest.hexdigest() != message.sha256:
        destination.unlink(missing_ok=True)
        raise AwsWorkerError("object digest mismatch")


def process_event(
    event: dict[str, Any],
    *,
    s3: Any,
    expected_bucket: str,
    processor: Callable[[ScanMessage, Path], None],
) -> dict[str, int]:
    """Process an SQS batch; raise on any failure so SQS retries the batch.

    The callback receives only a verified temporary APK path. The path is
    removed before this function returns, regardless of processor outcome.
    """

    records = event.get("Records")
    if type(records) is not list or not records:
        raise AwsWorkerError("empty SQS event")
    processed = 0
    for record in records:
        if type(record) is not dict or type(record.get("body")) is not str:
            raise AwsWorkerError("invalid SQS record")
        message = ScanMessage.from_json(record["body"], expected_bucket=expected_bucket)
        with tempfile.TemporaryDirectory(prefix="androidsafe-worker-") as directory:
            apk = Path(directory) / "sample.apk"
            download_verified(s3, message, apk)
            processor(message, apk)
        processed += 1
    return {"processed": processed}


def seed_scan(workspace: Path, message: ScanMessage, apk: Path, *, database_url: str | None) -> dict:
    """Admit a verified object and create its local mirror with the API ID."""

    from androidsafe.scan_store import ScanStore
    from androidsafe.storage import PrivateStorage

    # The object was already size- and SHA-256-verified from the private S3
    # bucket. Re-run the full hostile-ZIP validator without Lambda's artificial
    # 512 MiB RLIMIT_AS; Lambda itself enforces its configured memory cgroup.
    storage = PrivateStorage(workspace, address_space_limit=False)
    admitted = storage.intake(apk)
    if admitted.sha256 != message.sha256 or admitted.size_bytes != message.size_bytes:
        raise AwsWorkerError("admitted object identity changed")
    return ScanStore(workspace, database_url=database_url).create(
        message.owner_id, admitted, scan_id=message.scan_id,
    )


def analyze_with_fallback(storage: Any, digest: str, apktool_jar: Path) -> dict[str, Any]:
    """Retry a valid APK through APKTool when the fast parser cannot parse it."""
    from androidsafe.analysis import analyze

    report = analyze(storage, digest, apktool_jar, use_apktool=False)
    error = report.get("error")
    parse_failed = error == "parse_failed" or (
        isinstance(error, dict) and error.get("code") == "parse_failed"
    )
    if report.get("status") == "failed" and parse_failed:
        fallback = analyze(storage, digest, apktool_jar, use_apktool=True)
        if fallback.get("status") == "succeeded":
            return fallback
    return report


def analyze_message(
    workspace: Path,
    message: ScanMessage,
    apk: Path,
    *,
    database_url: str | None,
    apktool_jar: Path,
    calibration_root: Path,
    model_name: str,
) -> dict:
    """Run one verified message through the existing scan worker."""

    from androidsafe.inference import CalibratedClassifier
    from androidsafe.scan_store import ScanStore
    from androidsafe.scan_worker import process_one
    from androidsafe.storage import PrivateStorage

    seed_scan(workspace, message, apk, database_url=database_url)
    classifier = CalibratedClassifier(calibration_root, model_name)

    def parse_aws(storage, digest, _apktool_jar):
        return analyze_with_fallback(storage, digest, _apktool_jar)

    result = process_one(
        PrivateStorage(workspace, address_space_limit=False),
        ScanStore(workspace, database_url=database_url, owner_id=message.owner_id),
        apktool_jar, classify=classifier, parse=parse_aws,
    )
    if result is None or result.get("scan_id") != message.scan_id:
        raise AwsWorkerError("worker did not complete the requested scan")
    return result


def mark_scan_failed(message: ScanMessage, *, database_url: str | None, error_code: str) -> None:
    """Publish a terminal failure for a permanently rejected private APK."""
    from androidsafe.database.connection import open_connection
    from androidsafe.database.repository import persist_latest_snapshot
    from androidsafe.scan_store import validate_snapshot

    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    snapshot = {
        "api_version": "1.0.0", "scan_id": message.scan_id,
        "sample": {"sha256": message.sha256, "size_bytes": message.size_bytes},
        "created_at": now, "updated_at": now, "status": "failed",
        "classification": None, "error": {"code": error_code},
        "explanation": {"status": "not_requested", "text": None, "error": None},
    }
    validate_snapshot(snapshot)
    with open_connection(database_url) as connection:
        persist_latest_snapshot(connection, snapshot)


def stage_calibration(source: Path, workspace: Path) -> Path:
    """Copy the exact model bundle into the scan's private temporary workspace."""
    source = Path(source)
    if not source.is_dir() or source.is_symlink():
        raise AwsWorkerError("calibration bundle is unavailable")
    entries = list(source.iterdir())
    if {item.name for item in entries} != _CALIBRATION_FILES:
        raise AwsWorkerError("calibration bundle contents are invalid")
    if any(item.is_symlink() or not item.is_file() for item in entries):
        raise AwsWorkerError("calibration bundle contents are invalid")
    if sum(item.stat().st_size for item in entries) > 64 * 1024 * 1024:
        raise AwsWorkerError("calibration bundle exceeds size limit")

    staged = Path(workspace) / ".private" / "calibration" / "v2"
    staged.mkdir(parents=True, mode=0o700)
    for item in entries:
        shutil.copyfile(item, staged / item.name)
    return staged


def handler(event: dict[str, Any], context: Any) -> dict[str, int]:  # noqa: ARG001
    """SQS Lambda entrypoint for the private analyzer."""

    try:
        import boto3
    except ImportError:
        raise RuntimeError("boto3 is required in the AWS worker runtime") from None

    import os

    expected_bucket = os.environ["ANDROIDSAFE_ARTIFACT_BUCKET"]
    database_url = os.getenv("ANDROIDSAFE_DATABASE_URL")
    apktool_jar = Path(os.getenv("ANDROIDSAFE_APKTOOL_JAR", "/opt/apktool.jar"))
    calibration_root = Path(os.getenv("ANDROIDSAFE_CALIBRATION_ROOT", "/opt/calibration/v2"))
    # Python dependencies and model artifacts from Lambda layers are exposed
    # under /opt/python. Support both the explicit path used in the current
    # function configuration and the layer's actual mount location.
    if not calibration_root.is_dir() and calibration_root == Path("/opt/calibration/v2"):
        layer_calibration_root = Path("/opt/python/calibration/v2")
        if layer_calibration_root.is_dir():
            calibration_root = layer_calibration_root
    model_name = os.getenv("ANDROIDSAFE_MODEL_NAME", "logistic_regression")
    s3 = boto3.client("s3", region_name=os.getenv("AWS_REGION", "us-east-1"))

    def process(message: ScanMessage, apk: Path) -> None:
        with tempfile.TemporaryDirectory(prefix="androidsafe-scan-") as directory:
            # Lambda layers are mounted read-only under /opt, while the shared
            # calibration verifier intentionally accepts only .private paths.
            # Stage the small, trusted model bundle into this invocation's
            # private temporary workspace so the existing verifier and
            # permission checks remain in force.
            staged_calibration = stage_calibration(calibration_root, Path(directory))
            try:
                analyze_message(
                    Path(directory), message, apk, database_url=database_url,
                    apktool_jar=apktool_jar, calibration_root=staged_calibration,
                    model_name=model_name,
                )
            except InvalidApk:
                mark_scan_failed(message, database_url=database_url, error_code="parse_failed")

    return process_event(
        event, s3=s3, expected_bucket=expected_bucket, processor=process,
    )
