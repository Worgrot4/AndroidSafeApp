"""Private local scan metadata adapter; PostgreSQL migrations remain T12."""

import copy
import hashlib
import json
import math
import os
import stat
import tempfile
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
from uuid import UUID, uuid4

from jsonschema import Draft202012Validator, FormatChecker

from androidsafe.feature_schema import SCHEMA_FINGERPRINT, SCHEMA_VERSION
from androidsafe.permissions import restrict_permissions
from androidsafe.storage import IntakeResult, StorageError, check_path

MAX_RECORD_BYTES = 64 * 1024
CONTRACT = json.loads(files("androidsafe").joinpath(
    "contracts/scan-api-1.0.0.json",
).read_text(encoding="utf-8"))


def validate_snapshot(snapshot: dict) -> None:
    """Check the published snapshot contract and numeric/semantic invariants."""
    Draft202012Validator(
        {"$ref": "#/components/schemas/Scan", "components": CONTRACT["components"]},
        format_checker=FormatChecker(),
    ).validate(snapshot)
    created, updated = (datetime.fromisoformat(snapshot[key]) for key in (
        "created_at", "updated_at",
    ))
    if updated < created:
        raise ValueError("Scan timestamps regress")
    classification = snapshot["classification"]
    if classification is not None:
        score = classification["score"]
        if not all(math.isfinite(score[key]) for key in ("value", "threshold")):
            raise ValueError("Nonfinite classifier score")
        if (classification["verdict"] == "malicious") != (score["value"] >= score["threshold"]):
            raise ValueError("Verdict disagrees with threshold")
        if classification["feature_schema"] != {
            "schema_version": SCHEMA_VERSION, "schema_fingerprint": SCHEMA_FINGERPRINT,
        }:
            raise ValueError("Classifier feature schema mismatch")


def valid_scan_id(value: str) -> bool:
    try:
        identifier = UUID(value)
        return identifier.version == 4 and str(identifier) == value
    except (ValueError, TypeError, AttributeError):
        return False


def strict_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate record key")
        result[key] = value
    return result


def read_private_json(path: Path) -> dict:
    check_path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise StorageError("Unsafe private metadata object")
    with path.open("rb") as stream:
        payload = stream.read(MAX_RECORD_BYTES + 1)
    if len(payload) > MAX_RECORD_BYTES:
        raise StorageError("Private metadata exceeds limit")
    # json.dumps disallows nonfinite values, including overflow such as 1e999.
    document = json.loads(payload, object_pairs_hook=strict_object)
    json.dumps(document, allow_nan=False)
    if type(document) is not dict:
        raise ValueError("Invalid private metadata")
    return document


def write_private_json(path: Path, document: dict) -> None:
    """Publish on the same filesystem; caller serializes writers."""
    check_path(path)
    if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
        raise StorageError("Unsafe private metadata object")
    payload = json.dumps(document, allow_nan=False, ensure_ascii=True).encode("ascii")
    if len(payload) > MAX_RECORD_BYTES:
        raise ValueError("Private metadata exceeds limit")
    descriptor, name = tempfile.mkstemp(suffix=".part", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            restrict_permissions(temporary, directory=False)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name == "posix":
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


class ScanNotFound(LookupError):
    """Unknown, expired and other-owner scans are indistinguishable to the API."""


class ScanStore:
    """One persisted snapshot per scan, with a short independent writer lock.

    Atomic reads remain available while the APK parser holds its storage lock.
    This local adapter is not the PostgreSQL schema, distributed queue or lease
    protocol. A writer crash leaves an explicit recovery lock; never break it by age.
    """

    def __init__(self, workspace: Path, *, retention_days: int = 7,
                 database_url: str | None = None, owner_id: str | None = None):
        if type(retention_days) is not int or retention_days <= 0:
            raise ValueError("Retention must be a positive integer")
        self.root = Path(os.path.abspath(workspace)) / ".private" / "scans"
        self.retention_days = retention_days
        self.database_url = database_url
        self.owner_id = owner_id
        for directory in (self.root.parent, self.root):
            check_path(directory)
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            restrict_permissions(directory, directory=True)

    def _persist_snapshot(self, snapshot: dict) -> None:
        if self.database_url is None and not os.getenv("ANDROIDSAFE_DATABASE_SECRET_ARN"):
            return
        from androidsafe.database.connection import open_connection
        from androidsafe.database.repository import persist_latest_snapshot

        with open_connection(self.database_url) as connection:
            persist_latest_snapshot(connection, snapshot, owner_id=self.owner_id)

    @contextmanager
    def locked(self):
        check_path(self.root)
        path = self.root / ".lock"
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise StorageError("Scan metadata busy or recovery lock present") from None
        try:
            os.close(descriptor)
            restrict_permissions(path, directory=False)
            yield
        finally:
            check_path(path)
            path.unlink()

    def _path(self, scan_id: str) -> Path:
        if not valid_scan_id(scan_id):
            raise ValueError("Invalid scan identifier")
        return self.root / f"{scan_id}.json"

    def _read(self, scan_id: str, *, owner_id: str | None = None) -> dict:
        try:
            record = read_private_json(self._path(scan_id))
        except FileNotFoundError:
            raise ScanNotFound from None
        if (set(record) not in ({"owner_id", "snapshot"},
                               {"owner_id", "snapshot", "explanation_job"})
            or type(record["owner_id"]) is not str):
            raise StorageError("Invalid scan record")
        if owner_id is not None and record["owner_id"] != owner_id:
            raise ScanNotFound
        validate_snapshot(record["snapshot"])
        self._validate_explanation_job(record)
        if record["snapshot"]["scan_id"] != scan_id:
            raise StorageError("Scan identity mismatch")
        return record

    def _expired(self, snapshot: dict, now: datetime) -> bool:
        return datetime.fromisoformat(snapshot["created_at"]) < (
            now - timedelta(days=self.retention_days)
        )

    def create(self, owner_id: str, admitted: IntakeResult, *, scan_id: str | None = None) -> dict:
        if scan_id is not None and not valid_scan_id(scan_id):
            raise ValueError("Invalid scan identifier")
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        snapshot = {
            "api_version": "1.0.0", "scan_id": scan_id or str(uuid4()),
            "sample": {"sha256": admitted.sha256, "size_bytes": admitted.size_bytes},
            "created_at": now, "updated_at": now, "status": "queued",
            "classification": None, "error": None,
            "explanation": {"status": "not_requested", "text": None, "error": None},
        }
        validate_snapshot(snapshot)
        with self.locked():
            path = self._path(snapshot["scan_id"])
            if path.exists():
                raise StorageError("Scan identifier collision")
            write_private_json(path, {"owner_id": owner_id, "snapshot": snapshot})
            self.owner_id = owner_id
            self._persist_snapshot(snapshot)
        return snapshot

    def get(self, owner_id: str, scan_id: str) -> dict:
        record = self._read(scan_id, owner_id=owner_id)
        snapshot = record["snapshot"]
        if record["owner_id"] != owner_id or self._expired(snapshot, datetime.now(UTC)):
            raise ScanNotFound
        job = record.get('explanation_job')
        if job and job['state'] != 'done' and datetime.now(UTC) >= datetime.fromisoformat(
            job['expires_at']
        ):
            from androidsafe.explanation_jobs import ExplanationQueue

            try:
                return ExplanationQueue(self).expire(scan_id)
            except StorageError:
                # Preserve verdict readability if a short write/recovery lock prevents expiry.
                pass
        return copy.deepcopy(snapshot)

    def _records(self):
        for path in sorted(self.root.iterdir()):
            if path.name == ".lock":
                continue
            if path.suffix != ".json" or not valid_scan_id(path.stem):
                raise StorageError("Unexpected scan metadata; recovery review required")
            yield path, self._read(path.stem)

    def claim_next(self) -> dict | None:
        """Claim one queued record; a single local worker is supported."""
        with self.locked():
            records = list(self._records())
            if any(record["snapshot"]["status"] == "analyzing" for _, record in records):
                raise StorageError("Active or interrupted scan requires worker review")
            queued = [(path, record) for path, record in records
                      if record["snapshot"]["status"] == "queued"
                      and not self._expired(record["snapshot"], datetime.now(UTC))]
            if not queued:
                return None
            path, record = min(queued, key=lambda item: item[1]["snapshot"]["created_at"])
            return self._update(path, record, status="analyzing")

    def _update(self, path: Path, record: dict, **changes) -> dict:
        snapshot = record["snapshot"]
        snapshot.update(changes)
        now = max(datetime.now(UTC), datetime.fromisoformat(snapshot["updated_at"]))
        snapshot["updated_at"] = now.isoformat().replace("+00:00", "Z")
        validate_snapshot(snapshot)
        self._validate_explanation_job(record)
        write_private_json(path, record)
        self._persist_snapshot(snapshot)
        return copy.deepcopy(snapshot)

    def sync_database(self) -> int:
        """Retry mirroring all local snapshots into PostgreSQL."""
        if self.database_url is None:
            from androidsafe.database.connection import DatabaseUnavailable

            raise DatabaseUnavailable("Database URL is not configured")
        with self.locked():
            records = list(self._records())
            for _, record in records:
                self._persist_snapshot(record["snapshot"])
        return len(records)

    @staticmethod
    def _validate_explanation_job(record):
        if 'explanation_job' not in record:
            return
        from androidsafe.explanation_jobs import validate_job

        snapshot, job = record['snapshot'], record['explanation_job']
        if snapshot['status'] != 'completed':
            raise ValueError('Explanation job requires a completed verdict')
        validate_job(job, snapshot['classification'])
        expected = ({'status': 'pending', 'text': None, 'error': None}
                    if job['state'] != 'done' else {k: job['result'][k]
                                                   for k in ('status', 'text', 'error')})
        if snapshot['explanation'] != expected:
            raise ValueError('Explanation state disagrees with job')

    def finish(self, scan_id: str, *, classification: dict | None = None,
               error: str | None = None, explanation_job: dict | None = None,
               explanation_error: str | None = None) -> dict:
        with self.locked():
            record = self._read(scan_id)
            if record["snapshot"]["status"] != "analyzing":
                raise StorageError("Only an analyzing scan can finish")
            if (classification is None) == (error is None):
                raise ValueError("Supply exactly one classification or error")
            if (explanation_job is not None or explanation_error is not None) and (
                classification is None or (explanation_job is not None
                                           and explanation_error is not None)
            ):
                raise ValueError('Explanation requires one completed classification')
            explanation = {"status": "not_requested", "text": None, "error": None}
            if explanation_job is not None:
                record['explanation_job'] = copy.deepcopy(explanation_job)
                explanation['status'] = 'pending'
            elif explanation_error is not None:
                explanation = {'status': 'failed', 'text': None,
                               'error': {'code': explanation_error}}
            return self._update(
                self._path(scan_id), record,
                status="failed" if error else "completed", classification=classification,
                error={"code": error} if error else None,
                explanation=explanation,
            )

    def cleanup(self, *, dry_run: bool = True) -> list[Path]:
        with self.locked():
            expired = [path for path, record in self._records()
                       if self._expired(record["snapshot"], datetime.now(UTC))]
            if not dry_run:
                for path in expired:
                    check_path(path)
                    path.unlink()
            return expired

    def verify_input(self, workspace: Path, snapshot: dict) -> None:
        """Reject missing or changed APKs before invoking a parser adapter."""
        path = Path(workspace) / ".private/androidsafe/incoming" / (
            snapshot["sample"]["sha256"] + ".apk"
        )
        check_path(path)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StorageError("Unsafe stored APK")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if (info.st_size != snapshot["sample"]["size_bytes"]
                or digest != snapshot["sample"]["sha256"]):
            raise StorageError("Stored APK identity changed")
