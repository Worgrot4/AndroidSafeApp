"""API Gateway HTTP API handler for the private AWS upload path."""

from __future__ import annotations

import base64
import binascii
import json
import os
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from androidsafe.aws_bridge import UploadRequest, artifact_key, create_upload_url, enqueue_scan

OWNER = "aws-operator"


def _owner_id(event: dict[str, Any]) -> str:
    authorizer = event.get("requestContext", {}).get("authorizer", {})
    jwt = authorizer.get("jwt", {}) if isinstance(authorizer, dict) else {}
    claims = jwt.get("claims", {}) if isinstance(jwt, dict) else {}
    if isinstance(claims, dict) and isinstance(claims.get("sub"), str):
        return claims["sub"]
    return OWNER


def _headers(event: dict[str, Any]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (event.get("headers") or {}).items()}


def _response(status: int, body: dict[str, Any], *, origin: str | None = None) -> dict[str, Any]:
    headers = {"cache-control": "no-store", "content-type": "application/json"}
    allowed = os.getenv("ANDROIDSAFE_ALLOWED_ORIGIN")
    if allowed and (origin is None or origin == allowed):
        headers.update({"access-control-allow-origin": allowed, "vary": "Origin"})
    return {
        "statusCode": status,
        "headers": headers,
        "body": json.dumps(body),
        "isBase64Encoded": False,
    }


def _error(status: int, code: str, *, origin: str | None = None) -> dict[str, Any]:
    result = _response(status, {"api_version": "1.0.0", "error": {"code": code}}, origin=origin)
    if status == 401:
        result["headers"]["www-authenticate"] = "Bearer"
    return result


def _authorized(event: dict[str, Any]) -> bool:
    if os.getenv("ANDROIDSAFE_API_GATEWAY_JWT_ENABLED", "false").lower() == "true":
        authorizer = event.get("requestContext", {}).get("authorizer", {})
        jwt = authorizer.get("jwt", {}) if isinstance(authorizer, dict) else {}
        claims = jwt.get("claims", {}) if isinstance(jwt, dict) else {}
        if isinstance(claims, dict) and claims.get("sub"):
            return True
        custom = authorizer.get("lambda", {}) if isinstance(authorizer, dict) else {}
        if isinstance(custom, dict) and custom.get("sub"):
            return True
        # Once API Gateway JWT authorization is enabled, never fall back to a
        # shared bearer token. Missing authorizer claims indicate a route or
        # integration misconfiguration and must fail closed.
        return False
    configured = os.getenv("ANDROIDSAFE_API_TOKEN")
    scheme, separator, token = _headers(event).get("authorization", "").partition(" ")
    return bool(configured and separator and scheme.lower() == "bearer" and token == configured)


def _body(event: dict[str, Any]) -> dict[str, Any]:
    raw = event.get("body") or "{}"
    if event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            raise ValueError("invalid body") from None
    value = json.loads(raw)
    if type(value) is not dict:
        raise ValueError("invalid body")
    return value


def _queued_snapshot(sha256: str, size_bytes: int, scan_id: str) -> dict[str, Any]:
    from androidsafe.scan_store import validate_snapshot

    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    snapshot = {
        "api_version": "1.0.0", "scan_id": scan_id,
        "sample": {"sha256": sha256, "size_bytes": size_bytes},
        "created_at": now, "updated_at": now, "status": "queued",
        "classification": None, "error": None,
        "explanation": {"status": "not_requested", "text": None, "error": None},
    }
    validate_snapshot(snapshot)
    return snapshot


def _persist(snapshot: dict[str, Any], owner_id: str = OWNER) -> None:
    from androidsafe.database.connection import open_connection
    from androidsafe.database.repository import persist_latest_snapshot

    with open_connection(os.getenv("ANDROIDSAFE_DATABASE_URL")) as connection:
        persist_latest_snapshot(connection, snapshot, owner_id=owner_id)


def _read(scan_id: str, owner_id: str = OWNER) -> dict[str, Any] | None:
    from androidsafe.database.connection import open_connection
    from androidsafe.scan_store import validate_snapshot

    identifier = UUID(scan_id)
    with open_connection(os.getenv("ANDROIDSAFE_DATABASE_URL")) as connection:
        row = connection.execute(
            "SELECT snapshot FROM androidsafe_scan_history WHERE scan_id = %s AND owner_id = %s",
            (identifier, owner_id),
        ).fetchone()
    if row is None:
        return None
    snapshot = row[0]
    if not isinstance(snapshot, dict):
        return None
    validate_snapshot(snapshot)
    return snapshot


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:  # noqa: ARG001
    """Handle API Gateway HTTP API payload version 2.0 events."""
    origin = _headers(event).get("origin")
    request = event.get("requestContext", {}).get("http", {})
    method = str(request.get("method", "")).upper()
    path = event.get("rawPath") or request.get("path", "")
    if method == "OPTIONS":
        result = _response(204, {}, origin=origin)
        result["headers"].update({"access-control-allow-methods": "GET,POST,OPTIONS",
                                   "access-control-allow-headers": "authorization,content-type"})
        return result
    if path == "/health/live" and method == "GET":
        return _response(200, {"status": "ok"}, origin=origin)
    if path == "/health/ready" and method == "GET":
        try:
            from androidsafe.database.connection import check_connection

            check_connection(os.getenv("ANDROIDSAFE_DATABASE_URL"))
            return _response(200, {"status": "ready"}, origin=origin)
        except Exception:
            return _error(503, "service_unavailable", origin=origin)
    if not _authorized(event):
        return _error(401, "unauthenticated", origin=origin)
    try:
        if path == "/api/v1/scans" and method == "GET":
            from androidsafe.database.connection import open_connection
            from androidsafe.database.repository import list_scan_history

            owner_id = _owner_id(event)
            with open_connection(os.getenv("ANDROIDSAFE_DATABASE_URL")) as connection:
                history = list_scan_history(connection, owner_id)
            return _response(200, {"api_version": "1.0.0", "scans": history}, origin=origin)
        if path == "/api/v1/scans/upload-url" and method == "POST":
            body = _body(event)
            owner_id = _owner_id(event)
            request = UploadRequest(owner_id, str(uuid4()), body["sha256"], body["size_bytes"])
            snapshot = _queued_snapshot(request.sha256, request.size_bytes, request.scan_id)
            if owner_id == OWNER:
                _persist(snapshot)
            else:
                _persist(snapshot, owner_id)
            grant = create_upload_url(request, bucket=os.environ["ANDROIDSAFE_ARTIFACT_BUCKET"])
            return _response(200, {"scan_id": request.scan_id, "upload": grant}, origin=origin)
        if path.startswith("/api/v1/scans/") and path.endswith("/complete") and method == "POST":
            scan_id = path.removeprefix("/api/v1/scans/").removesuffix("/complete")
            owner_id = _owner_id(event)
            snapshot = _read(scan_id) if owner_id == OWNER else _read(scan_id, owner_id)
            if snapshot is None:
                return _error(404, "not_found", origin=origin)
            from androidsafe.aws_bridge import _client
            request = UploadRequest(
                owner_id, scan_id, snapshot["sample"]["sha256"], snapshot["sample"]["size_bytes"],
            )
            s3 = _client("s3")
            head = s3.head_object(
                Bucket=os.environ["ANDROIDSAFE_ARTIFACT_BUCKET"], Key=artifact_key(request),
            )
            if head.get("ContentLength") != snapshot["sample"]["size_bytes"]:
                return _error(400, "invalid_request", origin=origin)
            enqueue_scan(request, queue_url=os.environ["ANDROIDSAFE_SCAN_QUEUE_URL"],
                         bucket=os.environ["ANDROIDSAFE_ARTIFACT_BUCKET"])
            return _response(202, snapshot, origin=origin)
        if path.startswith("/api/v1/scans/") and method == "GET":
            owner_id = _owner_id(event)
            identifier = path.removeprefix("/api/v1/scans/")
            snapshot = _read(identifier) if owner_id == OWNER else _read(identifier, owner_id)
            if snapshot:
                return _response(200, snapshot, origin=origin)
            return _error(404, "not_found", origin=origin)
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return _error(400, "invalid_request", origin=origin)
    except Exception:
        return _error(503, "service_unavailable", origin=origin)
    return _error(404, "not_found", origin=origin)
