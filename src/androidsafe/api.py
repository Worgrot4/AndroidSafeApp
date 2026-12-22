"""T13 local development API; hosted deployment awaits T05/T35 controls."""

import argparse
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from uuid import uuid4

from jsonschema import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from androidsafe.api_auth import TokenRegistry
from androidsafe.api_upload import ApiError, receive_apk
from androidsafe.apk_validation import InvalidApk
from androidsafe.config import load_analysis_limits, load_settings
from androidsafe.database.connection import check_connection
from androidsafe.permissions import restrict_permissions
from androidsafe.privacy_store import PrivacyScanNotFound, PrivacyScanStore
from androidsafe.scan_store import ScanNotFound, ScanStore, valid_scan_id
from androidsafe.storage import PrivateStorage, StorageError, check_path


class RequestLog:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request_id = uuid4().hex

        async def send_with_id(message):
            if message["type"] == "http.response.start":
                message.setdefault("headers", []).append((b"x-request-id", request_id.encode()))
                logging.getLogger("androidsafe.requests").info(json.dumps({
                    "event": "http_response", "request_id": request_id, "status": message["status"],
                }))
            await send(message)

        await self.app(scope, receive, send_with_id)


def response(document: dict, status: int = 200, **headers) -> JSONResponse:
    return JSONResponse(document, status_code=status,
                        headers={"Cache-Control": "no-store", **headers})


def error_response(status: int, code: str) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else {}
    return response({"api_version": "1.0.0", "error": {"code": code}}, status, **headers)


def create_app(workspace: Path | None = None, *, policy: Path | None = None,
               database_url: str | None = None) -> Starlette:
    workspace = Path(os.path.abspath(workspace or Path.cwd()))
    limits = load_analysis_limits(policy)
    storage = PrivateStorage(workspace, limits)
    store = ScanStore(workspace, retention_days=limits.retention_days,
                      database_url=database_url)
    privacy_store = PrivacyScanStore(
        workspace,
        retention_days=limits.retention_days,
        database_url=database_url,
    )
    registry = TokenRegistry(workspace / ".private/api-auth.json")
    slots = threading.BoundedSemaphore(4)

    async def authenticate(request: Request) -> str:
        authorization = request.headers.getlist("authorization")
        if len(authorization) != 1:
            raise ApiError(401, "unauthenticated")
        owner = await run_in_threadpool(registry.authenticate, authorization[0])
        if owner is None:
            raise ApiError(401, "unauthenticated")
        return owner

    async def upload(request: Request):
        owner = await authenticate(request)
        if not slots.acquire(blocking=False):
            raise ApiError(429, "rate_limited")
        temporary = None
        try:
            check_path(storage.root / "tmp")
            descriptor, name = tempfile.mkstemp(suffix=".apk", dir=storage.root / "tmp")
            temporary = Path(name)
            with os.fdopen(descriptor, "wb") as stream:
                restrict_permissions(temporary, directory=False)
                await receive_apk(request, stream, max_bytes=limits.max_apk_bytes,
                                  timeout_seconds=limits.timeout_seconds)
                stream.flush()
                os.fsync(stream.fileno())
            # Archive validation stays out of the event loop. Intake repeats byte
            # and size checks and publishes only content-addressed private files.
            admitted = await run_in_threadpool(storage.intake, temporary)
            snapshot = await run_in_threadpool(store.create, owner, admitted)
            return response(snapshot, 202, Location=f"/api/v1/scans/{snapshot['scan_id']}")
        except InvalidApk:
            raise ApiError(422, "invalid_apk") from None
        finally:
            try:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            finally:
                slots.release()

    async def get_scan(request: Request):
        owner = await authenticate(request)
        scan_id = request.path_params["scan_id"]
        if not valid_scan_id(scan_id):
            raise ApiError(400, "invalid_request")
        snapshot = await run_in_threadpool(store.get, owner, scan_id)
        return response(snapshot)

    async def upload_privacy_scan(request: Request):
        owner = await authenticate(request)
        if not slots.acquire(blocking=False):
            raise ApiError(429, "rate_limited")
        temporary = None
        try:
            check_path(storage.root / "tmp")
            descriptor, name = tempfile.mkstemp(suffix=".apk", dir=storage.root / "tmp")
            temporary = Path(name)
            with os.fdopen(descriptor, "wb") as stream:
                restrict_permissions(temporary, directory=False)
                await receive_apk(request, stream, max_bytes=limits.max_apk_bytes,
                                  timeout_seconds=limits.timeout_seconds)
                stream.flush()
                os.fsync(stream.fileno())
            admitted = await run_in_threadpool(storage.intake, temporary)
            snapshot = await run_in_threadpool(privacy_store.create, owner, admitted)
            return response(
                snapshot,
                202,
                Location=f"/api/v1/privacy-scans/{snapshot['scan_id']}",
            )
        except InvalidApk:
            raise ApiError(422, "invalid_apk") from None
        finally:
            try:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            finally:
                slots.release()

    async def get_privacy_scan(request: Request):
        owner = await authenticate(request)
        scan_id = request.path_params["scan_id"]
        if not valid_scan_id(scan_id):
            raise ApiError(400, "invalid_request")
        snapshot = await run_in_threadpool(privacy_store.get, owner, scan_id)
        return response(snapshot)

    async def api_error(request, error):
        return error_response(error.status, error.code)

    async def not_found(request, error):
        return error_response(404, "not_found")

    async def privacy_not_found(request, error):
        return error_response(404, "not_found")

    async def unavailable(request, error):
        return error_response(503, "service_unavailable")

    async def routing_error(request, error):
        return error_response(400 if error.status_code == 405 else 404,
                              "invalid_request" if error.status_code == 405 else "not_found")

    def protect(endpoint):
        async def guarded(request):
            try:
                return await endpoint(request)
            except ApiError as error:
                return await api_error(request, error)
            except ScanNotFound as error:
                return await not_found(request, error)
            except PrivacyScanNotFound as error:
                return await privacy_not_found(request, error)
            except Exception as error:
                return await unavailable(request, error)
        return guarded

    async def health(request):
        return response({"status": "ok"})

    async def readiness(request):
        if database_url:
            await run_in_threadpool(check_connection, database_url)
        return response({"status": "ready"})

    app = Starlette(debug=False, routes=[
        Route("/health/live", health, methods=["GET"]),
        Route("/health/ready", protect(readiness), methods=["GET"]),
        Route("/api/v1/scans", protect(upload), methods=["POST"]),
        Route("/api/v1/scans/{scan_id}", protect(get_scan), methods=["GET"]),
        Route("/api/v1/privacy-scans", protect(upload_privacy_scan), methods=["POST"]),
        Route(
            "/api/v1/privacy-scans/{scan_id}",
            protect(get_privacy_scan),
            methods=["GET"],
        ),
    ], exception_handlers={
        ApiError: api_error, ScanNotFound: not_found,
        PrivacyScanNotFound: privacy_not_found, HTTPException: routing_error,
        OSError: unavailable, StorageError: unavailable, ValueError: unavailable,
        ValidationError: unavailable, RecursionError: unavailable,
    })
    app.add_middleware(RequestLog)
    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        settings = load_settings()
        check_connection(settings.database_url)
        app = create_app(args.workspace, policy=args.policy,
                         database_url=settings.database_url)
    except (OSError, ValueError, RuntimeError):
        print("API configuration or PostgreSQL unavailable; check credentials, policy and database")
        return 1
    import uvicorn

    # A deliberately local entrypoint: TLS, external access and OS-enforced worker
    # isolation must be configured and verified before a hosted deployment.
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    uvicorn.run(app, host="127.0.0.1", port=args.port, proxy_headers=False,
                access_log=False, timeout_keep_alive=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
