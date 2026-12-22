"""T13 HTTP acceptance with synthetic archives; never a detection-quality claim."""

import io
import json
import os
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4
from zipfile import ZipFile

import pytest
import uvicorn
from starlette.requests import Request
from starlette.testclient import TestClient

from androidsafe.api import create_app
from androidsafe.api_auth import provision
from androidsafe.api_upload import ApiError, receive_apk
from androidsafe.database.connection import DatabasePersistenceError
from androidsafe.scan_store import ScanStore
from androidsafe.scan_worker import process_one
from androidsafe.storage import PrivateStorage, StorageError


@pytest.fixture
def setup_api(tmp_path):
    alice = provision(tmp_path, "alice")
    bob = provision(tmp_path, "bob")
    app = create_app(tmp_path)
    with TestClient(app) as client:
        yield client, alice, bob


def test_health_endpoints_keep_database_failure_out_of_liveness(tmp_path, monkeypatch):
    provision(tmp_path, "operator")

    def disconnected(url):
        raise OSError("private database diagnostic")

    monkeypatch.setattr("androidsafe.api.check_connection", disconnected)
    with TestClient(create_app(tmp_path, database_url="postgresql://invalid")) as client:
        live = client.get("/health/live")
        assert live.json() == {"status": "ok"}
        assert len(live.headers["x-request-id"]) == 32
        assert live.headers["cache-control"] == "no-store"
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.headers["x-request-id"] != live.headers["x-request-id"]
        assert ready.json()["error"] == {"code": "service_unavailable"}


def archive_bytes() -> bytes:
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic manifest")
        archive.writestr("classes.dex", b"synthetic dex")
    return stream.getvalue()


def headers(token):
    return {"Authorization": "Bearer " + token}


def upload(client, token, data=None, name="sample.apk"):
    return client.post("/api/v1/scans", headers=headers(token),
                       files={"apk": (name, archive_bytes() if data is None else data,
                                      "application/octet-stream")})


def test_accept_poll_restart_and_no_private_metadata(setup_api, tmp_path):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    assert accepted.status_code == 202, accepted.text
    document = accepted.json()
    assert document["status"] == "queued"
    assert document["classification"] is None and document["error"] is None
    assert accepted.headers["location"] == f"/api/v1/scans/{document['scan_id']}"
    assert accepted.headers["cache-control"] == "no-store"
    with TestClient(create_app(tmp_path)) as restarted:
        found = restarted.get(accepted.headers["location"], headers=headers(alice))
    assert found.status_code == 200 and found.json() == document
    assert "owner_id" not in found.text and ".private" not in found.text
    storage = PrivateStorage(tmp_path)
    assert not list((storage.root / "tmp").iterdir())
    # Polling is independent of the parser's long-running artifact lock.
    with storage.locked():
        assert client.get(accepted.headers["location"], headers=headers(alice)).status_code == 200
    if os.name == "posix":
        record = tmp_path / ".private/scans" / (document["scan_id"] + ".json")
        assert stat.S_IMODE(record.stat().st_mode) == 0o600
        assert stat.S_IMODE(record.parent.stat().st_mode) == 0o700


def test_other_owner_unknown_and_expired_are_indistinguishable(setup_api, tmp_path):
    client, alice, bob = setup_api
    accepted = upload(client, alice)
    location = accepted.headers["location"]
    hidden = client.get(location, headers=headers(bob))
    missing = client.get(f"/api/v1/scans/{uuid4()}", headers=headers(bob))
    assert hidden.status_code == missing.status_code == 404
    assert hidden.content == missing.content
    store = ScanStore(tmp_path)
    path = store.root / (accepted.json()["scan_id"] + ".json")
    record = json.loads(path.read_text())
    old = (datetime.now(UTC) - timedelta(days=8)).isoformat().replace("+00:00", "Z")
    record["snapshot"].update(created_at=old, updated_at=old)
    path.write_text(json.dumps(record))
    expired = client.get(location, headers=headers(alice))
    assert expired.status_code == 404 and expired.content == missing.content
    assert store.cleanup() == [path] and path.exists()
    assert store.cleanup(dry_run=False) == [path] and not path.exists()


def test_duplicate_uploads_do_not_share_scan_identity_or_access(setup_api):
    client, alice, bob = setup_api
    # Reuse identical bytes: separately generated ZIP timestamps can differ.
    data = archive_bytes()
    first, second = upload(client, alice, data), upload(client, bob, data)
    assert first.status_code == second.status_code == 202
    assert first.json()["sample"] == second.json()["sample"]
    assert first.json()["scan_id"] != second.json()["scan_id"]
    assert client.get(first.headers["location"], headers=headers(bob)).status_code == 404


def test_unauthorized_upload_does_not_consume_body_or_publish(setup_api, tmp_path):
    client, _, _ = setup_api
    consumed = []

    def body():
        consumed.append(True)
        yield b"untrusted"

    result = client.post("/api/v1/scans", content=body(),
                         headers={"Content-Type": "multipart/form-data; boundary=test"})
    assert result.status_code == 401 and not consumed
    assert result.headers["www-authenticate"] == "Bearer"
    assert result.headers["cache-control"] == "no-store"
    assert not list((tmp_path / ".private/scans").glob("*.json"))
    assert client.get(f"/api/v1/scans/{uuid4()}").status_code == 401


def test_revocation_takes_effect_without_restart(setup_api, tmp_path):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    replacement = provision(tmp_path, "alice")
    assert client.get(accepted.headers["location"], headers=headers(alice)).status_code == 401
    assert client.get(accepted.headers["location"], headers=headers(replacement)).status_code == 200
    provision(tmp_path, "alice", revoke=True)
    assert upload(client, replacement).status_code == 401
    assert alice not in (tmp_path / ".private/api-auth.json").read_text()


@pytest.mark.parametrize("name,data,status,code", [
    ("sample.zip", b"anything", 415, "unsupported_media_type"),
    ("sample.apk", b"not a ZIP", 422, "invalid_apk"),
    ("sample.apk", b"", 400, "invalid_request"),
])
def test_upload_rejection_has_no_scan_or_staging_residue(setup_api, tmp_path,
                                                        name, data, status, code):
    client, alice, _ = setup_api
    result = upload(client, alice, data=data, name=name)
    assert result.status_code == status
    assert result.json()["error"]["code"] == code
    assert not list((tmp_path / ".private/scans").glob("*.json"))
    assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())


def test_extra_parts_and_owner_spoofing_are_rejected(setup_api, tmp_path):
    client, alice, _ = setup_api
    result = client.post("/api/v1/scans", headers=headers(alice), files=[
        ("apk", ("ok.apk", archive_bytes(), "application/octet-stream")),
        ("owner_id", (None, "bob")),
    ])
    assert result.status_code == 400
    assert not list((tmp_path / ".private/scans").glob("*.json"))
    assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())


def test_declared_and_streamed_size_limits(tmp_path):
    token = provision(tmp_path, "alice")
    policy = tmp_path / "limits.toml"
    policy.write_text("[analysis]\nmax_apk_bytes = 64\n")
    with TestClient(create_app(tmp_path, policy=policy)) as client:
        large_declared = client.post("/api/v1/scans", headers={
            **headers(token), "Content-Type": "multipart/form-data; boundary=test",
            "Content-Length": "999999999",
        }, content=b"x")
        assert large_declared.status_code == 413
        streamed = upload(client, token, data=b"x" * 65)
        assert streamed.status_code == 413
    assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())
    assert not list((tmp_path / ".private/scans").glob("*.json"))


def test_truncated_form_and_unsupported_content_type(setup_api):
    client, alice, _ = setup_api
    truncated = client.post("/api/v1/scans", headers={
        **headers(alice), "Content-Type": "multipart/form-data; boundary=test",
    }, content=b'--test\r\nContent-Disposition: form-data; name="apk"; filename="x.apk"\r\n\r\nx')
    assert truncated.status_code == 400
    assert client.post("/api/v1/scans", headers=headers(alice), json={}).status_code == 415
    assert client.get("/api/v1/scans/not-an-id", headers=headers(alice)).status_code == 400


def test_failed_admission_persistence_returns_503_not_202(setup_api, tmp_path, monkeypatch):
    client, alice, _ = setup_api

    def unavailable(*args):
        raise OSError("synthetic secret exception that must not escape")

    monkeypatch.setattr(ScanStore, "create", unavailable)
    result = upload(client, alice)
    assert result.status_code == 503
    assert result.json() == {"api_version": "1.0.0", "error": {"code": "service_unavailable"}}
    assert "secret" not in result.text
    assert not list((tmp_path / ".private/scans").glob("*.json"))


def test_missing_model_failure_survives_worker_and_api_restart(setup_api, tmp_path):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    result = process_one(PrivateStorage(tmp_path), ScanStore(tmp_path), Path("unused.jar"))
    assert result["status"] == "failed" and result["error"]["code"] == "model_unavailable"
    with TestClient(create_app(tmp_path)) as restarted:
        found = restarted.get(accepted.headers["location"], headers=headers(alice)).json()
    assert found == result and found["classification"] is None


def test_missing_credentials_fail_startup(tmp_path):
    with pytest.raises(FileNotFoundError):
        create_app(tmp_path)


def test_parser_failure_persists_and_terminal_result_cannot_be_overwritten(setup_api, tmp_path):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    store = ScanStore(tmp_path)

    def failed_parse(*args):
        status = client.get(accepted.headers["location"], headers=headers(alice)).json()["status"]
        assert status == "analyzing"
        return {"status": "failed", "error": "parse_failed"}

    result = process_one(PrivateStorage(tmp_path), store, Path("unused.jar"),
                         classify=lambda vector: pytest.fail("must not classify"),
                         parse=failed_parse)
    assert result["error"] == {"code": "parse_failed"}
    assert client.get(accepted.headers["location"], headers=headers(alice)).json() == result
    with pytest.raises(StorageError, match="Only an analyzing"):
        store.finish(result["scan_id"], error="runtime_failed")


def test_database_failure_does_not_turn_valid_verdict_into_runtime_failure(
    setup_api, tmp_path, monkeypatch,
):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    examples = json.loads((Path(__file__).parent / "fixtures/scan_api/examples-1.0.0.json")
                          .read_text())
    classification = examples["examples"]["calibrated_benign"]["classification"]
    vector = json.loads((Path(__file__).parent / "fixtures/feature_contract/golden-1.0.0.json")
                        .read_text())["valid_examples"][0]["vector"]
    store = ScanStore(tmp_path)

    def fail_completed_snapshot(snapshot):
        if snapshot["status"] == "completed":
            raise DatabasePersistenceError("synthetic database failure")

    monkeypatch.setattr(store, "_persist_snapshot", fail_completed_snapshot)

    with pytest.raises(DatabasePersistenceError):
        process_one(
            PrivateStorage(tmp_path),
            store,
            Path("unused.jar"),
            classify=lambda _vector: classification,
            parse=lambda *_args: {"status": "succeeded", "vector": vector},
        )

    assert store.get("alice", accepted.json()["scan_id"])["status"] == "completed"


def test_stale_active_scan_is_not_silently_reclaimed(setup_api, tmp_path):
    client, alice, _ = setup_api
    upload(client, alice)
    store = ScanStore(tmp_path)
    claimed = store.claim_next()
    with pytest.raises(StorageError, match="interrupted"):
        ScanStore(tmp_path).claim_next()
    store.finish(claimed["scan_id"], error="runtime_failed")
    assert store.claim_next() is None


def test_body_disconnect_and_deadline_release_staging(tmp_path):
    import asyncio

    async def exercise(disconnect):
        scope = {"type": "http", "method": "POST", "path": "/api/v1/scans", "headers": [
            (b"content-type", b"multipart/form-data; boundary=test"),
        ]}

        async def receive():
            if disconnect:
                return {"type": "http.disconnect"}
            await asyncio.sleep(10)
            return {"type": "http.request", "body": b""}

        with pytest.raises(ApiError) as error:
            await receive_apk(Request(scope, receive), io.BytesIO(), max_bytes=1024,
                              timeout_seconds=0.01)
        assert error.value.status == 400

    asyncio.run(exercise(True))
    asyncio.run(exercise(False))



@pytest.mark.parametrize("mutation", ["score", "schema", "version", "nan"])
def test_bad_classifier_output_is_failed_without_partial_verdict(setup_api, tmp_path, mutation):
    from androidsafe.feature_schema import ExtractedVector

    client, alice, _ = setup_api
    accepted = upload(client, alice)
    examples = json.loads((Path(__file__).parent / "fixtures/scan_api/examples-1.0.0.json")
                          .read_text())
    classification = examples["examples"]["calibrated_benign"]["classification"]
    golden = json.loads((Path(__file__).parent / "fixtures/feature_contract/golden-1.0.0.json")
                        .read_text())["valid_examples"][0]["vector"]
    if mutation == "score":
        classification["score"]["value"] = 0.9  # Disagrees with benign verdict.
    elif mutation == "schema":
        classification["feature_schema"]["schema_fingerprint"] = "f" * 64
    elif mutation == "version":
        classification["model"]["version"] = "latest"
    else:
        classification["score"]["value"] = float("nan")

    def classify(vector):
        assert isinstance(vector, ExtractedVector)
        return classification

    result = process_one(
        PrivateStorage(tmp_path), ScanStore(tmp_path), Path("unused.jar"), classify=classify,
        parse=lambda *args: {"status": "succeeded", "vector": golden},
    )
    assert result["status"] == "failed" and result["error"] == {"code": "invalid_result"}
    assert result["classification"] is None
    assert client.get(accepted.headers["location"], headers=headers(alice)).json() == result


def test_atomic_failure_preserves_previous_status_and_cleans_partial(
    setup_api, tmp_path, monkeypatch,
):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    store = ScanStore(tmp_path)

    def fail_replace(*args):
        raise OSError("synthetic disk failure")

    monkeypatch.setattr("androidsafe.scan_store.os.replace", fail_replace)
    with pytest.raises(OSError):
        store.claim_next()
    assert store.get("alice", accepted.json()["scan_id"])["status"] == "queued"
    assert not list(store.root.glob("*.part"))
    assert not (store.root / ".lock").exists()


def test_corrupt_store_fails_closed_and_never_exposes_exception(setup_api, tmp_path):
    client, alice, bob = setup_api
    accepted = upload(client, alice)
    path = tmp_path / ".private/scans" / (accepted.json()["scan_id"] + ".json")
    record = json.loads(path.read_text())
    record["snapshot"] = {"private_path": "synthetic secret"}
    path.write_text(json.dumps(record))
    assert client.get(accepted.headers["location"], headers=headers(bob)).status_code == 404
    result = client.get(accepted.headers["location"], headers=headers(alice))
    assert result.status_code == 503 and "secret" not in result.text


def test_changed_input_fails_before_parser(setup_api, tmp_path):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    document = accepted.json()
    source = tmp_path / ".private/androidsafe/incoming" / (document["sample"]["sha256"] + ".apk")
    source.write_bytes(b"changed")
    result = process_one(
        PrivateStorage(tmp_path), ScanStore(tmp_path), Path("unused.jar"),
        classify=lambda vector: pytest.fail("must not classify changed input"),
        parse=lambda *args: pytest.fail("must not parse changed input"),
    )
    assert result["error"] == {"code": "runtime_failed"}
    assert result["classification"] is None


@pytest.mark.skipif(
    not os.environ.get("APKTOOL_JAR"), reason="Set APKTOOL_JAR for real-tool checks",
)
@pytest.mark.parametrize("malformed", [False, True])
def test_http_to_real_parsers_and_persisted_terminal_snapshot(tmp_path, malformed):
    import socket
    from threading import Thread

    import httpx
    from axml_factory import make_axml
    from dex_factory import make_dex

    from androidsafe.feature_schema import ExtractedVector

    token = provision(tmp_path, "alice")
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr("AndroidManifest.xml", make_axml())
        archive.writestr("classes.dex", make_dex(bad_opcode=malformed))
    examples = json.loads((Path(__file__).parent / "fixtures/scan_api/examples-1.0.0.json")
                          .read_text())
    # This classifier is explicitly an API fixture, not a trained model or quality claim.
    classification = examples["examples"]["calibrated_benign"]["classification"]

    def fixture_classifier(vector):
        assert isinstance(vector, ExtractedVector)
        return classification

    from androidsafe.scan_store import validate_snapshot

    other = provision(tmp_path, "bob")
    server = uvicorn.Server(uvicorn.Config(create_app(tmp_path), access_log=False,
                                           log_level="error"))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen()
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=15,
                              trust_env=False) as client, ThreadPoolExecutor(1) as executor:
                accepted = upload(client, token, data=stream.getvalue())
                assert accepted.status_code == 202
                validate_snapshot(accepted.json())
                location = accepted.headers["location"]
                assert client.get(location, headers=headers(other)).status_code == 404
                job = executor.submit(process_one, PrivateStorage(tmp_path), ScanStore(tmp_path),
                                      Path(os.environ["APKTOOL_JAR"]), classify=fixture_classifier)
                deadline = time.monotonic() + 150
                while time.monotonic() < deadline:
                    found = client.get(location, headers=headers(token))
                    assert found.status_code == 200
                    validate_snapshot(found.json())
                    if found.json()["status"] in {"completed", "failed"}:
                        break
                    time.sleep(0.1)
                else:
                    pytest.fail("Scan polling timed out")
                result = job.result(timeout=5)
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()
    assert found.json() == result
    if malformed:
        assert result["status"] == "failed" and result["error"] == {"code": "parse_failed"}
        assert result["classification"] is None
    else:
        assert result["status"] == "completed", result
        assert result["classification"] == classification
        assert result["explanation"]["status"] == "not_requested"


def test_concurrent_upload_admission_is_bounded(setup_api, tmp_path):
    import asyncio

    import httpx

    _, alice, _ = setup_api

    async def exercise():
        app = create_app(tmp_path)
        ready = asyncio.Event()
        release = asyncio.Event()
        started = []

        async def body():
            started.append(True)
            if len(started) == 4:
                ready.set()
            yield b'--test\r\nContent-Disposition: form-data; name="apk"; filename="x.apk"\r\n\r\n'
            await release.wait()
            yield archive_bytes() + b"\r\n--test--\r\n"

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://testserver") as client:
            pending = [asyncio.create_task(client.post(
                "/api/v1/scans", headers={**headers(alice),
                                         "Content-Type": "multipart/form-data; boundary=test"},
                content=body(),
            )) for _ in range(4)]
            try:
                await asyncio.wait_for(ready.wait(), timeout=5)
                blocked = await client.post("/api/v1/scans", headers=headers(alice), content=b"x")
                assert blocked.status_code == 429
            finally:
                release.set()
                results = await asyncio.gather(*pending)
            # Archive publication itself is intentionally serialized; a contending
            # admission may return 503 instead of claiming a scan was accepted.
            assert all(result.status_code in (202, 503) for result in results)
            accepted = await client.post("/api/v1/scans", headers=headers(alice), files={
                "apk": ("x.apk", archive_bytes(), "application/octet-stream"),
            })
            assert accepted.status_code == 202
        assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())

    asyncio.run(exercise())


def test_duplicate_authorization_and_failed_registry_are_closed(setup_api, tmp_path):
    client, alice, bob = setup_api
    duplicate = client.post("/api/v1/scans", headers=[
        ("Authorization", "Bearer " + alice), ("Authorization", "Bearer " + bob),
    ], content=b"unused")
    assert duplicate.status_code == 401
    (tmp_path / ".private/api-auth.json").write_text("invalid credential configuration")
    unavailable = upload(client, alice)
    assert unavailable.status_code == 503
    assert unavailable.json()["error"] == {"code": "service_unavailable"}
    assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())


def test_disconnected_http_upload_removes_private_staging(tmp_path):
    import asyncio

    token = provision(tmp_path, "alice")

    async def exercise():
        app = create_app(tmp_path)
        scope = {"type": "http", "asgi": {"version": "3.0"}, "method": "POST",
                 "path": "/api/v1/scans", "query_string": b"", "scheme": "http",
                 "server": ("localhost", 8000), "client": ("localhost", 1234),
                 "headers": [(b"authorization", ("Bearer " + token).encode()),
                             (b"content-type", b"multipart/form-data; boundary=test")]}
        events = iter([
            {"type": "http.request", "more_body": True,
             "body": (b'--test\r\nContent-Disposition: form-data; name="apk"; '
                      b'filename="x.apk"\r\n\r\nx')},
            {"type": "http.disconnect"},
        ])
        sent = []

        async def receive():
            return next(events)

        async def send(event):
            sent.append(event)

        await app(scope, receive, send)
        assert sent[0]["status"] == 400
        assert not list((tmp_path / ".private/androidsafe/tmp").iterdir())
        assert not list((tmp_path / ".private/scans").glob("*.json"))

    asyncio.run(exercise())
