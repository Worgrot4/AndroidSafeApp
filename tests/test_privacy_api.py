import json
from pathlib import Path
from uuid import uuid4
from zipfile import ZipFile

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from starlette.testclient import TestClient

from androidsafe.api import create_app
from androidsafe.api_auth import provision
from androidsafe.privacy import SCHEMA_FINGERPRINT, SCHEMA_VERSION
from androidsafe.privacy_store import PrivacyScanStore
from androidsafe.privacy_worker import process_one
from androidsafe.storage import PrivateStorage


def archive_bytes() -> bytes:
    from io import BytesIO

    stream = BytesIO()
    with ZipFile(stream, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            b'<manifest xmlns:a="http://schemas.android.com/apk/res/android">'
            b'<uses-permission a:name="android.permission.ACCESS_FINE_LOCATION"/>'
            b"<application/></manifest>",
        )
    return stream.getvalue()


def headers(token: str) -> dict[str, str]:
    return {"Authorization": "Bearer " + token}


def privacy_result() -> dict:
    return {
        "schema": {
            "schema_version": SCHEMA_VERSION,
            "schema_fingerprint": SCHEMA_FINGERPRINT,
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
    }


def test_privacy_api_accepts_polls_and_completes_independently(tmp_path: Path) -> None:
    token = provision(tmp_path, "alice")
    app = create_app(tmp_path)
    with TestClient(app) as client:
        accepted = client.post(
            "/api/v1/privacy-scans",
            headers=headers(token),
            files={"apk": ("sample.apk", archive_bytes(), "application/octet-stream")},
        )
        assert accepted.status_code == 202
        document = accepted.json()
        assert document["status"] == "queued"
        assert document["privacy"] is None
        assert document["error"] is None
        assert accepted.headers["location"] == (
            f"/api/v1/privacy-scans/{document['scan_id']}"
        )

        result = process_one(
            PrivateStorage(tmp_path),
            PrivacyScanStore(tmp_path),
            Path("unused.jar"),
            parse=lambda *_args: {
                "status": "succeeded",
                "privacy": privacy_result(),
            },
        )
        assert result["status"] == "completed"
        assert result["privacy"] == privacy_result()
        assert "classification" not in result
        assert "vector" not in json.dumps(result)
        assert client.get(
            accepted.headers["location"], headers=headers(token)
        ).json() == result


def test_privacy_api_owner_isolation_and_invalid_id(tmp_path: Path) -> None:
    alice = provision(tmp_path, "alice")
    bob = provision(tmp_path, "bob")
    with TestClient(create_app(tmp_path)) as client:
        accepted = client.post(
            "/api/v1/privacy-scans",
            headers=headers(alice),
            files={"apk": ("sample.apk", archive_bytes(), "application/octet-stream")},
        )
        location = accepted.headers["location"]
        assert client.get(location, headers=headers(bob)).status_code == 404
        assert client.get(
            f"/api/v1/privacy-scans/{uuid4()}", headers=headers(bob)
        ).status_code == 404
        assert client.get(
            "/api/v1/privacy-scans/not-a-id", headers=headers(alice)
        ).status_code == 400


def test_privacy_contract_accepts_the_separate_result_shape() -> None:
    from androidsafe.privacy_store import CONTRACT

    document = {
        "api_version": "1.0.0",
        "scan_id": str(uuid4()),
        "sample": {"sha256": "a" * 64, "size_bytes": 1},
        "created_at": "2026-12-12T20:00:00Z",
        "updated_at": "2026-12-12T20:00:00Z",
        "status": "completed",
        "privacy": privacy_result(),
        "error": None,
    }
    validator = Draft202012Validator(
        {"$ref": "#/components/schemas/PrivacyScan", "components": CONTRACT["components"]},
        format_checker=FormatChecker(),
    )
    validator.validate(document)
    document["privacy"]["location"]["permissions"].append("android.permission.INTERNET")
    with pytest.raises(ValidationError):
        validator.validate(document)
