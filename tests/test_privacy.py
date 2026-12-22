import hashlib
import json
from pathlib import Path
from unittest.mock import Mock

from androidsafe.privacy import (
    CAMERA_PERMISSIONS,
    LOCATION_PERMISSIONS,
    MICROPHONE_PERMISSIONS,
    SCHEMA_FINGERPRINT,
    SCHEMA_VERSION,
    manifest_privacy,
)
from androidsafe.privacy_analysis import analyze_privacy, validate_result
from androidsafe.storage import PrivateStorage


def test_manifest_privacy_detects_exact_sensitive_permissions() -> None:
    xml = b"""<manifest xmlns:a="http://schemas.android.com/apk/res/android">
    <uses-permission a:name="android.permission.ACCESS_FINE_LOCATION"/>
    <uses-permission-sdk-23 a:name="android.permission.ACCESS_BACKGROUND_LOCATION"/>
    <uses-permission a:name="android.permission.CAMERA"/>
    <uses-permission-sdk-23 a:name="android.permission.RECORD_AUDIO"/>
    <uses-permission a:name="android.permission.ACCESS_NETWORK_STATE"/>
    <permission a:name="android.permission.ACCESS_COARSE_LOCATION"/>
    <application/>
    </manifest>"""

    report = manifest_privacy(xml)

    assert report.location_requested
    assert report.location_permissions == (
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    )
    assert report.camera_requested
    assert report.camera_permissions == ("android.permission.CAMERA",)
    assert report.microphone_requested
    assert report.microphone_permissions == ("android.permission.RECORD_AUDIO",)


def test_manifest_privacy_rejects_lookalikes_and_reports_absence() -> None:
    xml = b"""<manifest xmlns:a="http://schemas.android.com/apk/res/android">
    <uses-permission a:name="android.permission.ACCESS_FINE_LOCATION_EXTRA_COMMANDS"/>
    <application/>
    </manifest>"""

    report = manifest_privacy(xml)

    assert not report.location_requested
    assert report.location_permissions == ()
    assert not report.camera_requested
    assert report.camera_permissions == ()
    assert not report.microphone_requested
    assert report.microphone_permissions == ()


def test_privacy_protocol_has_no_feature_vector(tmp_path: Path, monkeypatch) -> None:
    raw = b"synthetic"
    digest = hashlib.sha256(raw).hexdigest()
    storage = PrivateStorage(tmp_path)
    (storage.root / "incoming" / f"{digest}.apk").write_bytes(raw)
    xml = b"""<manifest xmlns:a="http://schemas.android.com/apk/res/android">
    <uses-permission a:name="android.permission.ACCESS_COARSE_LOCATION"/>
    <application/>
    </manifest>"""
    report = manifest_privacy(xml).to_dict()
    success = {
        "format_version": 1,
        "status": "succeeded",
        "sha256": digest,
        "tools": {"apktool": "2.12.1"},
        "manifest_xml": xml.decode(),
        "privacy": report,
    }
    monkeypatch.setattr(
        "androidsafe.privacy_analysis.run_analyzer",
        Mock(return_value=json.dumps(success).encode()),
    )

    result = analyze_privacy(storage, digest, Path("apktool.jar"))

    assert validate_result(json.dumps(success).encode(), digest) == success
    assert result["privacy"]["location"]["permissions"] == [
        "android.permission.ACCESS_COARSE_LOCATION"
    ]
    assert result["privacy"]["camera"] == {"requested": False, "permissions": []}
    assert result["privacy"]["microphone"] == {"requested": False, "permissions": []}
    assert "vector" not in result
    assert report["schema"] == {
        "schema_version": SCHEMA_VERSION,
        "schema_fingerprint": SCHEMA_FINGERPRINT,
    }
    assert set(LOCATION_PERMISSIONS) == {
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    }
    assert CAMERA_PERMISSIONS == ("android.permission.CAMERA",)
    assert MICROPHONE_PERMISSIONS == ("android.permission.RECORD_AUDIO",)
