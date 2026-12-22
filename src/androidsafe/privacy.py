"""Manifest-only privacy findings."""

import hashlib
import json
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = "1.1.0"
LOCATION_PERMISSIONS = (
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
)
CAMERA_PERMISSIONS = ("android.permission.CAMERA",)
MICROPHONE_PERMISSIONS = ("android.permission.RECORD_AUDIO",)
_SCHEMA_DOCUMENT = {
    "schema_version": SCHEMA_VERSION,
    "location_permissions": LOCATION_PERMISSIONS,
    "camera_permissions": CAMERA_PERMISSIONS,
    "microphone_permissions": MICROPHONE_PERMISSIONS,
}
SCHEMA_FINGERPRINT = hashlib.sha256(
    json.dumps(
        _SCHEMA_DOCUMENT, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")
).hexdigest()
ANDROID_NAME = "{http://schemas.android.com/apk/res/android}name"


@dataclass(frozen=True)
class PrivacyReport:
    location_requested: bool
    location_permissions: tuple[str, ...]
    camera_requested: bool
    camera_permissions: tuple[str, ...]
    microphone_requested: bool
    microphone_permissions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": {
                "schema_version": SCHEMA_VERSION,
                "schema_fingerprint": SCHEMA_FINGERPRINT,
            },
            "location": {
                "requested": self.location_requested,
                "permissions": list(self.location_permissions),
            },
            "camera": {
                "requested": self.camera_requested,
                "permissions": list(self.camera_permissions),
            },
            "microphone": {
                "requested": self.microphone_requested,
                "permissions": list(self.microphone_permissions),
            },
        }


def manifest_privacy(xml: bytes) -> PrivacyReport:
    """Inspect exact requested location, camera and microphone permissions."""
    from defusedxml.ElementTree import fromstring

    root = fromstring(xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    applications = root.findall("application")
    if root.tag != "manifest" or len(applications) != 1:
        raise ValueError("manifest_structure")
    requested = {
        child.get(ANDROID_NAME)
        for child in root
        if child.tag in {"uses-permission", "uses-permission-sdk-23"}
    }
    location_permissions = tuple(
        permission for permission in LOCATION_PERMISSIONS if permission in requested
    )
    camera_permissions = tuple(
        permission for permission in CAMERA_PERMISSIONS if permission in requested
    )
    microphone_permissions = tuple(
        permission for permission in MICROPHONE_PERMISSIONS if permission in requested
    )
    return PrivacyReport(
        bool(location_permissions),
        location_permissions,
        bool(camera_permissions),
        camera_permissions,
        bool(microphone_permissions),
        microphone_permissions,
    )
