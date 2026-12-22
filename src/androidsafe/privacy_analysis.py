"""Isolated manifest-only privacy analysis."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from androidsafe.apk_validation import InvalidApk, valid_digest
from androidsafe.config import load_analysis_limits
from androidsafe.permissions import restrict_permissions
from androidsafe.privacy import SCHEMA_FINGERPRINT, SCHEMA_VERSION, manifest_privacy
from androidsafe.runtime import MAX_RESULT_BYTES, AnalysisRuntimeError, run_analyzer
from androidsafe.storage import PrivateStorage, StorageError, check_path


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate protocol key")
        result[key] = value
    return result


def validate_result(payload: bytes, digest: str) -> dict:
    if not 0 < len(payload) <= MAX_RESULT_BYTES or not valid_digest(digest):
        raise ValueError("Invalid protocol size or digest")
    document = json.loads(payload, object_pairs_hook=_unique_object)
    if not isinstance(document, dict) or type(document.get("format_version")) is not int:
        raise ValueError("Invalid protocol envelope")
    if document["format_version"] != 1:
        raise ValueError("Unknown protocol version")
    if document == {"format_version": 1, "status": "failed", "error": "parse_failed"}:
        return {**document, "sha256": digest}
    if set(document) != {
        "format_version", "status", "sha256", "tools", "manifest_xml", "privacy",
    } or document["status"] != "succeeded" or document["sha256"] != digest:
        raise ValueError("Invalid privacy protocol envelope")
    if document["tools"] != {"apktool": "2.12.1"}:
        raise ValueError("Unexpected tool versions")
    if type(document["manifest_xml"]) is not str or not document["manifest_xml"]:
        raise ValueError("Invalid manifest output")
    privacy = document["privacy"]
    if (
        type(privacy) is not dict
        or set(privacy) != {"schema", "location", "camera", "microphone"}
        or privacy["schema"] != {
            "schema_version": SCHEMA_VERSION,
            "schema_fingerprint": SCHEMA_FINGERPRINT,
        }
    ):
        raise ValueError("Invalid privacy schema")
    for name in ("location", "camera", "microphone"):
        finding = privacy[name]
        if (
            type(finding) is not dict
            or set(finding) != {"requested", "permissions"}
            or type(finding["requested"]) is not bool
            or type(finding["permissions"]) is not list
            or any(type(permission) is not str for permission in finding["permissions"])
        ):
            raise ValueError(f"Invalid {name} finding")
    expected = manifest_privacy(document["manifest_xml"].encode("utf-8")).to_dict()
    if privacy != expected:
        raise ValueError("Privacy finding disagrees with manifest")
    return document


def analyze_privacy(storage: PrivateStorage, digest: str, apktool_jar: Path) -> dict:
    """Analyze one admitted APK without constructing an ML feature vector."""
    if not valid_digest(digest):
        raise ValueError("Invalid sample digest")
    with storage.locked():
        apk = storage.root / "incoming" / f"{digest}.apk"
        check_path(apk)
        with apk.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise StorageError("Stored APK digest mismatch")
        try:
            report = validate_result(
                run_analyzer(
                    apk, apktool_jar, storage.limits, worker_module="_privacy_worker"
                ),
                digest,
            )
        except AnalysisRuntimeError:
            report = {
                "format_version": 1,
                "sha256": digest,
                "status": "failed",
                "error": "runtime_failed",
            }
        except (ValueError, TypeError, KeyError, RecursionError, UnicodeError):
            report = {
                "format_version": 1,
                "sha256": digest,
                "status": "failed",
                "error": "invalid_result",
            }
        target = storage.root / "results" / f"{digest}.privacy.json"
        check_path(target)
        if target.exists() and (not target.is_file() or target.stat().st_nlink != 1):
            raise StorageError("Unsafe privacy result object")
        descriptor, filename = tempfile.mkstemp(suffix=".part", dir=storage.root / "tmp")
        temporary = Path(filename)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                restrict_permissions(temporary, directory=False)
                json.dump(report, stream, ensure_ascii=True, allow_nan=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
        return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument(
        "--apktool-jar", type=Path, default=Path(".private/tools/apktool_2.12.1.jar")
    )
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--policy", type=Path)
    args = parser.parse_args()
    try:
        storage = PrivateStorage(args.workspace, load_analysis_limits(args.policy))
        sample = storage.intake(args.apk)
        report = analyze_privacy(storage, sample.sha256, args.apktool_jar)
        print(f"sha256={sample.sha256} status={report['status']}")
        return 0 if report["status"] == "succeeded" else 1
    except (InvalidApk, StorageError, ValueError, OSError):
        print("Privacy analysis unavailable; check intake, storage, policy and local tools")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
