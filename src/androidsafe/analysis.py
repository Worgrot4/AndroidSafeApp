"""Local static-analysis controller and private result protocol."""

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from androidsafe.apk_validation import InvalidApk, valid_digest
from androidsafe.config import load_analysis_limits
from androidsafe.feature_schema import API_COUNT_FEATURES, ExtractedVector
from androidsafe.permissions import restrict_permissions
from androidsafe.runtime import MAX_RESULT_BYTES, AnalysisRuntimeError, run_analyzer
from androidsafe.storage import PrivateStorage, StorageError, check_path

TOOLS = {"androguard": "4.1.3", "apktool": "2.12.1"}
ANDROGUARD_TOOLS = {"androguard": "4.1.3", "manifest_parser": "AXMLPrinter"}


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate protocol key")
        result[key] = value
    return result


def validate_result(payload: bytes, digest: str) -> dict:
    """Validate worker output without parsing XML or trusting artifact paths."""
    if not 0 < len(payload) <= MAX_RESULT_BYTES or not valid_digest(digest):
        raise ValueError("Invalid protocol size or digest")
    document = json.loads(payload, object_pairs_hook=_unique_object)
    if not isinstance(document, dict) or type(document.get("format_version")) is not int:
        raise ValueError("Invalid protocol envelope")
    if document["format_version"] != 1:
        raise ValueError("Unknown protocol version")
    if (
        type(document) is dict
        and document.get("format_version") == 1
        and document.get("status") == "failed"
        and document.get("error") == "parse_failed"
        and set(document) in (
            {"format_version", "status", "error"},
            {"format_version", "status", "error", "diagnostic"},
        )
    ):
        diagnostic = document.get("diagnostic")
        if diagnostic is not None and (
            type(diagnostic) is not str
            or not re.fullmatch(
                r"(?:bootstrap|apk_validation|apktool|extractor):[a-z][a-z0-9_]{1,63}",
                diagnostic,
            )
        ):
            raise ValueError("Invalid parser diagnostic")
        return {**document, "sha256": digest}
    if type(document.get("tools")) is not dict:
        raise ValueError("Invalid analysis tools")
    apktool_used = document["tools"] == TOOLS
    expected_keys = {"format_version", "status", "sha256", "tools", "vector", "manifest_xml", "dex"}
    if apktool_used:
        expected_keys.add("apktool_manifest_xml")
    if (
        set(document) != expected_keys or document["status"] != "succeeded"
        or document["sha256"] != digest
    ):
        raise ValueError("Invalid analysis envelope")
    if document["tools"] not in (TOOLS, ANDROGUARD_TOOLS):
        raise ValueError("Unexpected tool versions")
    vector = ExtractedVector.from_json(json.dumps(document["vector"]))
    manifest_fields = (
        ("manifest_xml", "apktool_manifest_xml") if apktool_used else ("manifest_xml",)
    )
    for field in manifest_fields:
        if (
            type(document[field]) is not str
            or not 0 < len(document[field]) <= MAX_RESULT_BYTES // 4
        ):
            raise ValueError("Invalid manifest output")
    dex = document["dex"]
    if type(dex) is not list or len(dex) > 10_000:
        raise ValueError("Invalid DEX summary")
    from androidsafe.extractor import DEX_NAME

    seen = set()
    totals = dict.fromkeys(API_COUNT_FEATURES[:-1], 0)
    for item in dex:
        if type(item) is not dict or set(item) != {
            "name", "sha256", "classes", "methods", "code_items", "instructions", "api_counts",
        }:
            raise ValueError("Invalid DEX summary fields")
        if (
            type(item["name"]) is not str or not DEX_NAME.fullmatch(item["name"])
            or item["name"] in seen or not valid_digest(item["sha256"])
        ):
            raise ValueError("Invalid DEX identity")
        seen.add(item["name"])
        for key in ("classes", "methods", "code_items", "instructions"):
            if type(item[key]) is not int or not 0 <= item[key] <= 2**31 - 1:
                raise ValueError("Invalid DEX count")
        counts = item["api_counts"]
        if type(counts) is not dict or set(counts) != set(totals):
            raise ValueError("Invalid API summary")
        for key, value in counts.items():
            if type(value) is not int or not 0 <= value <= item["instructions"]:
                raise ValueError("Invalid invocation count")
            totals[key] += value
    values = dict(zip(vector.feature_names, vector.values, strict=True))
    if any(values[key] != value for key, value in totals.items()):
        raise ValueError("DEX summary disagrees with vector")
    if not dex and values["obfuscated_string_count"]:
        raise ValueError("Strings require scoped DEX")
    return document


def analyze(
    storage: PrivateStorage, digest: str, apktool_jar: Path, *, use_apktool: bool = True,
) -> dict:
    """Analyze an admitted digest under the storage lock; atomically save one report."""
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
                    apk, apktool_jar, storage.limits, use_apktool=use_apktool,
                    address_space_limit=storage.address_space_limit,
                ), digest,
            )
            diagnostic = report.pop("diagnostic", None)
            if diagnostic is not None:
                import logging

                logging.getLogger("androidsafe.analysis").warning(
                    "APK analysis rejected input; safe diagnostic=%s", diagnostic,
                )
        except AnalysisRuntimeError:
            report = {"format_version": 1, "sha256": digest, "status": "failed",
                      "error": "runtime_failed"}
        except (ValueError, TypeError, KeyError, RecursionError, UnicodeError):
            report = {"format_version": 1, "sha256": digest, "status": "failed",
                      "error": "invalid_result"}
        target = storage.root / "results" / f"{digest}.analysis.json"
        check_path(target)
        if target.exists() and (not target.is_file() or target.stat().st_nlink != 1):
            raise StorageError("Unsafe result object")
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


def extract_apk_features(
    storage: PrivateStorage, digest: str, apktool_jar: Path,
) -> ExtractedVector:
    """Public extractor entrypoint; failures never return an imputed vector."""
    report = analyze(storage, digest, apktool_jar)
    if report["status"] != "succeeded":
        raise ValueError(report["error"])
    return ExtractedVector.from_json(json.dumps(report["vector"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument(
        "--apktool-jar", type=Path, default=Path(".private/tools/apktool_2.12.1.jar"),
        help="Checksum-verified APKTool 2.12.1 JAR",
    )
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--policy", type=Path)
    args = parser.parse_args()
    try:
        storage = PrivateStorage(args.workspace, load_analysis_limits(args.policy))
        sample = storage.intake(args.apk)
        report = analyze(storage, sample.sha256, args.apktool_jar)
        print(f"sha256={sample.sha256} status={report['status']}")
        return 0 if report["status"] == "succeeded" else 1
    except (InvalidApk, StorageError, ValueError, OSError):
        print("Analysis unavailable: check intake, storage, policy and local tools")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
