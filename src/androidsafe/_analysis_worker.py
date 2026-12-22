"""Local parser worker. Emit only the fixed result protocol on the saved stdout."""

import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

from androidsafe.config import AnalysisLimits
from androidsafe.process_limits import apply_process_limits
from androidsafe.tools import verify_apktool

MAX_RESULT_BYTES = 8 * 1024 * 1024


def main() -> int:
    # Keep a dedicated protocol descriptor before redirecting native/Python logs.
    protocol = os.dup(sys.stdout.fileno())
    with open(os.devnull, "w") as silent:
        os.dup2(silent.fileno(), sys.stdout.fileno())
        os.dup2(silent.fileno(), sys.stderr.fileno())
        with contextlib.redirect_stdout(silent), contextlib.redirect_stderr(silent):
            stage = "bootstrap"
            try:
                from androidsafe.apk_validation import validate_apk
                from androidsafe.extractor import extract_apk

                apk, jar = Path(sys.argv[1]), Path(sys.argv[2])
                limits = AnalysisLimits(**json.loads(sys.argv[3]))
                mode = sys.argv[4] if len(sys.argv) > 4 else "apktool"
                address_space_limit = len(sys.argv) < 6 or sys.argv[5] != "0"
                if mode not in {"apktool", "androguard"}:
                    raise ValueError("analyzer_mode")
                # JVM reserves more virtual address space than its heap. Limit its
                # heap explicitly; apply Python's Linux AS cap after Java exits.
                apply_process_limits(
                    limits, address_space=address_space_limit and mode != "apktool",
                )
                if version("androguard") != "4.1.3":
                    raise ValueError("androguard_version")
                stage = "apk_validation"
                validate_apk(apk, limits)
                if mode == "apktool":
                    stage = "apktool"
                    jar = verify_apktool(jar)
                    directory = Path.cwd()
                    result = subprocess.run(
                        ["java", "-Xmx256m", "-jar", str(jar), "d", str(apk),
                         "--only-manifest", "--no-src", "--no-assets",
                         "-p", str(directory / "framework"), "-o", str(directory / "decoded")],
                        stdin=subprocess.DEVNULL, stdout=silent, stderr=silent,
                        timeout=min(60, limits.timeout_seconds), check=False,
                    )
                    if result.returncode:
                        raise ValueError("apktool_failed")
                    manifest = directory / "decoded" / "AndroidManifest.xml"
                    if manifest.stat().st_size > MAX_RESULT_BYTES // 4:
                        raise ValueError("manifest_output_limit")
                    apktool_manifest = manifest.read_bytes()
                else:
                    apktool_manifest = None
                apply_process_limits(limits, address_space=address_space_limit)
                stage = "extractor"
                analysis = extract_apk(apk, apktool_manifest)
                document = {
                    "format_version": 1, "status": "succeeded",
                    "sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
                    "tools": ({"androguard": "4.1.3", "apktool": "2.12.1"}
                              if mode == "apktool" else
                              {"androguard": "4.1.3", "manifest_parser": "AXMLPrinter"}),
                    **analysis,
                }
                payload = json.dumps(document, ensure_ascii=True).encode("ascii")
                if len(payload) > MAX_RESULT_BYTES:
                    raise ValueError("result_output_limit")
            except Exception as exc:
                # APK text, tool diagnostics and exception messages are never protocol fields.
                from androidsafe.apk_validation import InvalidApk
                from androidsafe.extractor import ExtractionError

                if isinstance(exc, ExtractionError):
                    detail = exc.args[0] if exc.args and re.fullmatch(
                        r"[a-z][a-z0-9_]{1,63}", str(exc.args[0])
                    ) else "extractor_error"
                elif isinstance(exc, InvalidApk):
                    detail = "invalid_apk"
                else:
                    detail = re.sub(r"[^a-z0-9_]+", "_", type(exc).__name__.lower())
                    message = re.sub(r"[^a-z0-9_]+", "_", str(exc).lower()).strip("_")
                    if message:
                        detail = f"{detail}_{message}"[:63]
                    if not detail or not detail[0].isalpha():
                        detail = "unexpected_error"
                diagnostic = f"{stage}:{detail}"
                payload = json.dumps({
                    "format_version": 1, "status": "failed", "error": "parse_failed",
                    "diagnostic": diagnostic,
                }).encode("ascii")
    with os.fdopen(protocol, "wb") as stream:
        stream.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
