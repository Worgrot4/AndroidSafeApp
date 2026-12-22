"""Manifest-only privacy parser worker. Emit only the fixed result protocol."""

import contextlib
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from androidsafe.config import AnalysisLimits
from androidsafe.process_limits import apply_process_limits
from androidsafe.tools import verify_apktool

MAX_RESULT_BYTES = 2 * 1024 * 1024


def main() -> int:
    protocol = os.dup(sys.stdout.fileno())
    with open(os.devnull, "w") as silent:
        os.dup2(silent.fileno(), sys.stdout.fileno())
        os.dup2(silent.fileno(), sys.stderr.fileno())
        with contextlib.redirect_stdout(silent), contextlib.redirect_stderr(silent):
            try:
                from androidsafe.apk_validation import validate_apk
                from androidsafe.privacy import manifest_privacy

                apk, jar = Path(sys.argv[1]), verify_apktool(Path(sys.argv[2]))
                limits = AnalysisLimits(**json.loads(sys.argv[3]))
                apply_process_limits(limits, address_space=False)
                validate_apk(apk, limits)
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
                if manifest.stat().st_size > MAX_RESULT_BYTES // 2:
                    raise ValueError("manifest_output_limit")
                raw_manifest = manifest.read_bytes()
                report = manifest_privacy(raw_manifest)
                apply_process_limits(limits)
                document = {
                    "format_version": 1,
                    "status": "succeeded",
                    "sha256": hashlib.sha256(apk.read_bytes()).hexdigest(),
                    "tools": {"apktool": "2.12.1"},
                    "manifest_xml": raw_manifest.decode("utf-8"),
                    "privacy": report.to_dict(),
                }
                payload = json.dumps(document, ensure_ascii=True).encode("ascii")
                if len(payload) > MAX_RESULT_BYTES:
                    raise ValueError("result_output_limit")
            except Exception:
                payload = b'{"format_version":1,"status":"failed","error":"parse_failed"}'
    with os.fdopen(protocol, "wb") as stream:
        stream.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
