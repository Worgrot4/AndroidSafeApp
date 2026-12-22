"""T15 structural/code-identity checks only; no feature vectors or APK execution."""

import contextlib
import hashlib
import json
import os
import re
import struct
import sys
import zlib
from pathlib import Path
from zipfile import ZipFile

from androidsafe.apk_validation import InvalidApk, validate_apk
from androidsafe.config import AnalysisLimits
from androidsafe.process_limits import apply_process_limits


def inspect(path: Path, limits: AnalysisLimits) -> dict:
    from androguard.core.axml import AXMLPrinter
    from defusedxml.ElementTree import fromstring

    validate_apk(path, limits, require_dex=True)
    with ZipFile(path) as archive:
        raw = archive.read("AndroidManifest.xml")
        if not raw.lstrip().startswith(b"<"):
            decoder = AXMLPrinter(raw)
            if not decoder.is_valid() or decoder.is_packed():
                return {"status": "rejected", "reason": "manifest_rejected"}
            raw = decoder.get_xml()
        root = fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
        package = root.get("package")
        if (root.tag != "manifest" or not package or len(package) > 255
            or any(ord(char) < 33 for char in package)
            or len(root.findall("application")) != 1):
            return {"status": "rejected", "reason": "manifest_rejected"}
        primary = None
        dex_count = 0
        for entry in archive.infolist():
            if not re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", entry.filename):
                continue
            dex = archive.read(entry)
            if (len(dex) < 112 or dex[:8] not in {b"dex\n035\0", b"dex\n037\0", b"dex\n038\0",
                                                b"dex\n039\0", b"dex\n040\0"}
                or struct.unpack_from("<I", dex, 32)[0] != len(dex)
                or struct.unpack_from("<I", dex, 36)[0] != 112
                or struct.unpack_from("<I", dex, 40)[0] != 0x12345678
                or dex[12:32] != hashlib.sha1(dex[32:]).digest()
                or struct.unpack_from("<I", dex, 8)[0] != zlib.adler32(dex[12:])):
                return {"status": "rejected", "reason": "dex_header"}
            dex_count += 1
            if entry.filename == "classes.dex":
                primary = hashlib.sha256(dex).hexdigest()
    return {"status": "verified", "package_name": package,
            "primary_dex_sha256": primary, "dex_count": dex_count}


def main() -> int:
    protocol = os.dup(sys.stdout.fileno())
    with open(os.devnull, "w") as silent:
        os.dup2(silent.fileno(), sys.stdout.fileno())
        os.dup2(silent.fileno(), sys.stderr.fileno())
        with contextlib.redirect_stdout(silent), contextlib.redirect_stderr(silent):
            try:
                from loguru import logger

                logger.disable("androguard")
                limits = AnalysisLimits(**json.loads(sys.argv[2]))
                apply_process_limits(limits)
                result = inspect(Path(sys.argv[1]), limits)
                if result["status"] == "verified" and sys.argv[3:] == ["signing"]:
                    from androguard.core.apk import APK

                    try:
                        certificates = APK(sys.argv[1], skip_analysis=True).get_certificates()
                        fingerprints = sorted({hashlib.sha256(cert.dump()).hexdigest()
                                               for cert in certificates})
                    except Exception:
                        fingerprints = []
                    if fingerprints:
                        result["signer_sha256s"] = fingerprints
                    else:
                        result = {"status": "rejected", "reason": "signing_identity_unavailable"}
            except InvalidApk:
                result = {"status": "rejected", "reason": "archive_rejected"}
            except Exception:
                result = {"status": "rejected", "reason": "manifest_rejected"}
    with os.fdopen(protocol, "w") as stream:
        json.dump(result, stream, ensure_ascii=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
