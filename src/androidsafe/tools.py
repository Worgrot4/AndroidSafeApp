"""Install and verify the pinned APKTool JAR in a user-selected local directory."""

import argparse
import hashlib
import os
import tempfile
from pathlib import Path
from urllib.request import urlopen

from androidsafe.permissions import restrict_permissions
from androidsafe.storage import StorageError, check_path

APKTOOL_VERSION = "2.12.1"
APKTOOL_SHA256 = "66cf4524a4a45a7f56567d08b2c9b6ec237bcdd78cee69fd4a59c8a0243aeafa"
APKTOOL_URL = (
    "https://github.com/iBotPeaches/Apktool/releases/download/"
    f"v{APKTOOL_VERSION}/apktool_{APKTOOL_VERSION}.jar"
)
MAX_JAR_BYTES = 32 * 1024 * 1024


def verify_apktool(path: Path) -> Path:
    path = Path(os.path.abspath(path))
    check_path(path)
    if not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size > MAX_JAR_BYTES:
        raise ValueError("APKTool must be a regular pinned JAR")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != APKTOOL_SHA256:
        raise ValueError("APKTool checksum mismatch")
    return path


def install_apktool(directory: Path) -> Path:
    directory = Path(os.path.abspath(directory))
    check_path(directory)
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(directory, directory=True)
    target = directory / f"apktool_{APKTOOL_VERSION}.jar"
    check_path(target)
    if target.exists():
        return verify_apktool(target)
    descriptor, filename = tempfile.mkstemp(suffix=".jar", dir=directory)
    temporary = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            restrict_permissions(temporary, directory=False)
            with urlopen(APKTOOL_URL, timeout=30) as source:
                size = 0
                while chunk := source.read(64 * 1024):
                    size += len(chunk)
                    if size > MAX_JAR_BYTES:
                        raise ValueError("APKTool download exceeded its limit")
                    destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        verify_apktool(temporary)
        os.replace(temporary, target)
        return target
    finally:
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(".private/tools"))
    args = parser.parse_args()
    try:
        install_apktool(args.directory)
        print(f"APKTool {APKTOOL_VERSION} installed and checksum verified")
    except (OSError, ValueError, StorageError):
        print("APKTool installation failed; check network, permissions and checksum")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
