"""Patch current AndroidSafe analysis modules into a verified Linux Lambda ZIP."""

from __future__ import annotations

import argparse
import os
import tempfile
import zipfile
from pathlib import Path

REPLACEMENTS = (
    "androidsafe/runtime.py",
    "androidsafe/_analysis_worker.py",
    "androidsafe/_intake_worker.py",
    "androidsafe/analysis.py",
    "androidsafe/extractor.py",
    "androidsafe/apk_validation.py",
    "androidsafe/storage.py",
    "androidsafe/aws_worker.py",
    "androidsafe/database/connection.py",
    "androidsafe/database/repository.py",
    "androidsafe/scan_store.py",
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    modules = {name: root / "src" / name for name in REPLACEMENTS}
    if not args.source.is_file() or args.source.resolve() == args.output.resolve():
        raise SystemExit("Source must be an existing ZIP distinct from output")
    if any(not path.is_file() for path in modules.values()):
        raise SystemExit("A replacement module is missing")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.output.parent, suffix=".zip", delete=False) as f:
        temporary = Path(f.name)
    try:
        with zipfile.ZipFile(args.source) as source:
            infos = source.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise SystemExit("Source ZIP contains duplicate paths")
            if not set(REPLACEMENTS).issubset(names):
                raise SystemExit("Source ZIP is missing an expected application module")
            if any(name.lower().endswith((".apk", ".aab")) for name in names):
                raise SystemExit("Refusing to package an APK or Android app bundle")
            with zipfile.ZipFile(temporary, "w") as target:
                for info in infos:
                    replacement = modules.get(info.filename)
                    data = replacement.read_bytes() if replacement else source.read(info)
                    target.writestr(info, data)
        with zipfile.ZipFile(temporary) as check:
            if check.testzip() is not None:
                raise SystemExit("Patched Lambda ZIP failed CRC verification")
            for name, path in modules.items():
                if check.read(name) != path.read_bytes():
                    raise SystemExit(f"Patched module verification failed: {name}")
        os.replace(temporary, args.output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Verified patched Lambda ZIP: {args.output} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
