"""Patch current application modules into an existing API Lambda ZIP."""
from __future__ import annotations

import os
import tempfile
import zipfile
from pathlib import Path

REPLACEMENTS = (
    "androidsafe/database/connection.py",
    "androidsafe/database/repository.py",
    "androidsafe/scan_store.py",
    "androidsafe/aws_lambda.py",
    "androidsafe/aws_migrate.py",
    "androidsafe/database/migrations/004_scan_history.sql",
)

def main() -> None:
    import sys
    source, output = map(Path, sys.argv[1:3])
    root = Path(__file__).resolve().parents[1]
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, suffix=".zip", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        with zipfile.ZipFile(source) as archive, zipfile.ZipFile(temporary, "w") as target:
            present = set()
            for info in archive.infolist():
                present.add(info.filename)
                path = root / "src" / info.filename
                data = path.read_bytes() if info.filename in REPLACEMENTS else archive.read(info)
                target.writestr(info, data)
            for name in REPLACEMENTS:
                if name not in present:
                    path = root / "src" / name
                    if path.is_file():
                        target.writestr(name, path.read_bytes())
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)

if __name__ == "__main__":
    main()
