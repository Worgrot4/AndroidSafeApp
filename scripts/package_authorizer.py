from __future__ import annotations

import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deploy" / "authorizer"
OUTPUT = ROOT / "deploy" / "lambda" / "androidsafe-authorizer.zip"

with tempfile.TemporaryDirectory(prefix="androidsafe-authorizer-") as directory:
    target = Path(directory)
    command = [
        "python", "-m", "pip", "install", "--disable-pip-version-check", "--no-compile",
        "--only-binary=:all:", "--platform", "manylinux2014_x86_64", "--implementation", "cp",
        "--python-version", "3.12", "--abi", "cp312", "--target", str(target), "-r",
        str(SOURCE / "requirements.txt"),
    ]
    subprocess.run(command, check=True)
    shutil.copy2(SOURCE / "handler.py", target / "handler.py")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in target.rglob("*"):
            if path.is_file():
                archive.write(path, path.relative_to(target).as_posix())
print(f"Created {OUTPUT}")
