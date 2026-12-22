"""Build the AWS API Lambda zip without Docker or private project artifacts."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "androidsafe"
REQUIREMENTS = ROOT / "deploy" / "lambda" / "requirements.txt"
DEFAULT_OUTPUT = ROOT / "deploy" / "lambda" / "androidsafe-api.zip"


def _copy_package(target: Path) -> None:
    destination = target / "androidsafe"
    shutil.copytree(SOURCE, destination, dirs_exist_ok=True)
    for path in destination.rglob("__pycache__"):
        shutil.rmtree(path)
    for path in destination.rglob("*.pyc"):
        path.unlink()


def build(output: Path, requirements: Path = REQUIREMENTS, *, binary_only: bool = True) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="androidsafe-lambda-") as temporary:
        root = Path(temporary)
        command = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                   "--no-compile", "--ignore-installed"]
        if binary_only:
            command.append("--only-binary=:all:")
        command.extend([
            # Lambda's current Python 3.12 runtime is based on Amazon Linux 2023
            # Lambda's Python 3.12 AL2023 runtime uses glibc 2.34. Target the
            # broadly published manylinux_2_28 wheels; they remain compatible
            # with AL2023 and include native dependencies such as cryptography.
            "--platform", "manylinux2014_x86_64", "--implementation", "cp",
            "--python-version", "3.12", "--abi", "cp312",
            "--target", str(root), "-r", str(requirements),
        ])
        subprocess.run(
            command,
            check=True,
        )
        _copy_package(root)
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(root).as_posix())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--requirements", type=Path, default=REQUIREMENTS)
    args = parser.parse_args()
    build(args.output.resolve(), args.requirements.resolve())
    print(f"Created {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
