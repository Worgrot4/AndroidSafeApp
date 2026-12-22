"""Package private APKTool/model runtime artifacts as a Lambda layer ZIP.

The input paths must be supplied explicitly. This script refuses archives and
dataset-like paths and writes only the selected runtime artifacts.
"""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path


def build(output: Path, apktool: Path, calibration: Path) -> None:
    apktool = apktool.resolve()
    calibration = calibration.resolve()
    if apktool.suffix.lower() != ".jar" or not apktool.is_file():
        raise ValueError("--apktool must be an existing JAR file")
    if not calibration.is_dir() or calibration.name != "v2":
        raise ValueError("--calibration must be the private v2 directory")
    if any(path.suffix.lower() in {".apk", ".zip", ".7z", ".rar"}
           for path in calibration.rglob("*")):
        raise ValueError("Calibration layer refuses APK/archive inputs")
    required = {"protocol.json", "policy.json", "report.json",
                "gaussian_nb.joblib", "logistic_regression.joblib",
                "random_forest.joblib", "rbf_svm.joblib"}
    if {path.name for path in calibration.iterdir() if path.is_file()} < required:
        raise ValueError("Calibration directory is missing required v2 files")

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.write(apktool, "apktool.jar")
        for path in sorted(calibration.iterdir()):
            if path.is_file():
                archive.write(path, f"python/calibration/v2/{path.name}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apktool", type=Path, required=True)
    parser.add_argument("--calibration", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.output.resolve(), args.apktool, args.calibration)
    print(f"Created {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
