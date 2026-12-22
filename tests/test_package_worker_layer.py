from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from scripts.package_worker_layer import build

REQUIRED = {
    "protocol.json",
    "policy.json",
    "report.json",
    "gaussian_nb.joblib",
    "logistic_regression.joblib",
    "random_forest.joblib",
    "rbf_svm.joblib",
}


def runtime_inputs(tmp_path: Path) -> tuple[Path, Path]:
    apktool = tmp_path / "apktool.jar"
    apktool.write_bytes(b"jar")
    calibration = tmp_path / "v2"
    calibration.mkdir()
    for name in REQUIRED:
        (calibration / name).write_text("private fixture", encoding="utf-8")
    return apktool, calibration


def test_layer_contains_only_selected_runtime_files(tmp_path: Path) -> None:
    apktool, calibration = runtime_inputs(tmp_path)
    output = tmp_path / "layer.zip"

    build(output, apktool, calibration)

    with zipfile.ZipFile(output) as archive:
        assert set(archive.namelist()) == {
            "apktool.jar",
            *(f"python/calibration/v2/{name}" for name in REQUIRED),
        }


def test_layer_rejects_archive_inputs(tmp_path: Path) -> None:
    apktool, calibration = runtime_inputs(tmp_path)
    (calibration / "private.apk").write_bytes(b"must not ship")

    with pytest.raises(ValueError, match="refuses APK/archive"):
        build(tmp_path / "layer.zip", apktool, calibration)


def test_layer_requires_v2_directory_and_contract(tmp_path: Path) -> None:
    apktool, calibration = runtime_inputs(tmp_path)
    incomplete = tmp_path / "calibration"
    incomplete.mkdir()

    with pytest.raises(ValueError, match="private v2"):
        build(tmp_path / "layer.zip", apktool, incomplete)

    (calibration / "report.json").unlink()
    with pytest.raises(ValueError, match="missing required v2 files"):
        build(tmp_path / "layer.zip", apktool, calibration)
