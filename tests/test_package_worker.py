import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from package_worker import _should_archive  # noqa: E402


def test_package_worker_excludes_packaging_only_files(tmp_path: Path) -> None:
    dependency_file = tmp_path / "worker-dependencies.txt"
    for relative in (
        "module.py",
        "native.so",
        "RECORD",
        "INSTALLER",
        "REQUESTED",
        "module.pyc",
    ):
        (tmp_path / relative).touch()
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "module.py").touch()
    dist_info = tmp_path / "pkg-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "direct_url.json").touch()

    assert _should_archive(tmp_path / "module.py", dependency_file)
    assert _should_archive(tmp_path / "native.so", dependency_file)
    assert not _should_archive(dependency_file, dependency_file)
    assert not _should_archive(tmp_path / "RECORD", dependency_file)
    assert not _should_archive(tmp_path / "INSTALLER", dependency_file)
    assert not _should_archive(tmp_path / "REQUESTED", dependency_file)
    assert not _should_archive(dist_info / "direct_url.json", dependency_file)


def test_package_worker_excludes_python_cache_files(tmp_path: Path) -> None:
    dependency_file = tmp_path / "worker-dependencies.txt"

    assert not _should_archive(tmp_path / "module.pyc", dependency_file)
    assert not _should_archive(tmp_path / "__pycache__" / "module.py", dependency_file)
