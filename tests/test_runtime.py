import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from androidsafe.config import AnalysisLimits
from androidsafe.runtime import (
    MAX_RESULT_BYTES,
    AnalysisRuntimeError,
    check_workspace,
    run_analyzer,
    stop_process_tree,
    worker_environment,
)
from androidsafe.storage import PrivateStorage, StorageError


def test_worker_environment_excludes_secrets_and_runtime_injection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in ("ANDROZOO_API_KEY", "LLM_API_KEY", "PYTHONPATH", "JAVA_TOOL_OPTIONS"):
        monkeypatch.setenv(key, "private")
    environment = worker_environment(tmp_path)
    assert all(key not in environment for key in (
        "ANDROZOO_API_KEY", "LLM_API_KEY", "PYTHONPATH", "JAVA_TOOL_OPTIONS",
    ))
    assert environment["HOME"] == environment["TMPDIR"] == str(tmp_path)


def test_scratch_limits(tmp_path: Path) -> None:
    (tmp_path / "data").write_bytes(b"12345")
    with pytest.raises(AnalysisRuntimeError, match="policy"):
        check_workspace(tmp_path, AnalysisLimits(max_extracted_bytes=4))


def test_scratch_entry_limit_counts_directories_and_files(tmp_path: Path) -> None:
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "data").write_bytes(b"x")
    with pytest.raises(AnalysisRuntimeError, match="policy"):
        check_workspace(tmp_path, AnalysisLimits(max_entries=1))


@pytest.mark.skipif(os.name != "posix", reason="POSIX FIFO creation")
def test_scratch_special_file_rejected(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "fifo")
    with pytest.raises(AnalysisRuntimeError, match="special"):
        check_workspace(tmp_path, AnalysisLimits())


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink creation")
def test_scratch_links_rejected(tmp_path: Path) -> None:
    (tmp_path / "link").symlink_to(tmp_path)
    with pytest.raises(AnalysisRuntimeError, match="link"):
        check_workspace(tmp_path, AnalysisLimits())


@pytest.mark.parametrize("mode", ["success", "oversized", "timeout", "failed", "scratch"])
def test_local_process_capture_deadline_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    storage = PrivateStorage(tmp_path)
    apk = storage.root / "incoming" / ("a" * 64 + ".apk")
    apk.write_bytes(b"synthetic")
    monkeypatch.setattr("androidsafe.runtime.verify_apktool", lambda path: path)
    original = subprocess.Popen
    launched = []
    scripts = {
        "success": "print('protocol', end='')",
        "oversized": f"import sys; sys.stdout.write('x' * {MAX_RESULT_BYTES + 2})",
        "timeout": "import time; time.sleep(30)",
        "failed": "raise SystemExit(2)",
        "scratch": "from pathlib import Path; Path('output').write_bytes(b'x'*100)",
    }

    def start(command, **kwargs):
        if command and command[0].lower() == "taskkill":
            return original(command, **kwargs)
        assert command[1:3] == ["-I", "-c"]
        assert "sys.path.insert(0, sys.argv[1])" in command[3]
        assert command[-2:] == ["apktool", "1"]
        assert kwargs["env"].get("LLM_API_KEY") is None
        process = original([sys.executable, "-I", "-c", scripts[mode]], **kwargs)
        launched.append((process, Path(kwargs["cwd"])))
        return process

    monkeypatch.setattr("androidsafe.runtime.subprocess.Popen", start)
    limits = AnalysisLimits(timeout_seconds=1, max_extracted_bytes=50)
    if mode == "success":
        assert run_analyzer(apk, Path("unused.jar"), limits) == b"protocol"
    else:
        with pytest.raises(AnalysisRuntimeError):
            run_analyzer(apk, Path("unused.jar"), limits)
    assert launched[0][0].poll() is not None
    assert not launched[0][1].exists()


def test_runtime_rejects_arbitrary_inputs(tmp_path: Path) -> None:
    source = tmp_path / "sample.apk"
    source.write_bytes(b"synthetic")
    with pytest.raises(StorageError, match="content-addressed"):
        run_analyzer(source, Path("unused.jar"))


def test_missing_tool_is_runtime_failure(tmp_path: Path) -> None:
    storage = PrivateStorage(tmp_path)
    apk = storage.root / "incoming" / ("a" * 64 + ".apk")
    apk.write_bytes(b"synthetic")
    with pytest.raises(AnalysisRuntimeError, match="APKTool"):
        run_analyzer(apk, tmp_path / "missing.jar")


def test_windows_cleanup_targets_only_worker_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    process = Mock(pid=12345)
    process.poll.return_value = None
    runner = Mock(return_value=Mock(returncode=0))
    monkeypatch.setattr("androidsafe.runtime.os.name", "nt")
    monkeypatch.setattr("androidsafe.runtime.subprocess.run", runner)
    stop_process_tree(process)
    assert runner.call_args.args[0] == ["taskkill", "/PID", "12345", "/T", "/F"]
    process.wait.assert_called_once_with(timeout=5)
