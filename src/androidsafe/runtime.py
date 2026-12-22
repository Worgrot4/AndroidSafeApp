"""Local analysis subprocess with bounded capture, deadlines and process-tree cleanup."""

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict
from pathlib import Path

from androidsafe.apk_validation import valid_digest
from androidsafe.config import AnalysisLimits
from androidsafe.permissions import restrict_permissions
from androidsafe.process_limits import worker_environment
from androidsafe.storage import StorageError, check_path
from androidsafe.tools import verify_apktool

MAX_RESULT_BYTES = 8 * 1024 * 1024


class AnalysisRuntimeError(RuntimeError):
    """The local analyzer failed, exceeded its budgets, or could not be stopped."""


def check_workspace(directory: Path, limits: AnalysisLimits) -> None:
    """Monitor ordinary scratch files. This is not an OS-enforced disk quota."""
    size = count = 0
    for root, directories, filenames in os.walk(directory, followlinks=False):
        for name in (*directories, *filenames):
            try:
                info = (Path(root) / name).lstat()
            except FileNotFoundError:
                # The running parser can remove a temporary file after os.walk lists it.
                continue
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise AnalysisRuntimeError("Analyzer scratch contains a link")
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise AnalysisRuntimeError("Analyzer scratch contains a special file")
            count += 1
            size += info.st_size if stat.S_ISREG(info.st_mode) else 0
            if count > limits.max_entries or size > limits.max_extracted_bytes:
                raise AnalysisRuntimeError("Analyzer scratch exceeded policy")


def stop_process_tree(process: subprocess.Popen) -> None:
    """Stop the dedicated POSIX process group or Windows task tree."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        result = subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
        if result.returncode and process.poll() is None:
            raise AnalysisRuntimeError("Analyzer process-tree cleanup failed")
    process.wait(timeout=5)


def run_analyzer(
    apk: Path,
    apktool_jar: Path,
    limits: AnalysisLimits | None = None,
    *,
    worker_module: str = "_analysis_worker",
    use_apktool: bool = True,
    address_space_limit: bool = True,
) -> bytes:
    """Run installed parsers locally. This subprocess has the account's OS privileges."""
    limits = limits or AnalysisLimits()
    apk = Path(os.path.abspath(apk))
    check_path(apk)
    if (
        not valid_digest(apk.stem) or apk.suffix != ".apk" or not apk.is_file()
        or apk.stat().st_nlink != 1 or not 0 < apk.stat().st_size <= limits.max_apk_bytes
        or apk.parent.name != "incoming" or apk.parent.parent.name != "androidsafe"
        or apk.parent.parent.parent.name != ".private"
    ):
        raise StorageError("Runtime input must be a content-addressed incoming APK")
    if use_apktool:
        try:
            jar = verify_apktool(apktool_jar)
        except (OSError, ValueError):
            raise AnalysisRuntimeError("APKTool unavailable or checksum mismatch") from None
    else:
        # The Lambda worker has no JVM and cannot fit one within the combined
        # uncompressed deployment limit. Androguard handles binary XML itself.
        jar = Path("unused-apktool.jar")
    # This tree is separate from the flat private storage areas used by retention.
    with tempfile.TemporaryDirectory(prefix="androidsafe-analysis-") as name:
        directory = Path(name)
        restrict_permissions(directory, directory=True)
        # -I ignores Lambda's PYTHONPATH (including /var/task), so explicitly
        # add the deployed application root inside the isolated child process.
        application_root = str(Path(__file__).resolve().parent.parent)
        bootstrap = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "module=sys.argv[2]; sys.argv=[module, *sys.argv[3:]]; "
            f"from androidsafe.{worker_module} import main; raise SystemExit(main())"
        )
        command = [sys.executable, "-I", "-c", bootstrap, application_root,
                   f"androidsafe.{worker_module}", str(apk), str(jar),
                   json.dumps(asdict(limits)), "apktool" if use_apktool else "androguard",
                   "1" if address_space_limit else "0"]
        captured = []
        failures = []
        overflow = threading.Event()
        process = reader = None
        try:
            process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, cwd=directory, env=worker_environment(directory),
                start_new_session=os.name == "posix",
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )

            def read_protocol() -> None:
                try:
                    captured.append(process.stdout.read(MAX_RESULT_BYTES + 1))
                    if len(captured[0]) > MAX_RESULT_BYTES:
                        overflow.set()
                except OSError:
                    failures.append(True)

            reader = threading.Thread(target=read_protocol, daemon=True)
            reader.start()
            deadline = time.monotonic() + limits.timeout_seconds
            while process.poll() is None:
                if overflow.is_set():
                    raise AnalysisRuntimeError("Analyzer protocol exceeded its limit")
                check_workspace(directory, limits)
                if time.monotonic() >= deadline:
                    raise AnalysisRuntimeError("Analyzer timed out")
                try:
                    process.wait(timeout=min(0.1, max(0.001, deadline - time.monotonic())))
                except subprocess.TimeoutExpired:
                    continue
            check_workspace(directory, limits)
            reader.join(timeout=5)
            if reader.is_alive() or failures or not captured or len(captured[0]) > MAX_RESULT_BYTES:
                raise AnalysisRuntimeError("Analyzer protocol exceeded its limit or was unreadable")
            if process.returncode:
                raise AnalysisRuntimeError("Analyzer process failed")
            return captured[0]
        except (subprocess.TimeoutExpired, OSError):
            raise AnalysisRuntimeError("Local analyzer unavailable or cleanup failed") from None
        finally:
            if process is not None:
                try:
                    try:
                        stop_process_tree(process)
                    except (OSError, subprocess.TimeoutExpired):
                        raise AnalysisRuntimeError("Analyzer process-tree cleanup failed") from None
                finally:
                    if reader is not None:
                        reader.join(timeout=5)
                    if process.stdout is not None and (reader is None or not reader.is_alive()):
                        process.stdout.close()
