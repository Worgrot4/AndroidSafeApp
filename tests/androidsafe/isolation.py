"""Fail-closed Docker runtime profile for a future trusted static analyzer."""

import os
import re
import subprocess
import uuid
from pathlib import Path

from s5.AndroidSafe.tests.androidsafe.apk_validation import valid_digest
from s5.AndroidSafe.tests.androidsafe.config import AnalysisLimits
from s5.AndroidSafe.tests.androidsafe.storage import StorageError, check_path


class IsolationError(RuntimeError):
    """The isolated runtime failed or could not be reliably stopped."""


def docker_command(
    apk: Path, image: str, *, name: str, limits: AnalysisLimits | None = None,
) -> list[str]:
    """Build a shell-free invocation of an operator-reviewed, digest-pinned image.

    The image's entrypoint must be a static analyzer, never an Android runtime.
    /artifacts is a dedicated bounded tmpfs, deliberately not a host bind mount:
    output export/sanitization is deferred until the extraction implementation.
    """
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
    if any(char in str(apk) for char in (",", '"', "\n", "\r")):
        raise StorageError("Storage path cannot be represented safely as a Docker mount")
    if not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}", image):
        raise ValueError("Analyzer image must be pinned by SHA-256 digest")
    if not re.fullmatch(r"androidsafe-[0-9a-f]{32}", name):
        raise ValueError("Invalid analysis container identifier")
    # On Linux use the storage owner, never root; Docker Desktop maps bind permissions.
    uid = os.getuid() if hasattr(os, "getuid") else 10001
    gid = os.getgid() if hasattr(os, "getgid") else 10001
    if uid == 0 or gid == 0:
        raise IsolationError("Run the analysis controller as a non-root user and group")
    return [
        "docker", "run", "--rm", "--pull=never", "--name", name,
        "--user", f"{uid}:{gid}", "--read-only", "--network", "none",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges=true",
        "--cpus", str(limits.cpu_count), "--memory", str(limits.memory_bytes),
        "--memory-swap", str(limits.memory_bytes), "--pids-limit", "64",
        "--ulimit", "nofile=256:256", "--ulimit", "core=0:0",
        "--ipc", "none", "--log-driver", "none",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={limits.max_extracted_bytes},mode=1777",
        "--tmpfs", f"/artifacts:rw,noexec,nosuid,nodev,size={limits.max_extracted_bytes},"
        f"uid={uid},gid={gid},mode=0700",
        "--mount", f"type=bind,source={apk},target=/input/sample.apk,readonly",
        "--workdir", "/tmp", image,
    ]


def run_isolated(apk: Path, image: str, limits: AnalysisLimits | None = None) -> None:
    """Run the fixed image entrypoint, suppress raw output, enforce a wall deadline.

    This is infrastructure only: no analyzer image ships with this task. No
    environment variables or credentials are forwarded to the container.
    """
    limits = limits or AnalysisLimits()
    name = f"androidsafe-{uuid.uuid4().hex}"
    command = docker_command(apk, image, name=name, limits=limits)
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=limits.timeout_seconds, check=False,
        )
        if result.returncode:
            raise IsolationError("Isolated analyzer failed; no results were accepted")
    except (subprocess.TimeoutExpired, OSError):
        raise IsolationError("Isolated analyzer timed out or Docker is unavailable") from None
    finally:
        # Killing the CLI alone does not stop a container. Remove by generated name.
        try:
            removed = subprocess.run(
                ["docker", "rm", "--force", name], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
            )
            if removed.returncode:
                # --rm may already have removed it; verify absence with daemon access.
                checked = subprocess.run(
                    ["docker", "ps", "-aq", "--filter", f"name=^/{name}$"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=15, check=False,
                )
                if checked.returncode or checked.stdout.strip():
                    raise IsolationError("Container removal could not be verified")
        except (subprocess.TimeoutExpired, OSError):
            raise IsolationError("Container removal could not be verified") from None
