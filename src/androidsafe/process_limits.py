"""Best-effort local process limits, with platform support stated explicitly."""

import os
import sys
from pathlib import Path

from androidsafe.config import AnalysisLimits


def worker_environment(directory: Path) -> dict[str, str]:
    """Forward OS essentials only, with the worker's home and temp in private scratch.

    This removes inherited credentials and Python/Java option injection. It does
    not prevent a process from reading credentials from the filesystem.
    """
    names = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL"}
    result = {key: value for key, value in os.environ.items() if key.upper() in names}
    result.update({"HOME": str(directory), "USERPROFILE": str(directory),
                   "TMP": str(directory), "TEMP": str(directory), "TMPDIR": str(directory)})
    return result


def apply_process_limits(limits: AnalysisLimits, *, address_space: bool = True) -> None:
    """Limit CPU/core dumps on POSIX and address space on Linux.

    macOS rejects RLIMIT_AS for this interpreter. Windows uses the parent's wall
    deadline. These controls are resource bounds, not a security sandbox.
    """
    if os.name != "posix":
        return
    import resource

    if address_space and sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
    resource.setrlimit(resource.RLIMIT_CPU, (limits.timeout_seconds, limits.timeout_seconds))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
