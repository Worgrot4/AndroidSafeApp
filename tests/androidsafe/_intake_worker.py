"""Internal subprocess entry point; emits only a fixed exit status."""

import json
import os
import sys
from pathlib import Path

from s5.AndroidSafe.tests.androidsafe.apk_validation import InvalidApk, validate_apk
from s5.AndroidSafe.tests.androidsafe.config import AnalysisLimits


def main() -> int:
    limits = AnalysisLimits(**json.loads(sys.argv[2]))
    if os.name == "posix":
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (limits.timeout_seconds, limits.timeout_seconds))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        validate_apk(Path(sys.argv[1]), limits, require_dex=sys.argv[3] == "1")
    except (InvalidApk, MemoryError):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
