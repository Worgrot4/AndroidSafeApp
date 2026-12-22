"""Internal subprocess entry point; emits only a fixed exit status."""

import json
import sys
from pathlib import Path

from androidsafe.apk_validation import InvalidApk, validate_apk
from androidsafe.config import AnalysisLimits
from androidsafe.process_limits import apply_process_limits


def main() -> int:
    limits = AnalysisLimits(**json.loads(sys.argv[2]))
    address_space_limit = len(sys.argv) < 5 or sys.argv[4] != "0"
    apply_process_limits(limits, address_space=address_space_limit)
    try:
        validate_apk(Path(sys.argv[1]), limits, require_dex=sys.argv[3] == "1")
    except InvalidApk:
        # The APK may control archive entry names in exception text. Keep
        # CloudWatch diagnostics to a fixed code, never attacker supplied text.
        print("invalid_apk", file=sys.stderr, flush=True)
        return 2
    except MemoryError:
        print("invalid_apk:memory_limit", file=sys.stderr, flush=True)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
