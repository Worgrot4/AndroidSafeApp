"""Run generated-APK HTTP, parser, worker and persistence acceptance checks.

The classifier is a synthetic contract fixture. Requires development dependencies
and the repository-pinned APKTool. No research dataset is used.
"""

import os
import subprocess
import sys
from pathlib import Path

from androidsafe.tools import verify_apktool


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    jar = verify_apktool(root / ".private/tools/apktool_2.12.1.jar")
    environment = dict(os.environ, APKTOOL_JAR=str(jar))
    print("Loopback HTTP smoke with generated APKs and a synthetic fixture classifier", flush=True)
    return subprocess.call([
        sys.executable, "-m", "pytest", "-o", "addopts=", "-q",
        "tests/test_api.py::test_http_to_real_parsers_and_persisted_terminal_snapshot",
        "tests/test_explanation_jobs.py::test_real_worker_api_polling_restart_and_owner_boundary",
        "tests/test_api.py::test_health_endpoints_keep_database_failure_out_of_liveness",
        "tests/test_api.py::test_missing_model_failure_survives_worker_and_api_restart",
        "tests/test_api.py::test_upload_rejection_has_no_scan_or_staging_residue",
        "tests/test_api.py::test_accept_poll_restart_and_no_private_metadata",
        "tests/test_inference.py::test_calibrated_adapters_bind_scores_policy_schema_before_unpickling",
    ], cwd=root, env=environment)


if __name__ == "__main__":
    raise SystemExit(main())
