"""Run the file-backed AndroidSafe API for local frontend development.

This launcher intentionally does not bypass authentication and does not start a
worker. It is a development adapter for exercising upload and polling against the
same API contract without requiring PostgreSQL. Production deployments must use
``python -m androidsafe.api`` with PostgreSQL and isolated workers.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from androidsafe.api import create_app
from androidsafe.api_auth import provision
from androidsafe.config import load_analysis_limits


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--owner", default="developer")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    limits = load_analysis_limits(args.policy)
    token = provision(args.workspace, args.owner)
    app = create_app(args.workspace, policy=args.policy)

    print(f"AndroidSafe local API: http://127.0.0.1:{args.port}")
    print(f"Owner: {args.owner}")
    print(f"Bearer token (keep private): {token}")
    print(f"Upload limit: {limits.max_apk_bytes} bytes")
    print("The API accepts and persists scans; run a worker separately to process them.")

    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=args.port, proxy_headers=False,
                access_log=False, timeout_keep_alive=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
