# Run the v2 release directly on the host

From the repository root use Python 3.11 or 3.12, a JDK with Java 17 or newer on PATH, and Node 26. On Windows install a JDK for the host and confirm `java -version`. Create the environment with `py -m venv .venv` and activate it with `.venv\Scripts\Activate.ps1`. On Linux use `python3 -m venv .venv` and `source .venv/bin/activate`.

```text
python -m pip install -e ".[dev,api,analysis,ml]"
python -m androidsafe.tools
npm --prefix frontend ci
python scripts/verify_release.py
```

The tools command checks the pinned APKTool JAR. The verifier needs the local private research release and prints the model file and evaluation report SHA-256 digests. It reads the existing held-out results. Keep the research archives, APKs, vectors, model bundles, tokens and scans in private storage.

## Local demonstration

Use three terminals from the same workspace. Activate the environment in the two Python terminals.

1. Run `python scripts/run_local_api.py`. Copy the operator token from that terminal into the dashboard's Live API settings.
2. Run `python -m androidsafe.scan_worker --local-files --calibration-root .private/models/calibration/v2 --model logistic_regression watch`.
3. Run `npm --prefix frontend run dev`. Open the URL Vite prints. Sample mode uses synthetic results. Choose Live API for the trained worker.

Open `http://127.0.0.1:8000/health/live` and `/health/ready` on the same origin. Use `python scripts/smoke_local.py` for generated fixtures and `python scripts/smoke_research_model.py` for two private training samples. Operator output appears in the process terminals. Stop each foreground process with Ctrl+C. On restart, point both processes to the same workspace. Inspect interrupted scans before using the documented `fail-interrupted` command in the root README.

## PostgreSQL and Linux services

To rehearse migrations locally, run `python scripts/smoke_postgres.py --bin <postgres-bin-directory>`.
The Windows rehearsal used `.private/pg-rehearsal-tools/pgserver/pginstall/bin`.
The script creates a temporary password-protected loopback cluster, applies the SQL
migrations, writes a generated scan snapshot, restarts PostgreSQL, and checks the
persisted scan ID and verdict. It removes its temporary cluster after shutting down.

For the full browser rehearsal, build the frontend with `npm --prefix frontend run check`,
install Python Playwright in the rehearsal environment, and provide Chrome. Append
`--dashboard` to the PostgreSQL smoke command. It serves the built dashboard and API
on one loopback origin, uploads a generated APK while the worker is stopped, starts
the trained worker, and compares the downloaded JSON to the API and database.
A second generated submission exercises operator recovery after process termination.

On the Linux demo host, inspect the loaded unit with
`systemctl show androidsafe-worker -p User -p MemoryMax -p CPUQuotaPerSecUSec -p TasksMax -p ProtectSystem -p ProtectHome`.
The unit budgets one CPU, 1.5 GiB and 128 tasks for the whole service. The worker
needs database connectivity. These service limits alone do not prevent the parser
from reaching the network or reading the worker account's files. Before internet
intake, verify parser-specific network denial and file access boundaries using
harmless fixtures on the intended host.

Install PostgreSQL server and client using the Windows PostgreSQL installer or the Linux distribution's PostgreSQL packages. Create a dedicated database and role. With an authorized migration account and psql connection settings supplied locally, run from the repository root:

```text
psql -X -v ON_ERROR_STOP=1 -d androidsafe -f src/androidsafe/database/migrations/001_known_apk_hashes.sql
psql -X -v ON_ERROR_STOP=1 -d androidsafe -f src/androidsafe/database/migrations/002_llm_identification_apk_hashes.sql
psql -X -v ON_ERROR_STOP=1 -d androidsafe -f src/androidsafe/database/migrations/003_privacy_scans.sql
```

Supply the application role's connection string through `ANDROIDSAFE_DATABASE_URL`. Provision a token with `python -m androidsafe.api_auth --owner developer`. Start `python -m androidsafe.api` and use the worker command above with the `--local-files` option removed. Readiness now checks database connectivity. Both processes need the same private filesystem for queue and ownership records.

The independent privacy scan uses `POST /api/v1/privacy-scans` and
`GET /api/v1/privacy-scans/{scan_id}`. Run its worker with
`python -m androidsafe.privacy_worker --local-files watch` for local files or
remove `--local-files` when PostgreSQL is configured. It only decodes the APK
manifest and records requested location permissions; it does not build a feature
vector, invoke a classifier, or use ML model artifacts. It also records exact
camera and microphone permission declarations.

For Linux service paths, permissions and environment keys follow the [staging runbook](../deploy/staging/README.md). Inspect service logs with `journalctl -u androidsafe-api -u androidsafe-worker`. Stop the services with `systemctl stop androidsafe-api androidsafe-worker`. For rollback, drain active work, point the worker to a retained previously verified calibration directory and matching model, restart it, and run a generated scan through the API. Retain both bundles until verification completes.

The v2 model classified 58/58 held-out samples correctly, including 35 source-labeled malicious samples from two independent groups. Drebin's encrypted samples were excluded. CloudFront, a real staging database and a live explanation provider require separate integration checks.
