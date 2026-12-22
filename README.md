# AndroidSafe

## Contributors:
```
Denis Musovski - dmusovsk@nyit.edu 
Eddie Ouk - eouk@nyit.edu 
Israel Velazquez - ivelazqu@nyit.edu 
Jesiah Gilbert - jgilbe04@nyit.edu
Refath Chowdhury - rchowd16@nyit.edu
```

## Faculty Advisor: 
```
Prof. Wenjia Li - wli20@nyit.edu 
```

AndroidSafe is a static-analysis pipeline for classifying Android APKs as benign or
malicious. The first implementation milestone is a reproducible development environment
and a versioned 30-feature contract shared by feature extraction and model inference.

## Local setup

For the current trained release, follow the [direct-host runbook](docs/local-release.md).

Python 3.11 or newer and Java 17 or newer are required. From PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev,api,analysis,ml]"
python -m androidsafe.tools
Copy-Item .env.example .env
```

Add the AndroZoo key to `ANDROZOO_API_KEY` in `.env`. If an LLM provider is selected
later, add its provider name and key to the two `LLM_` fields. The `.env` file is ignored
by Git.

## React frontend foundation

`frontend/` contains the React + TypeScript analyst workspace built with Vite.
Use Node.js 26 (see `frontend/.nvmrc`) and npm. From the repository root:

```powershell
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. The frontend starts with an empty scan list in local
API mode. Upload/progress/results, searchable session history and JSON result
export are implemented. Optional synthetic sample data is available in Settings.
Demo mode never reads or transmits selected APK contents. Dataset ZIP archives
are not imported by the frontend; Drebin remains a future source.

Settings select live API mode with an operator-issued bearer token,
held only in page memory. Live uploads use the T09 `POST /api/v1/scans` contract
and poll `GET /api/v1/scans/{scan_id}`. Run the Python API and worker separately
using the T13 instructions below. No trained model ships with the backend yet;
`model_unavailable` is shown as a failure without a verdict. ML results and optional
asynchronous explanations are separate, and decision scores are never percentages.

The local Vite server proxies `/api` to `http://127.0.0.1:8000`. Production hosting
must separately route `/api` to the backend. This work stays local and does not
provision hosting or analysis isolation. History is held in memory for this page
session; the current backend has no scan-list endpoint.

`npm run check` runs lint, frontend behavioral/API-client tests, strict TypeScript
checks and a production build. `npm run preview` serves the bundle on port 4173.
See [frontend development notes](frontend/README.md) for the module map,
integration details, reference sources and remaining work.

## Checks

```powershell
ruff check .
pytest
```

## Current scope

- Environment variables load from `.env` for local development.
- The versioned 30-feature schema defines the exact feature order expected by models.
- The machine-readable [feature contract](docs/feature-contract.md) defines extraction
  semantics, synthetic golden fixtures, fingerprinting, and model compatibility checks.
- Feature-vector validation catches missing, extra, or invalid values before training.
- Bounded APK intake, private content-addressed storage, retention cleanup, and
  local worker controls are available; see [the runtime guide](docs/isolation.md).
- APKTool/Androguard static parsing and the contract 1.0.0 extractor are implemented;
  see the local analysis instructions below and [worker controls](docs/isolation.md).
  The small AndroZoo parser pilot is verified; its VT-based labels remain weak proxies.
- A private 10,000-APK corpus is audited and locked into grouped train/validation/test
  partitions; see the T15 section for actual coverage and limitations.

Enable the private-artifact commit guard after installing dependencies:

```powershell
git config core.hooksPath .githooks
```

The local scan API is available under T13. The current staging deployment uses
API Gateway and Lambda for intake, private S3 and SQS for handoff, private RDS
for metadata, a VPC-attached worker Lambda for analysis, and CloudFront for the
React dashboard. See the [AWS deployment runbook](docs/aws-deployment-runbook.md).

## First working pipeline checkpoint (T11)

The [T11 handoff](docs/t11-checkpoint.md) records the November 16 replay,
review status, demo commands, blockers and proposed next-sprint commitments.
Ten real APK vectors matched all 300 pinned reference values; the malformed
pilot APK was rejected without a vector. Run the demo from the repository root:

```sh
.venv/bin/python scripts/demo_pipeline_checkpoint.py
```

The existing private pilot and pinned tools must be present. Detailed vectors and
APK artifacts stay under `.private/checkpoints/t11/`; only aggregate verification
is recorded in [verification/t11.json](verification/t11.json). This is a parser
checkpoint, not a model-quality evaluation or an on-time November 3 delivery claim.

## Private storage and worker preparation (T05)

**Status: local plus AWS staging.** Local private storage controls and worker
preparation are implemented. The staging worker runs in a VPC-attached Lambda
with a private APKTool/model layer, bounded timeout/memory, SQS retries, and
private S3 access. The local controls remain the reference for development and
research processing; see the [AWS bridge guide](docs/aws-lambda-bridge.md) and
[operations checklist](docs/aws-operations-checklist.md).

```powershell
python -m androidsafe.intake --policy analysis-policy.toml init
python -m androidsafe.intake --policy analysis-policy.toml cleanup
python -m androidsafe.intake --policy analysis-policy.toml cleanup --apply
```

Cleanup first previews eligible files; `--apply` deletes them. Only regular files
directly within the five `.private/androidsafe` storage areas are eligible after
seven days by default. Links, hardlinks, subdirectories and special files stop
preflight before deletion. The frozen `.private/corpus` datasets and installed
`.private/tools` are outside retention. Cleanup is explicit, not scheduled.

Storage uses owner-only POSIX permissions or protected Windows DACLs, serialized
operations, bounded intake and atomic publication. Intake and analysis subprocesses
receive filtered environments without inherited API keys or Python/Java option
overrides. Analyzer capture, wall deadlines, scratch monitoring and ordinary
process-tree cleanup are tested. These controls do not restrict a parser's access
to other files or the network. CPU quota and aggregate process-tree memory limits
are not enforced; per-platform limits are listed in the existing
[runtime guide](docs/isolation.md).

To finish T05, provision the selected Linux worker with an OS-enforced filesystem
and network policy, enforce the required resource budgets, and verify those
controls with denial and termination checks on that environment. Provisioning,
hosting, network access for teammates and those environment acceptance checks
remain deferred. No Docker setup is included.
The [partial T05 verification record](verification/t05.json) distinguishes local
checks from the deferred environment acceptance requirements.

## Pilot validation and split policy (T06)

```powershell
python -m androidsafe.pilot .private/pilot/inventory.json
```

The audit rehashes each APK, checks its archive in the intake subprocess, verifies
source hashes/sizes, snapshot identity, VT evidence and observation dates, and
rejects ambiguous labels, duplicate hashes and conflicting labels. It writes a
private report to `.private/pilot/t06-audit.json`; `--output` must select a private
path. Existing APKs and source records remain unchanged. Same-package records and
explicit related-app groups are linked transitively for future allocation.

The versioned [pilot/split policy](src/androidsafe/contracts/pilot-policy-1.0.0.json)
defines group-separated 80/10/10 training/validation/test targets with seed 42.
It reserves preprocessing and parameter fitting for training, tuning for validation,
and final evaluation for the untouched test set. The inspected pilot and its related
groups cannot enter that final test set. No partitions are allocated from this
small pilot: T15 audits additional relatedness and locks the expanded corpus split.

The [T06 verification record](verification/t06.json) reports actual audit results.
VT labels are historical weak proxies; original scan dates and their ages are
retained. Additional signing/repackaging relationships and malware family labels
have not been verified. This pilot supports parser validation, not model-quality
claims or an assumption that old AV observations describe current ground truth.

Local intake uses CPU/core-dump limits on POSIX and an address-space limit on
Linux. macOS skips its unsupported address-space setting; Windows uses the
parent-enforced wall deadline. These resource limits are not a security sandbox.

## Static analysis and APK parsing (T08)

Setup installs Androguard 4.1.3 and a checksum-verified APKTool 2.12.1 JAR at
`.private/tools/apktool_2.12.1.jar`. Java must be available on `PATH`.

```powershell
python -m androidsafe.analysis C:\private-input\sample.apk --policy analysis-policy.toml
```

On POSIX use the local sample path. `--apktool-jar PATH` selects another verified
JAR, and `--workspace PATH` selects a trusted private storage workspace. The
default JAR path is relative to the current directory, independently of workspace.

## Feature extraction and validation (T10)

The extractor implements the versioned 30-feature contract: 20 permission flags,
five API/string counts, four manifest counts and one native-library flag.

The worker saves decoded manifest outputs, DEX parse summaries and the validated
30-feature vector in `.private/androidsafe/results/<sha256>.analysis.json`.
Failures save a fixed error code without a partial vector. Detailed parser logs
are suppressed. The callable `analysis.extract_apk_features(storage, digest, jar)`
returns a schema-validated `ExtractedVector` or raises after saving the failure.

Parsing runs locally with the account's OS privileges. It never installs or
executes the APK. Resource enforcement and its platform limits are described in
the worker guide. Manifest evidence remains untrusted text.

Enable the generated-APK integration checks with the actual installed JAR path:

```powershell
$env:APKTOOL_JAR = (Resolve-Path .private/tools/apktool_2.12.1.jar).Path
python -m pytest
```

On POSIX: `APKTOOL_JAR="$PWD/.private/tools/apktool_2.12.1.jar" python -m pytest`.
Generated fixtures verify parser conformance, not malware detection quality.
T08/T10 acceptance also requires real pilot APKs, hashes, traceable source and
label records, documented label rules, duplicate checks and independently checked
feature values. Keep all samples and records private; no labels or pilot results
are inferred from synthetic fixtures or download access alone.

The [T08/T10 verification record](verification/t08-t10.json) records the real
parser pilot: ten successful vectors, 300 independently checked feature values
with no mismatches, and one rejected DEX with a signature mismatch. Successful
samples include five with zero recorded VT detections and five with at least ten;
these historical counts are weak labels, not verified ground truth. Private
inventory and audit hashes identify the supporting evidence. No detection-quality
or training/evaluation claim is made from this convenience pilot.

## Scan API, schema and asynchronous states (T09)

The versioned [OpenAPI 3.1.1 contract](src/androidsafe/contracts/scan-api-1.0.0.json)
and [synthetic response fixtures](tests/fixtures/scan_api/examples-1.0.0.json)
are ready for team review. This defines the interface for T12/T13/T14; it does
not implement HTTP endpoints, authentication, persistence or a worker queue.
Team agreement is still required before calling the contract approved.

| Operation | Contract |
| --- | --- |
| `POST /api/v1/scans` | One multipart `apk` file; default 100 MiB file limit. Return `202`, a queued scan snapshot and its polling URL in `Location` only after durable acceptance. |
| `GET /api/v1/scans/{scan_id}` | Return the owner's current snapshot, including classification and explanation state. Unknown, expired and other-owner IDs return the same `404` shape. |

The separate privacy API is intentionally independent of malware classification:

| Operation | Contract |
| --- | --- |
| `POST /api/v1/privacy-scans` | Admit one APK for a manifest-only privacy scan. |
| `GET /api/v1/privacy-scans/{scan_id}` | Return the owner's privacy findings without a classification, feature vector or model metadata. |

The first privacy findings report whether the manifest requests fine, coarse or
background location permission, camera permission, or microphone permission.
They describe declarations, not runtime grants, actual sensor access or use of
sensor APIs. Run
`python -m androidsafe.privacy_worker --local-files watch` to process these scans.

All operations require authenticated bearer credentials over HTTPS. Token issuance
and validation are T13 decisions; possession of a scan ID is not authorization.
Responses require `Cache-Control: no-store`. Rejected requests receive fixed
error codes; paths, credentials and raw parser/provider errors are never returned.
Each accepted request creates a new server-generated UUIDv4, even for duplicate
APK bytes. Content deduplication must not reveal another user's uploads.

Every snapshot includes `api_version`, `scan_id`, sample SHA-256/size, UTC creation
and update timestamps, scan status, nullable classification/error, and a separate
explanation object. Scan transitions are `queued → analyzing → completed/failed`;
queued scans can also fail. Scan failures have no classification. Terminal scans
do not change verdicts; a new scan is required for another model run.

A completed classification records the verdict, score value/kind, positive label,
threshold and threshold-policy version, model name/version/inference-bundle hash,
and feature-schema version/fingerprint. Larger scores indicate more malicious
evidence; a score at or above the threshold gives a malicious verdict. A
`calibrated_probability` is bounded to 0–1 and requires a calibration version.
A `decision_score` is not displayed as confidence or a percentage and carries no
calibration version. T17/T23 must supply actual model and calibration artifacts;
the examples do not establish that any model has been trained or calibrated.

Explanation states are independent:

| State | Meaning |
| --- | --- |
| `not_requested` | No job scheduled; also used before classification and when routing does not request an explanation. Text and error are null. |
| `pending` | Classification is complete and an explanation job is outstanding. Text and error are null. |
| `completed` | Explanation text is available; error is null. |
| `failed` | A fixed explanation error is available; text is null. The classification remains available. |

Explanation transitions are `not_requested → pending → completed/failed` and may
start only after a completed classification and an explicit routing decision.
Poll while the scan is queued/analyzing **or** its explanation is pending.
An explanation failure never changes scan status, verdict, score or model identity.
Retries occur within pending, with limits defined by T19/T25; terminal results
cannot be overwritten. Provider selection, grounding and routing remain T18/T24/T25.

For T12, store samples by hash and scans by UUID with an internal owner identity;
do not use the sample hash as permission to access a scan. Persist classification
and its feature/model identities together, and persist explanation state/error
separately. Store validated feature vectors under their versioned contract, not
in public API responses. T19 supplies durable scheduling and duplicate-delivery
handling. This section does not prescribe PostgreSQL tables or migrations.

The JSON schemas enforce snapshot shape and state-dependent nullability. The
future service must additionally enforce timestamp ordering, allowed transitions,
ownership, feature/model compatibility, verdict/threshold agreement and immutable
classification updates. Those cross-document rules are listed in the contract's
`x-invariants`; schema validation alone does not enforce them. The default upload
limit follows `analysis-policy.toml`; deployments must also bound multipart
overhead and must not enable untrusted analysis before T05 isolation is verified.

Run `python -m pytest tests/test_scan_api_contract.py` after installing the updated
development dependencies. The [T09 verification record](verification/t09.json)
records local contract checks; it is not evidence of implemented endpoints or
team approval. Published breaking contract changes require a new major API
version; do not silently edit the meaning of a released contract version.

## Upload, scan orchestration and status endpoints (T13)

The local API implements the T09 upload and status contract with private,
restart-persistent scan records and owner access checks. Install the updated
`.[dev,api,analysis]` extras. Create one operator-managed credential per owner:

```powershell
python -m androidsafe.api_auth --owner developer
python -m androidsafe.api --policy analysis-policy.toml
```

The first command prints a new random bearer token once. Store it privately;
only its SHA-256 digest and opaque owner ID are saved in `.private/api-auth.json`.
Running it again for the same owner rotates the token. `--revoke --owner developer`
revokes that owner's token without deleting scan history. Changes take effect on
subsequent requests without restarting the API. Missing/invalid credential
configuration fails closed; there is no anonymous mode or client-selected owner.

The server binds to `127.0.0.1:8000`. In another PowerShell terminal, set
`ANDROIDSAFE_API_TOKEN` to the printed token, then submit and poll:

```powershell
curl.exe -H "Authorization: Bearer $env:ANDROIDSAFE_API_TOKEN" -F "apk=@C:\private-input\sample.apk" http://127.0.0.1:8000/api/v1/scans
curl.exe -H "Authorization: Bearer $env:ANDROIDSAFE_API_TOKEN" http://127.0.0.1:8000/api/v1/scans/SCAN_UUID_FROM_RESPONSE
```

For frontend development without PostgreSQL, use the file-backed launcher. It
rotates and prints a local bearer token, starts the same authenticated API on
loopback, and leaves queued scans for a separately run worker:

```powershell
.venv\Scripts\python.exe scripts\run_local_api.py --policy analysis-policy.toml
```

This launcher is local development only. It does not provide worker isolation,
durable queueing, or production deployment controls.

With the trusted calibration bundle installed, run one worker in a second
terminal from the same directory. It loads the selected model once and polls
for uploads. Stop it with Ctrl+C between scans. Use the same `--workspace`
on both commands if you selected a custom workspace.

```powershell
.venv\Scripts\python.exe -m androidsafe.scan_worker --local-files --policy analysis-policy.toml --model random_forest watch
```

For an eligible explanation queued with `--explanations`, run
`python -m androidsafe.explanation_worker --local-files once`. With the
default provider configuration the worker records an unavailable explanation
and preserves the classifier verdict.

The API, scan worker, and explanation worker verify PostgreSQL connectivity at
startup using `ANDROIDSAFE_DATABASE_URL` from `.env`. Use a database role with
access to the scan tables; never put the URL in command-line arguments or logs. Scan snapshots
are mirrored to PostgreSQL when they are created or updated. If a database write
fails, the local file snapshot remains and the operation reports an error; retry
mirroring saved snapshots with `python -m androidsafe.scan_worker sync-database`.
PostgreSQL stores the latest snapshot per APK hash, while owner-scoped polling
continues to use the local file store.

Authentication happens before reading the request body. Uploads stream into
owner-only staging, with the configured APK size/deadline, a 64 KiB multipart
overhead allowance, 16 KiB part-header cap, one `apk` part and no additional
fields. Filenames do not select storage paths. Four simultaneous admissions are
allowed per API process; excess admissions return `429`. This is a concurrency
bound, not a per-owner rate or aggregate storage quota. Intake performs the
existing archive checks; rejected inputs create no scan. Malformed, oversized,
interrupted and extra-part uploads leave no staging files. Fully received invalid
archives can remain in the private quarantine under the existing retention policy.

A `202` response follows atomic, fsynced metadata publication with a new UUIDv4
and `Location`. Repeated APK bytes still create independent owner-scoped scans.
Polling checks ownership on every read and returns identical `404` bodies for
unknown, other-owner and expired scans. API responses contain fixed errors and
`Cache-Control: no-store`, with no storage paths, raw diagnostics or owner IDs.
Local scan metadata lives in `.private/scans`, independently of the artifact
lock, so status remains readable during parsing. A new API process reads the
same persisted records rather than rebuilding an in-memory job list.

Run the explicit one-job orchestrator separately:

```powershell
python -m androidsafe.scan_worker --policy analysis-policy.toml once
```

It atomically claims a queued scan as analyzing, verifies its stored input,
uses the T08/T10 parser adapter, validates classifier output and saves a terminal
result. The default command records
`model_unavailable` without starting the parsers. T25 adds an explicitly selected,
verified local T23 classifier adapter; see [borderline routing](docs/borderline-routing.md)
for model selection, opt-in explanations and worker commands. Private weights are
not shipped in Git. Tests
exercise real APKTool/Androguard against generated APKs with an explicitly
synthetic classifier fixture; this is not a malware-detection performance claim.
Parser/runtime errors persist without a partial verdict, and terminal results
cannot be overwritten. Explanation remains `not_requested` until its later tasks.

This is a single-worker local adapter, not the T12 PostgreSQL schema or T19
queue/lease/retry implementation. A worker crash can leave an analyzing record
or a metadata lock. Check that no worker/writer is running before manual recovery;
do not automatically reclaim jobs or remove locks by age. For a reviewed
interrupted scan, `python -m androidsafe.scan_worker fail-interrupted SCAN_UUID`
saves `runtime_failed`. An unexplained `.part` file or unexpected metadata file
requires operator review before further claims. Automatic restart recovery,
distributed workers and retry guarantees remain T19.

Scan records become inaccessible after the configured retention period, measured
from creation. Delete expired records explicitly; preview is the default:

```powershell
python -m androidsafe.scan_worker --policy analysis-policy.toml cleanup
python -m androidsafe.scan_worker --policy analysis-policy.toml cleanup --apply
```

Artifact cleanup remains `androidsafe.intake cleanup --apply`; neither command
removes the frozen corpus, tools or credential registry. No scheduler is installed.
The file store is an interchangeable development adapter; PostgreSQL migrations
remain T12. Local testing uses loopback HTTP. External access requires HTTPS,
operational controls and verified T05 filesystem/network isolation before this
service accepts untrusted remote submissions. Intake/parsing still retain the
account's OS privileges; this API does not complete the deferred T05 environment.
The [T13 verification record](verification/t13.json) states local acceptance results
and the remaining integration/deployment limitations.

## Corpus expansion, audit and locked splits (T15)

`androidsafe.corpus` selects and acquires a private AndroZoo corpus, audits content
identity and related apps, and freezes a versioned split. It does not extract the
30-feature dataset or train models; those remain T16/T17.

The local default is a 10,000-APK target with a 512 KiB size cap and a 512 MiB free
disk reserve. Both the bounded index prefix and preference for small APKs create
selection bias. Original VT counts and scan dates are retained as historical weak
labels. APKs with 1–9 detections, missing/future scan dates, conflicting evidence,
or failed integrity/structure checks are excluded and counted.

Family names require exact SHA-256 joins to a published annotation file with its
source URL and content hash recorded. The current source is the research authors'
[reproduction artifacts](https://github.com/Trustworthy-Software/Reproduction-of-Android-Malware-detection-approaches),
revision `9d4df09bedff63a78db2d2f48a24eeb95f45c531`, file
`dataset/revealdroid/all_labels_malware.txt`. Non-SHA-256 rows and conflicting
family annotations are excluded; unmatched samples retain an unknown family.
Published annotations are not independently verified family ground truth.

To create a **new** version directory, first place that pinned family file under
the chosen private root, then run:

```powershell
$newCorpus = ".private/corpus/androzoo-new"
python -m androidsafe.corpus --root $newCorpus select --family-labels "$newCorpus/family-labels.txt" --family-source-url https://raw.githubusercontent.com/Trustworthy-Software/Reproduction-of-Android-Malware-detection-approaches/9d4df09bedff63a78db2d2f48a24eeb95f45c531/dataset/revealdroid/all_labels_malware.txt
python -m androidsafe.corpus --root $newCorpus acquire --workers 8
python -m androidsafe.corpus --root $newCorpus freeze --version 3.0.0
python -m androidsafe.corpus --root $newCorpus verify
```

The API key is loaded from the ignored `.env`, never a command-line argument.
Downloads use at most 16 concurrent requests, bounded retries and fixed error
codes. Each APK is checked against its selected SHA-256 and size, inspected in a
local subprocess, then published. Authenticated redirects are rejected. Resuming
pins the selection hash and rechecks cached bytes. Failed downloads leave no
published partial APK. Acquisition reports and journals contain no credentials.
Known permanent structural rejections are skipped on resume. If one class exhausts
its candidates, `acquire --fill-class-shortfall` explicitly permits filling the
overall target from the other class; actual label counts remain in the audit.

Same-content duplicates are collapsed. Same package names, identical primary DEX
files and explicit related-app groups form transitive components. Each component
belongs to one partition. The allocator uses seed 42 and group-level 80/10/10
targets, reporting actual label counts and fractions rather than breaking groups
to force exact ratios. Any group linked to the inspected T06 pilot is training-only.
This is a grouped binary split, not a family-disjoint benchmark. Signing and
semantic near-duplicate checks remain limitations of this grouping version.

`manifest.json` records sample membership, relative APK paths, provenance, labels,
group IDs, policy, partitions and actual coverage. `lock.json` pins its SHA-256.
Publication is exclusive: frozen versions cannot be resumed or overwritten. A
changed corpus requires a new directory/version. `verify` checks the lock,
cross-partition relatedness and current APK bytes. `--allow-shortfall` must be
explicit when freezing below the requested sample target; the shortfall is recorded.

Corpus files live under `.private/corpus`, outside intake's seven-day retention
areas, and remain private. Do not manually edit a locked manifest or its journal.
A crash leaving `.operation.lock` requires checking that no corpus job is active
before manual recovery. A manifest without its lock is an incomplete freeze that
needs review; it is never silently overwritten. The local worker's privileges
and resource limitations remain those described in the runtime guide.

Corpus v1 contains 10,000 admitted APKs: 5,076 weak-label benign and 4,924 weak-label
malicious, with 89 distinct published family labels across 553 malicious APKs;
4,371 malicious samples have no family annotation. The grouped split contains
8,000 training, 1,000 validation and 1,000 test samples. It has no cross-partition
hash/package/primary-DEX overlap; seven pilot-related samples are training-only.
The [T15 verification record](verification/t15.json) pins the private manifest/lock
and reports the rejected attempts, source snapshot and dataset limitations. These
counts describe corpus preparation, not model accuracy or universal malware truth.

## Batch feature extraction and failure audit (T16)

The verified v1 release contains 9,957 valid rows from 10,000 locked source APKs,
with 43 audited failures (0.43%). Its resumable batch runner creates a private
versioned feature dataset from the locked T15 corpus. It preserves labels, groups and partitions and never substitutes
zero vectors for failures. See [the T16 guide](docs/feature-dataset.md) for timing,
output schema, privacy, failure accounting, resumption and release verification.

```sh
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 extract --workers 4
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 finalize
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 verify
```

The existing v1 release is frozen; use `verify` to check it. Extraction changes
require a new root and dataset version. Detailed outputs remain under
`.private/features/`. No model fitting or test-set
performance evaluation occurs in this task.

## Four baseline classifiers (T17)

The fixed RF, RBF-SVM, Gaussian NB and LR baselines were trained on 7,967 T16
training rows and compared on 993 validation rows. SVM/LR scaler pipelines were
fitted only on training rows. The held-out test features were not opened.
See [the baseline guide](docs/baselines.md) for exact recipes, validation metrics,
reproduction, dependency pins and limitations.

```sh
.venv/bin/python -m pip install -e '.[dev,api,analysis,ml]'
.venv/bin/python -m androidsafe.baselines --root .private/models/baselines/v1 verify
```

Weights, fitted scalers and validation predictions remain private. The selected
v2 calibration bundle is supplied to the staging worker through a private
Lambda layer; the research artifacts themselves are not committed or publicly
served.

## Tuning, feature importance and leakage checks (T22)

The bounded tuning runner uses group-separated training folds, training-only
preprocessing and CV F1 selection for the four baseline families. It compares all
six development validation metrics, records feature-profile ambiguity and computes
diagnostic permutation importance without opening the held-out test features.
See [the T22 guide](docs/tuning.md) for the fixed protocol, results and limitations.

```sh
.venv/bin/python -m androidsafe.tuning --root .private/models/tuning/v1 verify
.venv/bin/python -m androidsafe.tuning_refinement --root .private/models/tuning/v2 verify
```

All models and per-candidate results remain private. Calibration, decision-threshold
tuning and final test evaluation are separate tasks.

The follow-up searched 175 fixed configurations with a second training-only grouped
CV check. SVM and LR improved validation F1 with lower false-positive rates; RF and
NB retained their previous recipes. SVM recall declined slightly, so the results
include the full tradeoffs. All four selections were frozen before reading
validation features. See [the follow-up evidence](verification/t22-refinement.json).

## Calibration and borderline policies (T23)

The T23 runner fits positive-slope sigmoid calibration from grouped training
out-of-fold scores, then fixes per-model decision thresholds and explanation-only
borderline bands using validation. Test features remain reserved. These are
candidate operating policies, not deployment defaults; improved development F1
can come with more false positives. See [the calibration guide](docs/calibration.md).

```sh
.venv/bin/python -m androidsafe.calibration --root .private/models/calibration/v1 verify
```

## Grounded explanation service (T24)

The provider-pluggable explanation service uses validated numeric feature evidence
and the existing immutable classification. Providers select cited observations;
the server renders checked wording and rejects invented claims or verdict changes.
APK text is excluded from requests. No live provider is selected or invoked.
See [the T24 guide](docs/explanations.md) for the request contract, grounding limits,
failure behavior and T25 integration boundary.

## Borderline routing, timeouts and fallback (T25)

T25 atomically persists the verdict and any borderline-only explanation intent.
A separate local worker enforces attempt deadlines, bounded retries and total job
expiry. Provider failures preserve the ML classification; late results cannot
overwrite terminal explanations. The adapter supports explicit T23 model selection,
while live LLM selection remains pending. See [the T25 guide](docs/borderline-routing.md)
for commands, budget defaults, recovery and the T19 distributed-queue boundary.
