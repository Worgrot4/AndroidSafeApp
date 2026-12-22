# AndroidSafe finish plan

Updated: December 8, 2026

Local import checkpoint: `python -m androidsafe.research_import DIRECTORY --import-apks`
streams the four original ZIPs into a new private release, preserving one ledger row per
accepted observation and one APK per unique digest. The December 8 import accepted
1,539 AMD and 249 benign-source packages. Five AMD candidates failed the archive or
manifest-presence check. The six nested Drebin sample archives had 5,560 encrypted
entries. A read attempt confirmed a password is required. The seventh archive contains
feature vectors. Source labels still require grouped evaluation. For the detailed
private counts inspect `.private/research-import-v2/inventory.json`.

## Outcome

Ship a presentation-ready AndroidSafe MVP with a real APK upload flow, repeatable
static analysis, a versioned classifier, grounded explanation states, scan history,
and a public HTTPS entry point. The frontend should be hosted by Amazon S3 behind
CloudFront. The scanning API and workers should run in a private backend service;
CloudFront is the delivery layer, not the place to execute APKTool/Androguard.

The repository is substantially beyond a prototype. Existing work includes the 30-
feature contract and extractor, private intake/storage controls, scan API and auth,
PostgreSQL migrations/connectivity, feature-dataset tooling, four baseline model
paths, calibration/borderline routing, explanation workers, and a React dashboard.

## Initial planning baseline

This table records the starting point. The December 9 release checkpoint below supersedes its local status and lists the remaining staging work.

| Area | Current state | Finish condition |
| --- | --- | --- |
| Parser/features | 30-feature schema and a verified 10-sample parser checkpoint; T16 documents a private 10,000-APK release | Re-run against the selected final corpus and publish only aggregate metrics |
| ML | RF, RBF-SVM, Gaussian NB, and logistic-regression work exists; calibrated scoring/routing exists | Freeze one model artifact, record test metrics, artifact hash, schema fingerprint, and threshold |
| API | Local authenticated upload/status API with durable file snapshots and DB mirroring | Add production queue/lease/retry behavior, health checks, CORS, TLS, and observability |
| Database | PostgreSQL migrations and repository code are present; latest commits mirror snapshots | Run migrations against a clean instance and test restart/recovery and ownership isolation |
| Frontend | React/Vite dashboard has demo mode and local live API integration | Browser-review all core flows, remove demo-only presentation ambiguity, configure production API URL |
| Deployment | No Docker, IaC, CI/CD, or CloudFront configuration is in the repository | Add AWS deployment artifacts and execute a staging-to-production smoke test |
| Security | Private local storage and intake limits exist; T05 explicitly remains partial | Complete isolated worker acceptance checks before accepting untrusted internet uploads |
| Tests | Current environment cannot collect the full suite because optional packages such as Starlette, NumPy, psycopg, jsonschema, and Androguard are missing | Recreate the pinned environment, run backend/frontend checks, then record results |

## Dataset handling rules

Keep all four supplied ZIP archives outside Git and outside the deployed application.
Do not upload them to AWS, CloudFront, a public bucket, a public container image, or
the repository. Use hashes, counts, labels, and aggregate audit reports in Git; keep
specimen identities, APKs, manifests, raw vectors, and trained private artifacts in
access-controlled local or private research storage.

The supplied archives are large: Drebin is about 6.7 GB compressed, AMD about 3.8
GB, and the two benign archives about 1.3 GB and 2.1 GB. Inventory them without
extracting first. Then extract into a dedicated private corpus root, verify every
APK hash, reject non-APK content, deduplicate by SHA-256, and create a source ledger
with provenance, license/usage terms, label kind, family if available, and import
date. Never treat a filename or an old VirusTotal count as verified ground truth.

Use the existing group-aware 80/10/10 split policy. Split by package/signing/family
relationships where evidence exists, keep the final test set untouched, and report
class balance and extraction failures. Do not download Google Play APKs by scraping
or bypassing access controls. If more benign data is needed, use a documented,
lawful source with redistribution terms, or defer it and clearly label the result as
research-only. A large bulk import is operationally preferable to a five-person
daily-download plan, but it still needs provenance and license review.

## Fastest implementation sequence

### 1. Establish a reproducible baseline

Install the locked Python and Node dependencies in a clean environment. Run Ruff,
the backend suite, frontend typecheck/lint/test/build, and the existing verification
commands. Fix environment or packaging failures first; do not tune a model while the
baseline is unrepeatable.

### 2. Lock the research corpus

Build an inventory-only command, then an import/audit command. Select a manageable
first release from the supplied corpora rather than waiting for every possible APK.
Run feature extraction with the existing failure accounting, finalize a new private
dataset version, and save only aggregate verification plus fingerprints.

### 3. Freeze inference

Train the candidate models on the locked train split, select using validation only,
calibrate on the permitted training/validation workflow, and evaluate once on the
untouched test split. Package the selected model with the feature schema and policy
fingerprints. Add a deterministic local scan-worker smoke test that returns a real
verdict for a known fixture and a safe failure for unavailable artifacts.

### 4. Finish production backend behavior

Run PostgreSQL migrations in staging. Replace the single-worker assumption with a
durable queue/lease/retry path, or explicitly scope the presentation deployment to a
single worker with a documented capacity limit. Add `/health` and `/ready`, structured
redacted logs, request IDs, retention cleanup, rate limits, and an operator-only
admin path. Complete the isolated worker requirement before public uploads.

### 5. Finish the frontend

Make the API base URL a build-time setting, keep bearer credentials out of storage,
show queued/analyzing/completed/failed states, preserve the distinction between a
decision score and calibrated probability, and display a clear research-only notice.
Test upload, polling, explanation pending/failure, download, keyboard navigation,
mobile layout, invalid APK, oversized APK, expired scan, and API outage behavior.

### 6. Deploy in two stages

Stage: build the frontend to S3, put CloudFront in front of it, run the API privately
behind an HTTPS load balancer or API gateway, and run workers in a private subnet with
only the minimum database/object-storage permissions. Production: attach a custom
domain and WAF/rate limits, disable public bucket access, enable access/error logs,
set retention, and run end-to-end smoke tests from the deployed URL.

### 7. Presentation readiness

Prepare one clean demo APK, one malicious research sample, one benign sample, and a
scripted failure case. Demo the architecture, upload-to-verdict sequence, explanation
grounding, model/schema identity, dataset safeguards, and limitations. Never put the
research archives or raw malware artifacts in the demo bucket or browser bundle.

## Five-member parallel split

1. **Backend/queue:** API hardening, worker leases/retries, health endpoints, rate limits.
2. **Database/operations:** clean migrations, indexes, ownership checks, backup/retention,
   staging database, and deployment secrets.
3. **ML/data:** corpus ledger, deduplication, extraction release, model freeze, metrics.
4. **Frontend/UX:** production configuration, browser acceptance, accessibility, demo flow.
5. **Cloud/security:** isolated worker, S3/CloudFront, API hosting, WAF, logs, CI/CD,
   and deployment runbook.

Each owner must deliver a tested vertical slice and an acceptance note, not only code.
Integrate daily through the shared API contract and a staging environment.

## Release gates

- No private APK, dataset ZIP, raw manifest, token, model weight, or database secret is
  tracked by Git or placed in a public cloud location.
- Clean-environment backend and frontend checks pass.
- Dataset release is reproducible, deduplicated, group-separated, and aggregate-audited.
- Model artifact is hash-pinned and compatible with feature schema 1.0.0.
- Worker isolation, upload limits, ownership checks, retry behavior, and retention are
  demonstrated in staging.
- Deployed CloudFront URL completes upload, polling, verdict, explanation, and failure
  smoke tests.
- The final presentation states that this is academic research software and that a
  benign verdict does not guarantee safety.

## December 9 release checkpoint

Use the [direct-host runbook](local-release.md) for the current verifier and launch commands.

The readable import contains 1,788 unique APKs. The v2 corpus lock covers 1,655 of
them. Inspection excluded 111 at archive validation, 17 at DEX header validation,
four at manifest validation and one without a usable signing identity. The 5,560
encrypted Drebin entries are outside this release. Labels come from the source
collections. The AMD family labels come from the archive's family directories.

| Frozen partition | Source-labeled benign | Source-labeled malicious |
| --- | ---: | ---: |
| Train | 180 | 1,224 |
| Validation | 23 | 170 |
| Test | 23 | 35 |

Package, signer certificate, primary DEX, and malware family connect samples
transitively. The frozen audit found zero cross-partition grouping conflicts.
Only eight independent groups contain malware. Five belong to training.
Report sample counts alongside performance and account for shared groups when
discussing how well the results generalize.

Run `python scripts/run_research_v2.py` from the project environment to resume
the local release. It verifies sealed stages, runs extraction and training, and
uses the model selected on validation for the one-time held-out evaluation.
Private model smoke checks use training samples. The existence of a corpus lock
alone establishes neither extraction coverage nor model performance.

All 1,655 eligible samples produced complete 30-feature rows. The four baselines
trained and the calibrated v2 bundle passed verification. Validation selected
logistic regression with a malicious-class probability threshold of
0.9912220379531469. The single held-out evaluation classified 35 malicious and
23 benign samples correctly, with zero false positives and zero false negatives.
Accuracy, precision, recall, F1 and ROC AUC were each 1.0 on these 58 samples.
Only two malware-bearing groups occur in this test partition. Source labels,
dataset age, and group composition limit generalization to current apps.
Both private training-sample smoke scans completed through the local API and worker.

| Release fingerprint | SHA-256 |
| --- | --- |
| Feature dataset manifest | `10f698de49e18c376fb6e782d45548c13af4df8ee5b3ba03409a499f065d65bb` |
| Calibration report | `cd5cc6120fb3e090e3057ba28dcbeae1d93ccde82fd6055673150a19a28a9fdc` |

For a local live demonstration, start `python scripts/run_local_api.py`, then
run the worker from the same workspace and Python environment:

```powershell
python -m androidsafe.scan_worker --local-files --calibration-root .private/models/calibration/v2 --model logistic_regression watch
```

Start `npm --prefix frontend run dev`, select Live API in Settings, and enter the
session token printed locally by the API launcher. Use a generated presentation APK.

Staging templates, private service units and the runbook are under
`deploy/staging/`. Cloud deployment and an authenticated scan through CloudFront
require separate verification in the staging account.

The semester-plan PDF and diagrams are useful direction, but the repository's current
implementation and verification records are the source of truth for what is already
implemented. The plan above treats the semester dates as historical and prioritizes a
working, defensible release from the current December 8, 2026 state.
