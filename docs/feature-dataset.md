# T16 — Versioned feature dataset

T16 converts the locked corpus into a private, schema-validated feature dataset
and accounts for every successful or failed extraction. It does not train models,
change labels or split assignments, or make detection-quality claims.

## Verified release 1.0.0

Verified locally on November 16, 2026. All 10,000 source APKs are accounted for.
The release is frozen and ready for review; no model training was performed.

| Partition | Source APKs | Valid feature rows | Excluded failures | Failure rate |
| --- | ---: | ---: | ---: | ---: |
| Train | 8,000 | 7,967 | 33 | 0.4125% |
| Validation | 1,000 | 993 | 7 | 0.7% |
| Test | 1,000 | 997 | 3 | 0.3% |
| Total | 10,000 | 9,957 | 43 | 0.43% |

There are 23 `parse_failed` cases (0.23% of inputs) and 20 `runtime_failed`
cases (0.20%). These codes do not establish that all failed APKs are malformed;
finer parser/runtime causes are unavailable in the current fixed protocol.
Failures retain their original labels and split assignments in the ledger.

The accepted dataset contains 5,069 weak-label benign and 4,888 weak-label malicious
rows. Seven of 5,076 weak-label benign inputs failed (0.138%); 36 of 4,924 weak-label
malicious inputs failed (0.731%). This differential loss is recorded rather than
corrected by replacing samples or changing the split.

All 298,710 accepted feature values validate against the 30-feature contract.
No successful row has missing or invalid feature fields. The 43 failed inputs
account for 1,290 unavailable feature values; those values were not imputed.
There are no duplicate output rows or missing source-accounting records.

The main extraction run took 4,692.99 seconds (78.22 minutes), plus 2.05 seconds
for the initial four-record smoke run. Throughput slowed in the final portion,
so the full-run time exceeded the short timing sample's linear estimate.
All 409 Python tests passed; three Windows-specific tests were skipped. Ruff,
dependency checks, release verification and independent source/CSV/failure-ledger
reconciliation passed. Current hosted CI and other operating systems were not
verified in this run.

The aggregate record is [verification/t16.json](../verification/t16.json).
The dataset itself remains private. To check the existing frozen release:

```sh
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 verify
```

## Artifacts

The local version directory is `.private/features/v1/`. It is Git-ignored and must
not be published with the application. Dataset ZIPs are not imported or packaged.

| Artifact | Purpose |
| --- | --- |
| `config.json` | Dataset/corpus/schema identities, extractor source fingerprint, tool/dependency identities and analysis limits. |
| `records/*.json` | One atomic result per source APK, for resumption and validation. Failures contain no vector. |
| `train.csv`, `validation.csv`, `test.csv` | Successful rows only, with identity, weak label, original partition/group and exactly 30 ordered integer features. |
| `failures.jsonl` | Every excluded source APK, fixed error code and field diagnostics when available. |
| `audit.json` | Success/failure counts and rates, per-partition/per-label accounting, and missing/invalid feature counts. |
| `dataset.json` | Versioned release manifest with source/config identity and artifact/record SHA-256 fingerprints. |
| `lock.json` | Final publication marker pinning `dataset.json`. No lock means extraction/export is incomplete. |
| `runs/*.json` | Extraction session timestamps, worker count, completed/resumed counts and elapsed time. |

CSV columns start with `sha256,label,label_kind,partition,group_id`, followed by the
30 names in feature contract 1.0.0. The release manifest carries the schema version
and fingerprint for all rows. Loading code must verify the lock and contract before
training. Only the 30 contract columns belong in model inputs; identifiers, labels,
partition and group metadata are not predictor features. No scalers, imputers,
feature selection or model fitting run in T16.

## Run and resume

The existing v1 release is frozen: use `verify` to check it. Extraction examples
below describe creating/resuming an unfrozen version. For a changed release, use
a new private root and explicit `--dataset-version`, preserving v1.

Use the existing Python environment and pinned Java/APKTool installation. Run from
the repository root; the locked private corpus must already be available.

```sh
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 extract --workers 4
```

On Windows, replace `.venv/bin/python` with `.venv\Scripts\python.exe`.
The runner verifies the locked manifest, APK bytes, labels/groups/partitions, tool
checksum and extraction configuration. Changed source/configuration requires a new
version directory. It does not silently mix outputs from different implementations.

Each worker processes one short-lived intake copy using the existing static parser
subprocess, timeout and scratch controls. APK code is never executed. Per-sample
result publication is atomic. A completed failure is a completed audited result;
resumption does not selectively retry failures. No vectors are fabricated or filled
with zero on extraction failure. Temporary intake and decoded files are discarded
when the task finishes; only numeric records and audit metadata persist.

The default uses four workers, with a supported range of one to eight. The runner
checks for at least 1 GiB free space while scheduling. Existing limits still apply
per parser (120-second wall deadline, bounded scratch/output). These are local
subprocess controls, not OS-enforced filesystem/network isolation or aggregate
memory quotas. Four simultaneous parsers may consume more resources than one.

`--limit N` processes at most N outstanding records for an initial smoke run. It
cannot produce a complete release unless all corpus records are accounted for.
Regular Ctrl+C waits for active tasks to exit and preserves published records.
A crash/power loss may leave `.operation.lock` or scratch/partial files. Verify no
batch process is active before manual recovery; the runner never deletes a lock by
age or silently trusts an unexplained partial file.

## Freeze and verify

After extraction finishes:

```sh
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 finalize
.venv/bin/python -m androidsafe.feature_dataset --root .private/features/v1 verify
```

Finalization requires one valid record for every original corpus member. It exports
partition CSVs and failures, computes the audit, fingerprints the artifacts and
publishes the lock last. The command then verifies the release. Frozen versions
reject extraction/finalization attempts; changed membership, code, labels or policy
require a new version directory. The original T15 corpus and split are never edited.

Verification rehashes the source corpus and exported artifacts, validates every
record/vector, checks success/failure membership and reconstructs the audit. It
checks every CSV value against its validated record and requires the original
partition, label and group. It rejects duplicate, unknown, missing or modified rows.

## Failure and field accounting

Failure rates use all attempted source APKs as the denominator; error entries also
show the fraction of failures. The audit reports totals by partition, label, and
their intersection. This makes differential extraction failures visible without
moving samples to restore the original class balance or 80/10/10 proportions.

The fixed categories include `parse_failed`, `analysis_timeout`, `scratch_limit`,
`protocol_limit`, `runtime_failed`, `invalid_result`, `missing_fields`,
`invalid_fields`, and `input_changed`. A changed input prevents release publication.
Missing/unsafe source files or infrastructure/persistence errors abort the run;
they are not silently recorded as ordinary APK parsing failures.

The existing parser suppresses detailed logs and returns a coarse `parse_failed`
for parser-side exceptions, including some internal tool failures. T16 does not
claim to distinguish invalid DEX from manifest/JVM failures when the worker provides
no such code. Runtime timeout/budget failures are separated when the controller can
identify them. Improving finer parser diagnostics is future work.

For emitted successful-shaped payloads, field diagnostics count absent and invalid
feature values before rejecting the result. Valid successful rows must have no
missing/invalid fields. Parse/runtime failures expose no trustworthy partial
vector; their 30 feature values are counted as unavailable, not as observed zeros
or individually diagnosed missing fields.

Test rows are extracted and mechanically validated under the same fixed contract.
Only aggregate completeness/failure accounting is reported. Test feature
distributions and model outcomes are not inspected or used to tune extraction,
preprocessing or classifier choices. The test split remains reserved for T30.

## Measured timing

The timing sample contained 120 training APKs: six per binary class and training
size decile, selected with deterministic seeds starting at 42. No validation/test
sample was selected to tune concurrency. All 120 succeeded in each timing run.

| Workers | Wall time | APKs/second | Linear 10,000-APK estimate |
| --- | ---: | ---: | ---: |
| 4 | 45.42 seconds | 2.64 | 63.1 minutes |
| 8 | 43.93 seconds | 2.73 | 61.0 minutes |

Four workers were selected because eight offered little throughput improvement.
These are local warm/repeated timing measurements on a corpus restricted to small
APKs, not production throughput or guarantees for large/complex packages. The full
run may differ due to parser failures, timeout tails and competing system load.
Private timing evidence is under `.private/features/timing/` and `timing8/`.
To repeat the same sampling procedure into a new private directory:

```sh
.venv/bin/python scripts/benchmark_feature_extraction.py --root .private/features/timing-new --workers 4
```

Run timing separately from other extraction jobs to avoid competing workloads.

## Verification and remaining scope

Run tests with:

```sh
APKTOOL_JAR="$PWD/.private/tools/apktool_2.12.1.jar" .venv/bin/python -m pytest
.venv/bin/python -m ruff check .
```

Tests cover resume/idempotence, incomplete and corrupt inputs, immutable releases,
CSV/record tampering, failure/no-vector invariants, missing/invalid fields and audit
rate denominators. Actual corpus counts and the final release fingerprints belong
in `verification/t16.json` after the complete release verifies.

Corpus selection bias, historical weak labels, incomplete family annotations and
relatedness limitations remain inherited from T15. Successful static extraction
does not establish installability, benign behavior, malicious behavior or model
performance. Model training is T17.
