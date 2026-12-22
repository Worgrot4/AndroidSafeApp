# T11 — First working pipeline checkpoint

Verified on November 16, 2026. Original task due date: November 3,
2026. This is a newly assembled checkpoint, not evidence of delivery on November 3.
Status: **Ready for review**; acceptance is pending.

The local pipeline parses real APKs and produces validated, versioned feature
vectors. A fresh replay of the private pilot produced 10 vectors and rejected one
malformed APK without returning a partial vector. All 300 feature values matched
the previously independently checked reference values. This checkpoint demonstrates
parsing and extraction, not a trained malware detector.

## Acceptance evidence

| T11 requirement | Evidence produced on November 16 |
| --- | --- |
| Demo APK parsing | `scripts/demo_pipeline_checkpoint.py` reran intake and APKTool/Androguard analysis on all 11 existing pilot APKs. Ten succeeded; one returned the expected `parse_failed`. |
| Real vectors | Ten schema-valid vectors, 30 values each, with the required 20 permission flags, five API/string counters, four manifest counts and one native-library flag. |
| Checked values | 300 fresh values compared with the pinned November 9 independent reference; zero mismatches. The independent disassembler cross-check itself was not rerun today. |
| Failure handling | The rejected sample has no feature vector. No successful zero vector was substituted for a parsing failure. |
| Written blockers | Listed below with their impact and exit condition. |
| Next sprint commitments | Proposed delivery outcomes and dates listed below for review. |

Successful samples comprise five weak-label benign and five weak-label malicious
APKs. The labels are historical VirusTotal-count proxies, not verified ground truth.
The eleventh source record has a weak benign label but a malformed DEX and is rejected.
All pilot APKs, raw manifests, specimen identities and detailed replay output remain
private. Dataset ZIP archives were neither opened nor copied into the project.

## Run the checkpoint demo

Use the repository root, the existing Python environment and Java. No model,
provider credential, dataset download, frontend server or API server is needed.
The private pilot must already be available locally; a public checkout intentionally
does not contain these APKs or their specimen inventory.

On macOS/Linux:

```sh
.venv/bin/python scripts/demo_pipeline_checkpoint.py
```

On Windows:

```powershell
.venv\Scripts\python.exe scripts/demo_pipeline_checkpoint.py
```

The runner verifies the pinned inventory/reference files, rechecks APK content and
source records, verifies APKTool's checksum, then reparses each sample. It uses a
new private run directory each time, preserving the original evidence. Expected
terminal summary:

```text
T11 passed=True vectors=10 rejected=1 comparisons=300 mismatches=0
```

The runner prints a private run directory. Fresh analysis reports, decoded manifests,
DEX summaries and vectors are under that directory's `.private/androidsafe/results/`.
`replay.json` records the per-sample comparison; `summary.json` contains only aggregate
results. No sample identities or raw manifests are printed in the summary.

For this verified run, inspect one real vector locally:

```sh
.venv/bin/python - <<'PY'
import json
from pathlib import Path
run = Path('.private/checkpoints/t11/20261116T230216521674Z')
report = json.loads((run / 'replay.json').read_text())
vector = next(r['vector'] for r in report['records'] if r['status'] == 'succeeded')
print('Schema:', vector['schema_version'])
for name, value in zip(vector['feature_names'], vector['values'], strict=True):
    print(f'{name}: {value}')
PY
```

Use the new printed run directory when replaying later. The command above uses a
POSIX shell; Windows users can inspect the same private JSON in their editor.
During a review, show one successful vector, the 11-sample aggregate and the rejected
sample's fixed error/no-vector state. Do not distribute the private run directory.

## Dependency checkpoint

| Dependency | Observed state | Remaining review |
| --- | --- | --- |
| T03 — environments/checks | Current macOS Python checks passed: 389 tests passed, three Windows-only tests skipped; real APKTool integration enabled. Ruff, dependency compatibility and the private-artifact index guard passed. | Today's run does not establish Windows/Linux or current hosted CI results. Existing uncommitted CI changes were tested as part of the working tree. |
| T06 — pilot/split policy | Fresh source/hash/size/archive audit verified all 11 source records, both weak-label classes and pilot policy. | Historical weak labels and unverified signing/repackaging relationships remain limitations. |
| T09 — scan contract | Version 1.0.0 contract and synthetic examples match their recorded hashes; contract tests passed within the full suite. | Contract approval is still pending; tests do not establish approval. |
| T10 — real extractor | Ten fresh vectors match all 300 independent reference values; one malformed sample rejected. | Acceptance pending. Current source differs from the older T08/T10 snapshot; this replay pins the current implementation separately. |

The feature schema is `1.0.0`, fingerprint
`592292c7a1585eca393b66e46b6c4ebd8a2a5ca9a46722865891e7adff0e396f`.
Runtime: Python 3.12.16, Java 25.0.1, APKTool 2.12.1 and Androguard 4.1.3 on macOS.

## Blockers and limits

| Item | Impact | Exit condition |
| --- | --- | --- |
| T05 restricted worker environment remains partial | Local parsing retains the account's privileges. The app is not ready to accept untrusted remote uploads. | Provision and verify filesystem/network isolation and required resource budgets before external submissions. |
| No trained inference model is shipped | Parsing/vector output works; the default scan worker cannot produce a real learned verdict. | Complete T16 feature data and T17 baselines, then package a compatible inference adapter. |
| T09 contract approval and T10/T14 acceptance pending | Local tests do not establish acceptance. | Record acceptance decisions and requested changes. |
| T12 database and T19 durable queue deferred | Local file-backed API/one-job worker do not establish production persistence/queue guarantees. | Implement migrations and durable scheduling/recovery with acceptance checks. |
| Hosted/cross-platform validation not rechecked for T11 | This checkpoint establishes local macOS behavior only. The November 13 CI audit records historical failures and a hosted billing/usage blocker. | Check current GitHub Actions access/results and run the supported OS matrix. |
| Frontend browser review pending | Frontend tests/build pass, but interactive browser acceptance is not established. | Review upload, progress, results, keyboard use and mobile layout against the API contract. |

The repository also has a later T15 corpus-preparation record. That is separate from
this small parser checkpoint and does not imply T16 extraction or T17 training is
finished. AMD/benign ZIP archives and future Drebin integration are outside this demo.

## Next sprint commitments — proposed

These are proposed technical outcomes for the next delivery window. Dependencies
may require revising the dates.

| Target | Task / outcome | Acceptance evidence |
| --- | --- | --- |
| Nov 17 | Review this checkpoint and close T09/T10 decisions. | Acceptance notes, disposition of requested changes and approved API/schema versions. |
| Nov 17 | Review T14's upload/progress/results flow in a working browser. | Recorded normal/failure flows, separated verdict/explanation states and remaining issues. |
| Nov 20 | T16: batch-extract the locked real corpus and audit extraction failures. | Versioned feature dataset, source/contract identities, actual success/failure counts and per-code failure rates; no imputed failures. |
| Nov 24 | T17: run four baseline models using the frozen split. | RF, RBF-SVM, Gaussian NB and LR validation comparison; preprocessing fitted only on training; held-out test untouched. |
| Nov 24 | Resolve the T12/T19 integration plan and T05 deployment prerequisites. | Concrete exit criteria, blockers and the next integration checkpoint. |

If T16/model work cannot meet these proposed dates, retain the demonstrated parser
milestone and record the shortfall; do not substitute synthetic accuracy results.

## Verification record

[verification/t11.json](../verification/t11.json) pins the current implementation,
private replay evidence and local checks. The demo does not modify the original
pilot, frozen corpus, dataset ZIPs or implementation workbook.
