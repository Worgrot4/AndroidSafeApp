# T22 — Model tuning, feature importance and leakage checks

T22 runs a fixed, bounded search for all four T17 model families, compares six
metrics on validation, computes diagnostic permutation importance, and audits
recorded identities, preprocessing and feature-profile collisions. The T16 dataset,
T17 artifacts and held-out test features remain unchanged.

The initial sections describe the first run (protocol 1.0.0). The
[follow-up protocol](#bounded-follow-up-search-protocol-200) and
[verified follow-up results](#verified-follow-up-results) document the subsequent
bounded search. Both private runs are preserved.

## Evaluation protocol

- Inputs: 7,967 training rows and 993 validation rows from sealed feature release
  1.0.0, using the original binary weak labels and 30-feature contract.
- Parameter selection: five `StratifiedGroupKFold` folds inside training, shuffled
  with seed 42 and grouped by the original corpus `group_id`.
- Objective: maximum mean fold-holdout F1. Exact ties use higher mean ROC-AUC,
  lower mean false-positive rate, then earlier candidate index.
- Every search includes its T17 baseline as candidate zero. Folds and candidate
  lists are recorded before fitting and remain fixed throughout the run.
- Each candidate/fold receives an independent estimator and preprocessing clone.
  Scalers, class-frequency weights and NB priors are learned from fold-training
  rows only. Selected estimators are refitted on the full training partition only.
- The 993-row validation set is used for the post-selection comparison and fixed
  importance diagnostics, not CV fitting or candidate selection. It is a
  development set already used in T17, not an unbiased final performance estimate.
- The test CSV and individual feature-record files are blocked by an actual-run
  file-open guard. Workers receive training arrays and fold indices in memory;
  they do not load dataset partitions. Test metadata is used only for identity
  separation checks; no test feature or model-outcome inspection occurs.
- Prediction thresholds use unmodified `estimator.predict`. Calibration and
  threshold tuning remain T23; no deployment model is selected here.

This interprets "validation-only tuning" as selecting parameters on training-fold
holdouts and reporting the development validation comparison, with no final-test
involvement. It avoids repeatedly choosing parameters against the same 993 rows.

## Bounded search

| Family | Candidates, including baseline | Main dimensions |
| --- | ---: | --- |
| Random Forest | 17 | 200/400/600 trees; depth; minimum leaf/split sizes; feature sampling; class weights; bootstrap fraction. |
| RBF-SVM | 24 | C from 0.01 to 1,000; gamma from 0.001 to 0.3 or `scale`; optional balanced class weights. |
| Gaussian NB | 20 | `var_smoothing` from 1e-12 to 1e-3; original features or training-fitted StandardScaler. |
| Logistic Regression | 12 | C from 0.001 to 100; optional balanced class weights; existing scaled L2/lbfgs pipeline. |

The RF/SVM candidates are sampled deterministically with seed 42. The NB/LR
finite spaces are enumerated. There are 73 candidates and 365 planned fold fits,
followed by four full-training refits. A candidate that fails convergence or output
validation is recorded and excluded; the search is not expanded in response to
validation results.

Candidate fits use two isolated `loky` worker processes, each with one numerical
thread. RF itself uses one worker. Process isolation avoids cross-thread warning
capture interference; a regression test checks that one fit's convergence warning
does not contaminate another. Each fitted scaler's sample count, mean and variance
are compared with that fold's training matrix. Native SVM fit status and
convergence warnings are checked before accepting a result.

No feature columns are dropped, no new features are extracted, and no label,
grouping or partition is changed. Allowing NB scaling is a fitted preprocessing
choice inside CV, not a change to the extraction contract.

## Leakage and ambiguity audit

The frozen source metadata is checked for cross-partition overlap in:

- Whole-APK SHA-256.
- Original related-app group ID.
- Package name.
- Primary DEX SHA-256.
- Supplied explicit related-group identity, where present.

All recorded overlaps are zero. CV additionally requires group-disjoint fold
training/holdout membership, both labels in each fold, and exactly one fold-holdout
assignment for every training row. Only the 30 contract values enter predictors;
labels, identifiers, groups, package names and source metadata do not.

Training has 4,471 distinct feature profiles across 7,967 rows, with 39 profiles
containing conflicting weak labels. Validation has 243 profiles in common with
training, covering 487 validation rows; 506 validation rows have novel profiles.
Thirty-one shared profiles have conflicting weak labels across the two partitions.

These are exact feature-profile collisions, not evidence that the APK files or
recorded related groups overlap. The coarse 30-feature representation can map
different apps to identical values, and historical proxy labels can disagree.
The report therefore includes separate descriptive metrics for novel-profile and
training-seen-profile validation rows. Those subgroup metrics do not select models
or trigger further searches.

No training feature was constant, and no pair met the diagnostic absolute Pearson
correlation cutoff of 0.95. That cutoff does not establish feature independence.
Recorded identity checks do not cover every signing, repackaging or semantic
near-duplicate relationship, and the split is not family-disjoint or temporal.

## Feature importance

Each selected model receives validation-set permutation importance using F1,
10 repeats per feature and seed 42. Each feature is shuffled while the fitted
model and all other columns remain fixed. The private report contains the mean
F1 decrease, repeat standard deviation and all 10 repeat values for every feature.

Importance is a model-specific, marginal diagnostic, not a causal claim or a measure
of whether a permission is safe. Correlated signals may share or mask importance;
negative or near-zero values are allowed. Repeat standard deviations are not
confidence intervals. Importance results do not remove features, alter the
contract, or feed another round of parameter search.

## Local artifacts and verification

The current run is under `.private/models/tuning/v1/` and stays Git-ignored.
No raw data, sample identities, model weights or private CV membership are published.

| File | Purpose |
| --- | --- |
| `protocol.json` | Fixed search lists, folds/digests, selection rule, dataset/baseline/source identities and dependencies. |
| `candidates/*.json` | Atomic, checksummed candidate results, all six metrics per fold and preprocessing/convergence audit. |
| `leakage.json` | Recorded-identity overlap, feature-profile ambiguity and training-only correlation diagnostics. |
| `*-comparison.json` | Selected candidate, CV results, all six validation metrics, baseline deltas and profile subgroup results. |
| `*-importance.json` | Validation permutation importance for all 30 features. |
| `*.joblib` | Selected estimators, including fitted preprocessing where used; all reloaded and prediction/score checked. |
| `report.json`, `lock.json` | Aggregate results, artifact fingerprints and final completion marker. |
| `read-guard.json` | Additional actual-run input-file access evidence. |

The incomplete threaded development attempt is retained separately under
`interrupted-threaded-prototype/`. It has no completed-run lock, supplied no cached
candidates to the isolated-process run, and is not the verified result.

Run verification without fitting or deserializing model pickle contents:

```sh
.venv/bin/python -m androidsafe.tuning --root .private/models/tuning/v1 verify
```

To reproduce with a new private output directory:

```sh
.venv/bin/python -m androidsafe.tuning --root .private/models/tuning/reproduction-1 --workers 2 run
```

An interrupted unfrozen run can resume with the exact same command and protocol.
Changed source, data, dependencies, candidate lists or worker configuration require
a new directory. Cached candidate checksums and parameter identities must match.
A completed run is immutable; `.operation.lock` is never reclaimed by age. Verify
that no job is active before manual recovery after an abnormal crash.

The runner reloads only models it has just generated locally, then compares their
validation predictions and scores. Joblib files require a trusted producer. Hashes
detect changed bytes, not the authenticity of an untrusted publisher.

## Checks and limitations

Tests cover grouped fold separation/coverage, deterministic baseline-inclusive
searches, independent scalers, CV-only selection/tie rules, collisions versus real
identity leakage, fold-training preprocessing, checksummed cache resumption,
reserved-test exclusion, process-isolated warning capture and sealed artifacts.
A full-suite check also exposed a pre-existing duplicate-upload fixture that created
two timestamp-dependent ZIPs; the test now submits the same bytes twice without
changing API behavior.

All six reported metrics are development validation metrics against weak labels.
Small-APK selection bias, incomplete family labels and T16 extraction exclusions
remain. An improvement in validation does not establish a better final-test result
or deployment safety. The API inference adapter, calibration, operational isolation
and final held-out evaluation remain separate tasks.

Primary references:

- [Grouped cross-validation](https://scikit-learn.org/stable/modules/cross_validation.html)
- [Randomized parameter search](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.RandomizedSearchCV.html)
- [Pipeline and leakage guidance](https://scikit-learn.org/stable/common_pitfalls.html)
- [Permutation importance](https://scikit-learn.org/stable/modules/permutation_importance.html)

## Verified local results

The isolated-process run completed all 73 candidates / 365 fold fits without a failed candidate in 308.4 seconds (about 5.1 minutes), including refits, diagnostics and model replay. All four saved models reproduced their validation predictions and ranking scores.

Percentages below use the same 993 development validation rows. Higher is better except false-positive rate.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | False-positive rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest | 93.76% | 94.17% | 93.00% | 93.58% | 97.33% | 5.52% |
| RBF-SVM | 91.04% | 89.15% | 93.00% | 91.04% | 95.71% | 10.85% |
| Gaussian NB | 71.60% | 84.93% | 51.03% | 63.75% | 85.60% | 8.68% |
| Logistic Regression | 85.30% | 86.96% | 82.30% | 84.57% | 94.03% | 11.83% |

| Model | T17 F1 | T22 F1 | Change (percentage points) | Selected settings |
| --- | ---: | ---: | ---: | --- |
| Random Forest | 93.58% | 93.58% | +0.00 | Original 200-tree baseline retained |
| RBF-SVM | 90.78% | 91.04% | +0.26 | C=10, gamma=0.1, balanced weights; StandardScaler |
| Gaussian NB | 62.39% | 63.75% | +1.37 | var_smoothing=1e-7; no scaling |
| Logistic Regression | 84.66% | 84.57% | -0.09 | C=10, original class weights; StandardScaler |

SVM gained recall but its false-positive rate rose from 8.09% to 10.85%; accuracy stayed at 91.04%. NB also traded more false positives for recall. LR improved its training-CV objective slightly but lost one correct validation prediction. These outcomes are retained without validation-driven reselection. RF had the highest validation F1 and retained its original settings; this is not a deployment selection.

| Model | Novel-profile F1 (506 rows) | Seen-profile F1 (487 rows) |
| --- | ---: | ---: |
| Random Forest | 92.18% | 95.07% |
| RBF-SVM | 87.24% | 95.30% |
| Gaussian NB | 73.17% | 50.76% |
| Logistic Regression | 88.14% | 80.00% |

The subgroups differ in composition and are descriptive, not a new independent evaluation.

Top three features by mean validation F1 decrease:

- Random Forest: `permission_read_phone_state` (0.2273 ± 0.0133), `permission_send_sms` (0.0807 ± 0.0049), `permission_write_external_storage` (0.0523 ± 0.0054).
- RBF-SVM: `permission_read_phone_state` (0.1700 ± 0.0093), `permission_access_network_state` (0.0853 ± 0.0116), `permission_send_sms` (0.0845 ± 0.0059).
- Gaussian NB: `obfuscated_string_count` (0.0399 ± 0.0085), `permission_internet` (0.0332 ± 0.0069), `permission_system_alert_window` (0.0284 ± 0.0086).
- Logistic Regression: `permission_read_phone_state` (0.1163 ± 0.0106), `permission_send_sms` (0.0554 ± 0.0048), `permission_call_phone` (0.0149 ± 0.0048).

Local verification: **425 tests passed, 3 platform-specific tests skipped** with real APKTool integration enabled; one existing dependency deprecation warning. Ruff, dependency consistency, whitespace checks and the private-artifact guard passed. No commit or push was performed.

## Bounded follow-up search (protocol 2.0.0)

The first T22 run remains frozen at `.private/models/tuning/v1/`. The follow-up
uses a separate `.private/models/tuning/v2/` root and the same frozen T16 corpus,
labels, partitions and 30 input columns. It does not change API inference or deploy
a model. Previous weights and results are preserved for comparison.

The complete follow-up candidate list is declared before fitting:

| Family | Candidates | Additional choices |
| --- | ---: | --- |
| Random Forest | 33 | More trees; finer feature sampling; entropy/gini; lighter regularization; balanced bootstrap weights. |
| RBF-SVM | 50 | A denser C/gamma range, both class-weight choices and optional log-transformed counts. |
| Gaussian NB | 56 | Broader smoothing range, optional count transformation and optional training-fitted scaling. |
| Logistic Regression | 36 | C from 1e-4 to 1e4, both class-weight choices and optional count transformation. |

Every family includes its original T17 recipe and previous T22 winner. Identical
parameter configurations are deduplicated. There are 175 search candidates / 875
planned five-fold training fits. RF/SVM samples use seed 42; NB/LR use finite grids.

`CountLog1p` applies fixed `log1p` only to the nine count columns, preserving flags,
column order and the extraction contract. It learns no distributional parameters.
Each fold still gets an independent transformer/scaler/estimator clone, and scaler
statistics are checked against that fold's transformed training input. The
transformer has a stable import path in `androidsafe.model_preprocessing`; a test
reloads a transformed model in a separate Python interpreter.

Selection has two fixed stages, both entirely within the 7,967 training rows:

1. Search the seed-42 group-disjoint five folds using the original mean-F1
   objective and tie rules.
2. Refit the single search winner and the previous T22 winner on a second
   group-disjoint five-fold arrangement (seed 137). Accept a changed recipe only
   if its mean F1 is strictly higher and mean false-positive rate is no higher
   than the previous winner on these confirmation folds. Otherwise retain the
   previous recipe. Do not try the next candidate after a failed gate.

This adds up to 40 confirmation fits. All four decisions are written to
`selection.json` before the follow-up loads any validation feature rows. Then the
same six validation metrics, permutation importance and feature-profile subgroup
metrics are produced. The actual-run read guard checks that this selection file
already exists at the first validation read and has the same hash at completion.
Workers receive training arrays and fold indices only. Four isolated processes
with one numerical thread per fit bound search concurrency.

The second fold arrangement is a **stability and selection check**, not an
independent evaluation, nested CV, a statistical non-inferiority test, or a promise
of lower future false-positive rates. Both stages reuse training observations.
The earlier development validation results were already visible before this
follow-up, so its validation report is further development evidence. A broader
search also increases selection bias. No search/confirmation score is presented
as an unbiased generalization estimate, and the held-out test remains reserved.

References: [scikit-learn's warning about selection bias in non-nested CV](https://scikit-learn.org/stable/auto_examples/model_selection/plot_nested_cross_validation_iris.html),
[training-only preprocessing and pipelines](https://scikit-learn.org/stable/common_pitfalls.html),
and [nonlinear preprocessing](https://scikit-learn.org/stable/modules/preprocessing.html).

The follow-up records its own protocol, candidate checksums, confirmation results,
frozen selections, source/dependency fingerprints, four weights, importance,
comparisons and final artifact lock. Only aggregate evidence is intended for Git;
weights, feature rows and per-sample identifiers remain private. Completion and
results are recorded below after local verification.

## Verified follow-up results

The follow-up completed 175 search configurations / 875 search fold fits and 35 confirmation fold fits in 261.1 seconds (4.4 minutes), including full-training refits, validation diagnostics, importance and saved-model replay. Failed search configurations: 0.

| Model | Previous F1 | Follow-up F1 | Previous FPR | Follow-up FPR | Recipe changed? |
| --- | ---: | ---: | ---: | ---: | --- |
| Random Forest | 93.58% | 93.58% | 5.52% | 5.52% | No — previous retained |
| RBF-SVM | 91.04% | 91.60% | 10.85% | 8.48% | Yes |
| Gaussian NB | 63.75% | 63.75% | 8.68% | 8.68% | No — previous retained |
| Logistic Regression | 84.57% | 85.62% | 11.83% | 10.06% | Yes |

LR improved all six validation metrics. SVM improved accuracy, precision, F1 and
ROC-AUC and reduced FPR, but recall decreased from 93.00% to 91.98% (five additional
false negatives, twelve fewer false positives). The fixed training-only gate
does not guarantee every validation metric will improve.

RF's original recipe won the search. NB's proposed log-count recipe increased
confirmation-fold mean F1 from 0.7310 to 0.8472, but mean FPR rose from 0.0868 to
0.0969. It failed the declared gate and was not selected or evaluated on validation.
These are confirmation selection scores, not held-out performance claims.

All values below use the same 993 development validation rows. Higher is better except FPR. No parameter or replacement decision uses these results.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest | 93.76% | 94.17% | 93.00% | 93.58% | 97.33% | 5.52% |
| RBF-SVM | 91.74% | 91.22% | 91.98% | 91.60% | 96.62% | 8.48% |
| Gaussian NB | 71.60% | 84.93% | 51.03% | 63.75% | 85.60% | 8.68% |
| Logistic Regression | 86.40% | 88.74% | 82.72% | 85.62% | 94.55% | 10.06% |

| Model | Novel-profile F1 (506 rows) | Seen-profile F1 (487 rows) |
| --- | ---: | ---: |
| Random Forest | 92.18% | 95.07% |
| RBF-SVM | 89.67% | 93.74% |
| Gaussian NB | 73.17% | 50.76% |
| Logistic Regression | 89.90% | 80.19% |

Selected recipes are recorded exactly in `verification/t22-refinement.json`; the complete private protocol includes every candidate and fold digest. Top three permutation-importance features (mean F1 decrease ± repeat standard deviation):

- Random Forest: `permission_read_phone_state` (0.2273 ± 0.0133), `permission_send_sms` (0.0807 ± 0.0049), `permission_write_external_storage` (0.0523 ± 0.0054).
- RBF-SVM: `permission_read_phone_state` (0.1807 ± 0.0098), `permission_send_sms` (0.0924 ± 0.0072), `permission_internet` (0.0666 ± 0.0089).
- Gaussian NB: `obfuscated_string_count` (0.0399 ± 0.0085), `permission_internet` (0.0332 ± 0.0069), `permission_system_alert_window` (0.0284 ± 0.0086).
- Logistic Regression: `permission_read_phone_state` (0.1062 ± 0.0110), `permission_send_sms` (0.0618 ± 0.0058), `api_dynamic_loading_count` (0.0141 ± 0.0036).

Local verification: **435 tests passed, 3 platform-specific tests skipped**, including real APKTool integration; one existing dependency warning. Ruff, dependency consistency, whitespace checks, candidate/metric audits and the private-artifact guard passed. Dataset, corpus and previous-run lock identities stayed unchanged.

Verify either frozen run without fitting or unpickling model files:

```sh
.venv/bin/python -m androidsafe.tuning --root .private/models/tuning/v1 verify
.venv/bin/python -m androidsafe.tuning_refinement --root .private/models/tuning/v2 verify
```

Reproduce the follow-up in a new private directory (the stored first-run artifacts are required):

```sh
.venv/bin/python -m androidsafe.tuning_refinement --root .private/models/tuning/refinement-reproduction-1 --prior .private/models/tuning/v1 --workers 4 run
```

Interrupted follow-up runs can resume under the exact same protocol; completed runs are immutable. A changed source/dependency/data fingerprint requires a new output directory. No commit, push, inference deployment or final test evaluation was performed.
