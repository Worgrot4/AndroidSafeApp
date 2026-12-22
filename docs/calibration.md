# T23 calibration and borderline thresholds

T23 preserves the proposal's four classical classifiers and 30-feature contract.
A separately versioned sigmoid calibrator supplies scores; validation fixes a
candidate decision threshold and an explanation-only borderline band for each
family. No deployment model or production operating point is selected here.

The [project proposal](https://drive.google.com/open?id=1gCEmeFPB9LBRqFWBUsUOWO8GzARbW1Yx)
describes a detachable, provider-pluggable explanation service. The ML model owns
the verdict. T24 explanations must use extracted evidence, and T25 routing/outages
must not block or change that verdict. LLM explanations cannot improve binary
classification accuracy when they cannot change labels; their marginal value must
be evaluated as explanation quality, grounding, availability and user usefulness.

## Fixed protocol

Inputs are the sealed T16 release and T22 refinement artifacts. For each model:

1. Reuse frozen T22 hyperparameters. Make five shuffled, seed-42, stratified grouped
   folds within the 7,967 training rows. Related corpus group IDs do not cross a
   fold boundary. Each row receives exactly one out-of-fold raw score.
2. Fit a one-dimensional StandardScaler and positive-slope logistic sigmoid to
   those training out-of-fold scores and weak labels. LogisticRegression uses
   C=1e6, lbfgs, max_iter=2000 and seed 42; no class reweighting, method comparison
   or validation fitting is performed. This is logistic sigmoid calibration, not
   an assertion of identical implementation to scikit-learn's Platt calibrator.
3. Refit the base model on all training rows. Audit fold and full-training scalers
   against their actual training inputs, including the existing count transform.
   Require the refitted base's validation predictions to match T22 exactly.
4. Only after all four calibration bundles are fitted and saved, load the 993
   validation rows. Select the achievable threshold maximizing F1; ties prefer
   lower FPR, higher recall and then the higher threshold. Malicious means
   `probability >= threshold`; tied probabilities are never split.
5. Set a symmetric score-distance band around the threshold to include the nearest
   ceil(10% of validation) scores. Endpoints are inclusive, clamped to [0,1], and
   extended by floating-point rounding where necessary to retain boundary scores.
   Equal-score ties may exceed the target. The fraction is a fixed routing-budget
   heuristic, not an optimized error rate or confidence interval.

OOF calibration is based on predictions from models that did not fit each row.
However, T22 already selected hyperparameters using training folds, so these are
not unbiased model-selection estimates or nested-CV performance claims. Validation
has already been inspected in T17/T22 and now optimizes thresholds; its resulting
metrics are development evidence and can be optimistic. Test features and
individual feature-record files stay closed. Calibration never uses validation
labels for fitting the sigmoid.

The method follows the training/calibration separation discussed in
[probability calibration](https://scikit-learn.org/stable/modules/calibration.html)
and the distinct threshold-selection problem described in
[decision threshold tuning](https://scikit-learn.org/stable/modules/classification_threshold.html).

## Scores and routing contract

Scores have kind `calibrated_probability`, positive label `malicious`, calibration
version 1.0.0, and threshold-policy version 1.0.0. These values estimate historical
weak labels under this corpus and class mixture. They are not certainty that an
APK is malware, proof of safety, or validated real-world prevalence estimates.
The existing API also supports clearly labeled `decision_score` values; margins
must never be rendered as confidence percentages. No API response schema changes.

`policy.json` records each model's threshold, inclusive band, and versions;
`is_borderline` provides the routing predicate. Consume exact stored values.
Round only for display, never before classification or routing. This matters for
NB's narrow band. A borderline scan still has its original binary ML verdict.
Explanation eligibility does not imply a permission to override the verdict.
T25 must add scheduling, idempotency, timeout, budget and fallback controls; the
10% development target is not a hard production queue quota.

## Verification and reproduction

All weights, fitted scalers and detailed artifacts remain Git-ignored under
`.private/models/calibration/v1/`. The report locks source/dependency/data/T22
identities, fold memberships as digests, training audits, validation metrics,
probability diagnostics and policy identities. The final lock is published last.
A completed or partially populated output root is never overwritten; an interrupted
run requires a new output directory. No APK parsing or execution is required.

```sh
.venv/bin/python -m androidsafe.calibration --root .private/models/calibration/v1 verify
.venv/bin/python -m androidsafe.calibration --root .private/models/calibration/reproduction-1 run
```

Verification hashes metadata and model bytes without unpickling. The runner loads
only verified, locally generated T22/bundle pickle files. Hashes detect changed
bytes but do not authenticate an unknown publisher. Deployment integration must
retain that trusted-producer boundary.

Local tests cover exhaustive threshold comparison, inclusive ties, routing limits,
invalid probabilities, reliability-bin endpoints, OOF coverage, fold-training
scaling, validation-after-fit ordering, reserved-test access and sealed artifacts.
An actual-run file-open guard independently checks test exclusion and validation
ordering. Previous dataset, corpus and T22 lock identities are unchanged.

## Next tasks

T24 implements evidence-grounded prompts and the provider-pluggable explanation
service, with claim validation and untrusted APK text handling. T25 consumes this
policy to queue explanations only for borderline scores and persist separate
explanation results; provider failure must leave classification available.
The current dataset is sufficient for T23. Fresh, independently assessed and more
representative APK data is needed for stronger generalization claims, rather than
for declaring these development thresholds fixed.

## Verified development results

The values below are fitted operating points on validation, not final held-out results. Higher is better except FPR.

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RF | 93.96% | 92.43% | 95.47% | 93.93% | 97.33% | 7.50% |
| RBF-SVM | 92.35% | 89.73% | 95.27% | 92.42% | 96.62% | 10.45% |
| Gaussian NB | 80.66% | 77.12% | 86.01% | 81.32% | 85.60% | 24.46% |
| LR | 87.71% | 82.27% | 95.47% | 88.38% | 94.55% | 19.72% |

| Model | Threshold | Borderline interval | Routed validation rows | Calibrated Brier | Raw probability Brier |
| --- | ---: | --- | ---: | ---: | ---: |
| RF | 0.353754664502 | [0.0817214189403, 0.625787910065] | 100/993 | 0.05175 | 0.05613 |
| RBF-SVM | 0.366517949599 | [0.127690537574, 0.605345361624] | 100/993 | 0.06490 | N/A (margin) |
| Gaussian NB | 0.24979012929 | [0.249785998717, 0.249794259863] | 100/993 | 0.18722 | 0.25326 |
| LR | 0.241069432196 | [0.151663366125, 0.330475498268] | 100/993 | 0.09678 | 0.09722 |

Brier improved for RF, NB and LR on these development rows. SVM margins have no directly comparable raw probability Brier value. Reliability diagrams are recorded as ten equal-width bin statistics with log loss and ECE in the private report and aggregate verification evidence.

All four chosen thresholds increase recall and FPR relative to T22. For RF, recall rises from 93.00% to 95.47% and FPR from 5.52% to 7.50%. NB reaches 81.32% F1 but 24.46% FPR; this is not an acceptable deployment-quality claim. Operational false-positive/missed-malware costs still need to govern deployment selection. No threshold was revised after observing these outcomes.

The calibration/selection run took 12.7 seconds. Local verification: **440 tests passed, 3 platform-specific tests skipped**, with real APKTool integration enabled; one existing dependency deprecation warning. Ruff and whitespace checks passed. No commit or push was performed.
