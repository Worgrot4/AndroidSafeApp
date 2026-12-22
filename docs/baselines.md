# T17 — Four baseline classifiers

The four fixed baselines were trained on feature release 1.0.0 and compared on its
validation partition. Random Forest and Gaussian Naive Bayes use the original
30 features. RBF-SVM and Logistic Regression each use a `StandardScaler` inside a
scikit-learn pipeline, fitted exclusively on training rows.

No hyperparameter search, class resampling, calibration, threshold tuning, final
model selection, LLM integration or API classifier adapter was performed. Those
are separate tasks. These artifacts are local research baselines, not a deployed
or production-approved detector.

## Verified run

| Input | Rows | Weak benign labels | Weak malicious labels |
| --- | ---: | ---: | ---: |
| Training | 7,967 | 4,055 | 3,912 |
| Validation | 993 | 507 | 486 |

The held-out test CSV and per-sample feature records were not opened. Its 997 rows
remain reserved for the final evaluation. Corpus metadata is read only to verify
source identity, original group membership and split disjointness. No APK parsing
or acquisition occurs in this task.

The training loader accepts only `train` and `validation`; requesting `test` fails
before opening any file. An additional file-open guard covered the actual local
training run. Both scaler audits matched the training-only sample count, means and
variances before and after validation predictions and artifact reload.

## Validation results

Positive class: weak-label malicious (`1`); negative class: weak-label benign (`0`).
Accuracy, precision, recall and F1 use the unmodified estimator's predictions.
ROC-AUC uses continuous positive-class ranking scores. FPR is FP / (FP + TN).

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Random Forest | 0.9376 | 0.9417 | 0.9300 | 0.9358 | 0.9733 | 0.0552 |
| RBF-SVM | 0.9104 | 0.9144 | 0.9012 | 0.9078 | 0.9599 | 0.0809 |
| Gaussian NB | 0.7110 | 0.8592 | 0.4897 | 0.6239 | 0.8529 | 0.0769 |
| Logistic Regression | 0.8540 | 0.8715 | 0.8230 | 0.8466 | 0.9400 | 0.1164 |

| Model | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: |
| Random Forest | 479 | 28 | 34 | 452 |
| RBF-SVM | 466 | 41 | 48 | 438 |
| Gaussian NB | 468 | 39 | 248 | 238 |
| Logistic Regression | 448 | 59 | 86 | 400 |

These are validation results against historical VT-count proxy labels from a
small-APK-biased corpus. They are not independently verified malware ground truth,
final test results or comparable to published accuracy on other datasets. T16's
43 excluded extraction failures remain excluded; no samples were replaced and no
split was changed. No model was selected for deployment from this comparison.

SVM and LR ranking scores are decision margins. RF and NB scores are native,
uncalibrated positive-class probabilities. None is presented as calibrated
confidence. Probabilities were not enabled for SVC; calibration remains T23.

## Fixed recipes

All recipe parameters are written to the private `protocol.json` before fitting.
Both classes retain their original training frequencies; no class weights are
applied. Only the 30 contract columns are model inputs. Sample identities, labels,
partition names and group IDs are metadata or targets, never predictors.

- RF: 200 trees, Gini criterion, `max_features="sqrt"`, bootstrap sampling, seed 42,
  one worker; otherwise library defaults.
- RBF-SVM: StandardScaler, then `SVC(kernel="rbf", C=1, gamma="scale")`, 256 MiB
  kernel cache; native decision function, default solver stopping behavior.
- Gaussian NB: original features, `var_smoothing=1e-9`, priors learned from training.
- LR: StandardScaler, then `LogisticRegression(C=1, solver="lbfgs", tol=1e-4,
  max_iter=5000, random_state=42)` with default L2 regularization.

Scaling is fitted within `Pipeline.fit(X_train, y_train)` and only transformed
features are supplied during validation. Stored scaler statistics are checked
against the original training matrix. BLAS/OpenMP thread pools are limited to one
thread for this run. Convergence warnings fail publication rather than silently
producing an accepted incomplete fit. All four real fits completed without warnings.

The fixed-baseline comparison does not substitute for T22 validation-only tuning,
T23 confidence calibration/threshold selection, or T30 held-out evaluation. Lower
Gaussian NB recall is recorded as observed; no validation-driven parameter change
was made to improve it in this baseline run.

## Local artifacts and reproduction

Artifacts remain Git-ignored under `.private/models/baselines/v1/`:

| File | Contents |
| --- | --- |
| `protocol.json` | Exact recipes, feature/data identities, partitions read, dependency/runtime versions and source fingerprint. |
| `random_forest.joblib`, `rbf_svm.joblib`, `gaussian_nb.joblib`, `logistic_regression.joblib` | Fitted estimators; the SVM/LR artifacts include their fitted scalers. |
| `scaler-audit.json` | Private scaler means/variances/scales, fitted sample counts and training-only check results. |
| `validation-predictions.csv` | Private sample IDs, labels, predictions and ranking scores for validation only. |
| `report.json` | Validation metrics, convergence/warning state, reload checks and artifact fingerprints. |
| `lock.json` | Final marker pinning the report; no lock means the run did not complete. |
| `read-guard.json` | Actual-run guard evidence: only training and validation CSVs were opened. |

Models were saved, immediately reloaded and checked for identical validation
predictions and scores. The artifacts include the entire preprocessing pipeline
where applicable. These are not the T36 deployment package, and the existing API
worker still needs an explicitly selected, compatible inference adapter.

Install the optional ML dependencies for supported Python versions:

```sh
.venv/bin/python -m pip install -e '.[dev,api,analysis,ml]'
```

For the exact local Python 3.12 dependency versions:

```sh
.venv/bin/python -m pip install -r requirements/ml-py312.lock
```

The exact local pins require Python 3.12 or newer for their NumPy/SciPy versions.
The optional `ml` extra permits compatible NumPy/SciPy releases on Python 3.11;
that environment was not verified in this local run. The model/report records the
actual seven installed dependency versions and Python version, not merely ranges.

Verify the existing run without retraining or loading model pickle contents:

```sh
.venv/bin/python -m androidsafe.baselines --root .private/models/baselines/v1 verify
```

To reproduce training, choose a new private output directory. Existing runs are
never overwritten:

```sh
.venv/bin/python -m androidsafe.baselines --root .private/models/baselines/reproduction-1 train
```

The training command verifies the sealed T16 release and corpus metadata, reads
only training/validation features, records recipes, fits all four baselines and
publishes the report lock last. It never reads or evaluates `test.csv`.

Joblib is a pickle-based format: load only locally generated, trusted model files.
The verifier checks hashes and metadata without deserializing models; hashes detect
changed bytes, not the authenticity of an untrusted publisher. Prediction replay
was checked when saving the freshly generated artifacts in the training run.

## Validation and scope

Tests cover the four recipes, guarded test-file exclusion, training-only scaler
statistics despite extreme validation values, dataset/schema tampering, refusal to
overwrite runs, corrupted model files, confusion-matrix orientation, nonfinite scores
and failure to publish when fitting does not converge. Full check results and public
aggregate evidence are recorded in [verification/t17.json](../verification/t17.json).
No model weights, raw feature rows or specimen identities are in that public record.

Primary references used for the implementation:

- [scikit-learn leakage and pipeline guidance](https://scikit-learn.org/stable/common_pitfalls.html)
- [StandardScaler](https://scikit-learn.org/stable/modules/generated/sklearn.preprocessing.StandardScaler.html)
- [RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html)
- [SVC](https://scikit-learn.org/stable/modules/generated/sklearn.svm.SVC.html)
- [GaussianNB](https://scikit-learn.org/stable/modules/generated/sklearn.naive_bayes.GaussianNB.html)
- [LogisticRegression](https://scikit-learn.org/stable/modules/generated/sklearn.linear_model.LogisticRegression.html)
- [Model persistence](https://scikit-learn.org/stable/model_persistence.html)
