"""T17 fixed baselines: training-only fitting and validation-only comparison."""

import argparse
import csv
import json
import os
import platform
import tempfile
import time
import warnings
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from androidsafe.apk_validation import valid_digest
from androidsafe.corpus import verify_lock
from androidsafe.corpus_sources import CorpusError, private_path, read_private, write_private
from androidsafe.feature_dataset import COLUMNS, sha256
from androidsafe.feature_schema import CONTRACT
from androidsafe.permissions import restrict_permissions

MODEL_NAMES = ("random_forest", "rbf_svm", "gaussian_nb", "logistic_regression")
PACKAGES = ("scikit-learn", "numpy", "scipy", "joblib", "threadpoolctl", "narwhals", "cloudpickle")
SEED = 42


@dataclass(frozen=True)
class Partition:
    x: np.ndarray
    y: np.ndarray
    hashes: tuple[str, ...]
    groups: tuple[str, ...]


def load_release(root: Path, corpus: Path) -> tuple[dict, dict, dict]:
    """Verify sealed metadata, never open the test CSV, test vectors or APK files."""
    root, corpus = private_path(root), private_path(corpus)
    lock = read_private(root / "lock.json")
    if sha256(root / "dataset.json") != lock.get("dataset_sha256"):
        raise CorpusError("feature_release_changed")
    dataset = read_private(root / "dataset.json")
    if (dataset.get("format_version") != 1
        or dataset.get("schema_version") != CONTRACT.schema_version
        or dataset.get("schema_fingerprint") != CONTRACT.fingerprint
        or dataset.get("columns") != list(COLUMNS)):
        raise CorpusError("incompatible_feature_release")
    if (sha256(corpus / "manifest.json") != dataset["corpus_manifest_sha256"]
        or sha256(corpus / "lock.json") != dataset["corpus_lock_sha256"]):
        raise CorpusError("source_corpus_identity_changed")
    manifest = verify_lock(corpus, verify_files=False)
    if sha256(root / "audit.json") != dataset["artifacts"]["audit.json"]:
        raise CorpusError("feature_audit_changed")
    return dataset, manifest, read_private(root / "audit.json")


def load_partition(root: Path, name: str, dataset: dict, manifest: dict, audit: dict) -> Partition:
    if name not in ("train", "validation"):
        raise CorpusError("test_partition_is_reserved")
    path = private_path(root / f"{name}.csv")
    if sha256(path) != dataset["artifacts"][f"{name}.csv"]:
        raise CorpusError("feature_partition_changed")
    source = {row["sha256"]: row for row in manifest["records"]}
    hashes, groups, features, labels = [], [], [], []
    seen = set()
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(COLUMNS):
            raise CorpusError("feature_columns_changed")
        for row in reader:
            if set(row) != set(COLUMNS) or any(not isinstance(v, str) for v in row.values()):
                raise CorpusError("feature_row_shape")
            key = row["sha256"]
            if not valid_digest(key) or key in seen or key not in source:
                raise CorpusError("duplicate_or_unknown_feature_row")
            expected = source[key]
            if (row["partition"] != name or row["label_kind"] not in {"weak_vt_proxy",
                                                                     "source_assigned"}
                or row["label"] not in ("benign", "malicious")
                or any(row[k] != expected[k] for k in COLUMNS[:5])):
                raise CorpusError("feature_metadata_changed")
            values = tuple(int(row[feature]) for feature in CONTRACT.names)
            CONTRACT.validate_ordered(CONTRACT.names, values)
            features.append(values)
            labels.append(int(row["label"] == "malicious"))
            hashes.append(key)
            groups.append(row["group_id"])
            seen.add(key)
    if len(features) != audit["by_partition"][name]["successful"] or set(labels) != {0, 1}:
        raise CorpusError("feature_partition_count_or_classes")
    return Partition(np.asarray(features, dtype=np.float64), np.asarray(labels, dtype=np.int8),
                     tuple(hashes), tuple(groups))


def make_models() -> dict:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import GaussianNB
    from sklearn.svm import SVC

    """Fixed, predeclared recipes; no validation-driven hyperparameter search."""
    return {
        "random_forest": RandomForestClassifier(
            n_estimators=200, criterion="gini", max_features="sqrt", bootstrap=True,
            class_weight=None, random_state=SEED, n_jobs=1,
        ),
        "rbf_svm": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", SVC(kernel="rbf", C=1.0, gamma="scale", cache_size=256,
                               random_state=SEED)),
        ]),
        "gaussian_nb": GaussianNB(var_smoothing=1e-9),
        "logistic_regression": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(C=1.0, solver="lbfgs", max_iter=5000,
                                              tol=1e-4, random_state=SEED)),
        ]),
    }


def ranking_scores(model, x: np.ndarray) -> tuple[np.ndarray, str]:
    if not np.array_equal(model.classes_, [0, 1]):
        raise CorpusError("unexpected_classifier_classes")
    if hasattr(model, "decision_function"):
        values = np.asarray(model.decision_function(x), dtype=np.float64)
        kind = "decision_margin"
    else:
        values = np.asarray(model.predict_proba(x)[:, 1], dtype=np.float64)
        kind = "uncalibrated_positive_class_probability"
    if values.shape != (len(x),) or not np.isfinite(values).all():
        raise CorpusError("invalid_validation_scores")
    return values, kind


def validation_metrics(y: np.ndarray, predicted: np.ndarray, scores: np.ndarray) -> dict:
    if predicted.shape != y.shape or not set(np.unique(predicted)) <= {0, 1}:
        raise CorpusError("invalid_predictions")
    tn, fp, fn, tp = (int(value) for value in confusion_matrix(y, predicted, labels=[0, 1]).ravel())
    return {
        "accuracy": float(accuracy_score(y, predicted)),
        "precision": float(precision_score(y, predicted, pos_label=1, zero_division=0)),
        "recall": float(recall_score(y, predicted, pos_label=1, zero_division=0)),
        "f1": float(f1_score(y, predicted, pos_label=1, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, scores)),
        "false_positive_rate": fp / (fp + tn),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def scaler_audit(model, train: Partition) -> dict | None:
    if not isinstance(model, Pipeline):
        return None
    scaler = model.named_steps["scaler"]
    expected_mean = np.mean(train.x, axis=0)
    expected_var = np.var(train.x, axis=0)
    if (int(scaler.n_samples_seen_) != len(train.x)
        or not np.allclose(scaler.mean_, expected_mean, rtol=1e-12, atol=1e-12)
        or not np.allclose(scaler.var_, expected_var, rtol=1e-12, atol=1e-12)):
        raise CorpusError("scaler_not_fitted_on_training_only")
    return {"fitted_rows": int(scaler.n_samples_seen_), "training_only_check_passed": True,
            "mean": scaler.mean_.tolist(), "variance": scaler.var_.tolist(),
            "scale": scaler.scale_.tolist()}


def simple(value):
    if isinstance(value, dict):
        return {key: simple(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [simple(item) for item in value]
    if isinstance(value, np.generic):
        return value.item()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError("Nonserializable recipe value")


def model_recipes(models: dict) -> dict:
    result = {}
    for name, model in models.items():
        classifier = model.named_steps["classifier"] if isinstance(model, Pipeline) else model
        result[name] = {"estimator": type(classifier).__name__,
                        "parameters": simple(classifier.get_params(deep=False)),
                        "preprocessing": {"type": "StandardScaler", "fit_partition": "train",
                                          "parameters": model.named_steps["scaler"].get_params()}
                        if isinstance(model, Pipeline) else None}
    return result


def save_model(path: Path, model) -> None:
    path = private_path(path)
    descriptor, name = tempfile.mkstemp(dir=path.parent, suffix=".joblib.part")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            restrict_permissions(temporary, directory=False)
            joblib.dump(model, stream, compress=3)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def train_baselines(root: Path, dataset_root: Path, corpus: Path) -> dict:
    root, dataset_root, corpus = (private_path(path) for path in (root, dataset_root, corpus))
    if any(root == source or source in root.parents or root in source.parents
           for source in (dataset_root, corpus)):
        raise CorpusError("model_output_must_be_separate")
    dataset, manifest, audit = load_release(dataset_root, corpus)
    train = load_partition(dataset_root, "train", dataset, manifest, audit)
    validation = load_partition(dataset_root, "validation", dataset, manifest, audit)
    if (set(train.hashes) & set(validation.hashes)
        or set(train.groups) & set(validation.groups)):
        raise CorpusError("training_validation_leakage")
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(root, directory=True)
    if any(root.iterdir()):
        raise CorpusError("model_run_exists_use_new_directory")
    models = make_models()
    versions = {name: version(name) for name in PACKAGES}
    protocol = {
        "format_version": 1, "baseline_protocol_version": "1.0.0", "random_seed": SEED,
        "dataset_version": dataset["dataset_version"],
        "dataset_sha256": sha256(dataset_root / "dataset.json"),
        "dataset_lock_sha256": sha256(dataset_root / "lock.json"),
        "corpus_version": dataset["corpus_version"],
        "corpus_manifest_sha256": dataset["corpus_manifest_sha256"],
        "schema_version": CONTRACT.schema_version, "schema_fingerprint": CONTRACT.fingerprint,
        "feature_names": CONTRACT.names, "label_encoding": {"benign": 0, "malicious": 1},
        "partition_artifacts_read": ["train.csv", "validation.csv"], "test_partition_read": False,
        "partition_sha256": {name: dataset["artifacts"][name]
                             for name in ("train.csv", "validation.csv")},
        "train_rows": len(train.x), "validation_rows": len(validation.x),
        "train_labels": dict(Counter(str(int(label)) for label in train.y)),
        "validation_labels": dict(Counter(str(int(label)) for label in validation.y)),
        "recipes": model_recipes(models), "dependencies": versions,
        "runtime": {"python": platform.python_version(), "os": platform.system()},
        "training_source_sha256": sha256(Path(__file__)),
        "prediction_rule": "Unmodified estimator.predict; no tuned decision thresholds.",
        "tuning_performed": False, "calibration_performed": False,
    }
    write_private(root / "protocol.json", protocol, exclusive=True)
    comparisons, scalers, predictions = {}, {}, {}
    with threadpool_limits(limits=1):
        for name, model in models.items():
            started = time.monotonic()
            with warnings.catch_warnings(record=True) as captured:
                warnings.simplefilter("always")
                model.fit(train.x, train.y)
                if any(issubclass(item.category, ConvergenceWarning) for item in captured):
                    raise CorpusError("baseline_did_not_converge")
            classifier = model.named_steps["classifier"] if isinstance(model, Pipeline) else model
            if getattr(classifier, "fit_status_", 0) != 0:
                raise CorpusError("baseline_did_not_converge")
            fitted_scaler = scaler_audit(model, train)
            predicted = model.predict(validation.x)
            scores, score_kind = ranking_scores(model, validation.x)
            if scaler_audit(model, train) != fitted_scaler:
                raise CorpusError("validation_changed_scaler")
            metrics = validation_metrics(validation.y, predicted, scores)
            artifact = root / f"{name}.joblib"
            save_model(artifact, model)
            # Reload only this freshly generated, private artifact, then check predictions.
            restored = joblib.load(artifact)
            replay_scores, _ = ranking_scores(restored, validation.x)
            if (not np.array_equal(restored.predict(validation.x), predicted)
                or not np.array_equal(replay_scores, scores)):
                raise CorpusError("persisted_model_prediction_mismatch")
            if scaler_audit(restored, train) != fitted_scaler:
                raise CorpusError("persisted_model_scaler_mismatch")
            scalers[name] = fitted_scaler
            predictions[name] = (predicted, scores)
            comparisons[name] = {
                "status": "succeeded", "validation_metrics": metrics, "score_kind": score_kind,
                "calibrated": False, "training_only_scaler_verified": fitted_scaler is not None,
                "serialized_prediction_replay_passed": True,
                "fit_and_verification_seconds": round(time.monotonic() - started, 6),
                "warnings": [{"category": item.category.__name__, "message": str(item.message)}
                             for item in captured],
            }
            print(f"{name}: validation_f1={metrics['f1']:.4f} "
                  f"recall={metrics['recall']:.4f} fpr={metrics['false_positive_rate']:.4f}",
                  flush=True)
    write_private(root / "scaler-audit.json", scalers)
    path = root / "validation-predictions.csv"
    with path.open("w", newline="", encoding="utf-8") as stream:
        restrict_permissions(path, directory=False)
        writer = csv.writer(stream)
        writer.writerow(["sha256", "label", *[f"{name}_{field}" for name in MODEL_NAMES
                                              for field in ("prediction", "score")]])
        for index, digest in enumerate(validation.hashes):
            writer.writerow([digest, int(validation.y[index]),
                             *[value for name in MODEL_NAMES for value in
                               (int(predictions[name][0][index]),
                                float(predictions[name][1][index]))]])
        stream.flush()
        os.fsync(stream.fileno())
    artifacts = ["protocol.json", "scaler-audit.json", "validation-predictions.csv",
                 *[f"{name}.joblib" for name in MODEL_NAMES]]
    report = {
        "task": "T17", "format_version": 1, "status": "completed",
        "completed_at": datetime.now(UTC).isoformat(), "protocol": protocol,
        "models": comparisons, "artifacts": {name: sha256(root / name) for name in artifacts},
        "scope": "Fixed baselines evaluated on validation only; test set reserved for T30.",
        "limitations": ["Historical weak labels, small-APK selection bias and "
                        "extraction exclusions "
                        "are inherited from T15/T16.", "Validation metrics are not final held-out "
                        "performance or proof of deployment safety.", "No calibrated confidence, "
                        "LLM integration, final model selection or production adapter "
                        "is supplied."],
    }
    write_private(root / "report.json", report, exclusive=True)
    write_private(root / "lock.json", {"format_version": 1,
                  "report_sha256": sha256(root / "report.json")}, exclusive=True)
    return verify_run(root)


def verify_run(root: Path) -> dict:
    root = private_path(root)
    lock = read_private(root / "lock.json")
    if sha256(root / "report.json") != lock.get("report_sha256"):
        raise CorpusError("baseline_report_changed")
    report = read_private(root / "report.json")
    if set(report["models"]) != set(MODEL_NAMES):
        raise CorpusError("incomplete_baseline_run")
    required = {"protocol.json", "scaler-audit.json", "validation-predictions.csv",
                *{f"{name}.joblib" for name in MODEL_NAMES}}
    if (set(report["artifacts"]) != required or report["status"] != "completed"
        or report["protocol"]["schema_version"] != CONTRACT.schema_version
        or report["protocol"]["schema_fingerprint"] != CONTRACT.fingerprint
        or report["protocol"]["feature_names"] != list(CONTRACT.names)):
        raise CorpusError("invalid_baseline_manifest")
    if read_private(root / "protocol.json") != report["protocol"]:
        raise CorpusError("baseline_protocol_changed")
    for model in report["models"].values():
        if (model["status"] != "succeeded" or not model["serialized_prediction_replay_passed"]
            or model["calibrated"]):
            raise CorpusError("invalid_baseline_completion_state")
        metrics = model["validation_metrics"]
        for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate"):
            if not isinstance(metrics[key], (int, float)) or not 0 <= metrics[key] <= 1:
                raise CorpusError("invalid_baseline_metrics")
        matrix = metrics["confusion_matrix"]
        if (set(matrix) != {"tn", "fp", "fn", "tp"}
            or any(type(value) is not int or value < 0 for value in matrix.values())
            or sum(matrix.values()) != report["protocol"]["validation_rows"]):
            raise CorpusError("invalid_baseline_confusion_matrix")
    for name, digest in report["artifacts"].items():
        if Path(name).name != name or sha256(root / name) != digest:
            raise CorpusError("baseline_artifact_changed")
    if (report["protocol"]["test_partition_read"]
        or report["protocol"]["partition_artifacts_read"] != ["train.csv", "validation.csv"]):
        raise CorpusError("unexpected_evaluation_partitions")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, default=Path(".private/features/v1"))
    parser.add_argument("--corpus", type=Path, default=Path(".private/corpus/v1"))
    parser.add_argument("action", choices=("train", "verify"))
    args = parser.parse_args()
    try:
        report = (train_baselines(args.root, args.dataset, args.corpus) if args.action == "train"
                  else verify_run(args.root))
        print(json.dumps({"status": report["status"], "test_partition_read": False,
                          "models": report["models"]}, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        code = str(error) if isinstance(error, CorpusError) else type(error).__name__
        print(f"Baseline training unavailable: {code}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
