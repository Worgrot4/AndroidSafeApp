"""T22 bounded grouped tuning, validation comparison, importance and leakage checks."""

import argparse
import hashlib
import json
import os
import time
import warnings
from collections import Counter
from datetime import UTC, datetime
from importlib.metadata import version
from itertools import combinations
from pathlib import Path

import joblib
import numpy as np
from sklearn.base import BaseEstimator, clone
from sklearn.exceptions import ConvergenceWarning
from sklearn.inspection import permutation_importance
from sklearn.model_selection import ParameterGrid, ParameterSampler, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from androidsafe.baselines import (
    MODEL_NAMES,
    PACKAGES,
    SEED,
    Partition,
    load_partition,
    load_release,
    make_models,
    ranking_scores,
    save_model,
    scaler_audit,
    simple,
    validation_metrics,
    verify_run,
)
from androidsafe.corpus_sources import (
    CorpusError,
    corpus_operation,
    private_path,
    read_private,
    write_private,
)
from androidsafe.feature_dataset import sha256
from androidsafe.feature_schema import CONTRACT
from androidsafe.permissions import restrict_permissions

METRICS = ("accuracy", "precision", "recall", "f1", "roc_auc", "false_positive_rate")
FOLDS = 5
REPEATS = 10


def serializable(value):
    if isinstance(value, BaseEstimator):
        return {"estimator": type(value).__name__,
                "parameters": serializable(value.get_params(deep=False))}
    if isinstance(value, dict):
        return {key: serializable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [serializable(item) for item in value]
    return simple(value)


def search_candidates() -> tuple[dict, dict]:
    models = make_models()
    models["gaussian_nb"] = Pipeline([
        ("scaler", "passthrough"), ("classifier", models["gaussian_nb"]),
    ])
    spaces = {
        "random_forest": {
            "n_estimators": [200, 400, 600], "max_depth": [None, 8, 16, 24, 40],
            "min_samples_leaf": [1, 2, 4, 8], "min_samples_split": [2, 5, 10],
            "max_features": ["sqrt", .5, 1.0], "class_weight": [None, "balanced"],
            "max_samples": [None, .8],
        },
        "rbf_svm": {"classifier__C": [.01, .1, 1., 10., 100., 1000.],
                    "classifier__gamma": ["scale", .001, .003, .01, .03, .1, .3],
                    "classifier__class_weight": [None, "balanced"]},
        "gaussian_nb": {"scaler": ["passthrough", StandardScaler()],
                        "classifier__var_smoothing": np.logspace(-12, -3, 10).tolist()},
        "logistic_regression": {"classifier__C": [.001, .01, .1, 1., 10., 100.],
                                "classifier__class_weight": [None, "balanced"]},
    }
    baseline = {
        "random_forest": {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 1,
                          "min_samples_split": 2, "max_features": "sqrt", "class_weight": None,
                          "max_samples": None},
        "rbf_svm": {"classifier__C": 1., "classifier__gamma": "scale",
                    "classifier__class_weight": None},
        "gaussian_nb": {"scaler": "passthrough", "classifier__var_smoothing": 1e-9},
        "logistic_regression": {"classifier__C": 1., "classifier__class_weight": None},
    }
    candidates = {}
    for name in MODEL_NAMES:
        choices = (list(ParameterSampler(spaces[name], n_iter=16 if name == "random_forest"
                                         else 24, random_state=SEED))
                   if name in ("random_forest", "rbf_svm") else list(ParameterGrid(spaces[name])))
        seen = set()
        candidates[name] = []
        for params in [baseline[name], *choices]:
            key = json.dumps(serializable(params), sort_keys=True)
            if key not in seen:
                seen.add(key)
                candidates[name].append(params)
    return models, candidates


def configured_model(base, parameters):
    # Deep-clone after parameter assignment: candidate scalers must never be shared by workers.
    return clone(clone(base).set_params(**parameters))


def scaler_check(model, train: Partition):
    if isinstance(model, Pipeline) and isinstance(model.named_steps.get("scaler"), StandardScaler):
        # Audit the scaler's actual input, including fold-fitted preceding transforms.
        position = next(i for i, (name, _) in enumerate(model.steps) if name == "scaler")
        if position:
            values = model[:position].transform(train.x)
            train = Partition(values, train.y, train.hashes, train.groups)
        return scaler_audit(model, train)
    return None


def subset(partition: Partition, indexes: np.ndarray) -> Partition:
    return Partition(partition.x[indexes], partition.y[indexes],
                     tuple(partition.hashes[i] for i in indexes),
                     tuple(partition.groups[i] for i in indexes))


def grouped_folds(train: Partition, n_splits: int = FOLDS,
                  seed: int = SEED) -> tuple[list, list]:
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    folds, audit = [], []
    seen = Counter()
    for number, (fit, holdout) in enumerate(splitter.split(train.x, train.y, train.groups)):
        if (set(fit) & set(holdout) or set(train.y[fit]) != {0, 1}
            or set(train.y[holdout]) != {0, 1}
            or {train.groups[i] for i in fit} & {train.groups[i] for i in holdout}):
            raise CorpusError("invalid_or_leaking_cv_fold")
        seen.update(int(i) for i in holdout)
        folds.append((fit, holdout))
        audit.append({"fold": number, "fit_rows": len(fit), "holdout_rows": len(holdout),
                      "fit_labels": dict(Counter(str(int(x)) for x in train.y[fit])),
                      "holdout_labels": dict(Counter(str(int(x)) for x in train.y[holdout])),
                      "group_overlap": 0,
                      "fit_index_sha256": hashlib.sha256(fit.astype('<i8').tobytes()).hexdigest(),
                      "holdout_index_sha256": hashlib.sha256(
                          holdout.astype('<i8').tobytes()).hexdigest()})
    if set(seen) != set(range(len(train.x))) or any(count != 1 for count in seen.values()):
        raise CorpusError("cv_holdouts_do_not_partition_training")
    return folds, audit


def leakage_audit(manifest: dict, train: Partition,
                  validation: Partition) -> tuple[dict, np.ndarray]:
    overlap = {}
    for key in ("sha256", "group_id", "package_name", "primary_dex_sha256",
                "explicit_related_group"):
        partitions = {name: {row[key] for row in manifest["records"]
                             if row["partition"] == name and row.get(key)}
                      for name in ("train", "validation", "test")}
        overlap[key] = {f"{a}_{b}": len(partitions[a] & partitions[b])
                        for a, b in combinations(partitions, 2)}
        if any(overlap[key].values()):
            raise CorpusError("recorded_identity_cross_partition_leakage")
    if set(train.hashes) & set(validation.hashes) or set(train.groups) & set(validation.groups):
        raise CorpusError("feature_partition_identity_leakage")
    profiles = {}
    for row, label in zip(train.x, train.y, strict=True):
        profiles.setdefault(tuple(row), set()).add(int(label))
    validation_profiles = {}
    for row, label in zip(validation.x, validation.y, strict=True):
        validation_profiles.setdefault(tuple(row), set()).add(int(label))
    novel = np.array([tuple(row) not in profiles for row in validation.x], dtype=bool)
    shared = set(profiles) & set(validation_profiles)
    nonconstant = np.flatnonzero(np.var(train.x, axis=0) > 0)
    correlation = (np.corrcoef(train.x[:, nonconstant], rowvar=False)
                   if len(nonconstant) > 1 else np.empty((0, 0)))
    correlated = [{"feature_a": CONTRACT.names[int(nonconstant[a])],
                   "feature_b": CONTRACT.names[int(nonconstant[b])],
                   "pearson_r": float(correlation[a, b])}
                  for a, b in combinations(range(len(nonconstant)), 2)
                  if abs(correlation[a, b]) >= .95]
    return {
        "recorded_identity_cross_partition_overlaps": overlap,
        "predictors": list(CONTRACT.names), "metadata_predictors_included": False,
        "training_unique_feature_profiles": len(profiles),
        "training_profiles_with_conflicting_weak_labels": sum(
            len(x) > 1 for x in profiles.values()),
        "shared_train_validation_feature_profiles": len(shared),
        "validation_rows_with_training_seen_profile": int((~novel).sum()),
        "validation_rows_with_novel_profile": int(novel.sum()),
        "shared_profiles_with_conflicting_weak_labels": sum(
            len(profiles[key] | validation_profiles[key]) > 1 for key in shared),
        "constant_training_features": [CONTRACT.names[i] for i in range(30)
                                       if i not in set(nonconstant)],
        "high_training_correlations_abs_r_at_least_0_95": correlated,
        "feature_collision_interpretation": "Identical coarse feature vectors are not proof of "
                                            "related APKs or identity leakage; "
                                            "labels can conflict.",
        "scope": "Recorded corpus identities and deterministic feature collisions only; "
                 "no signing/semantic near-duplicate audit or family-disjoint claim.",
        "test_features_read": False,
    }, novel


def fit_checked(model, train: Partition) -> dict:
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        model.fit(train.x, train.y)
    if any(issubclass(item.category, ConvergenceWarning) for item in captured):
        raise CorpusError("candidate_did_not_converge")
    classifier = model.named_steps["classifier"] if isinstance(model, Pipeline) else model
    if getattr(classifier, "fit_status_", 0) != 0:
        raise CorpusError("candidate_did_not_converge")
    check = scaler_check(model, train)
    return {"scaled": check is not None, "scaler_fit_rows": len(train.x) if check else None,
            "training_only_scaler_passed": True,
            "fit_process_id": os.getpid(),
            "warnings": [{"category": w.category.__name__, "message": str(w.message)}
                         for w in captured]}


def evaluate_candidate(base, parameters: dict, train: Partition, folds: list) -> dict:
    results = []
    started = time.monotonic()
    try:
        for number, (fit, holdout) in enumerate(folds):
            fold_train = subset(train, fit)
            model = configured_model(base, parameters)
            check = fit_checked(model, fold_train)
            scores, _ = ranking_scores(model, train.x[holdout])
            predicted = model.predict(train.x[holdout])
            scaler_check(model, fold_train)
            results.append({"fold": number, "metrics": validation_metrics(
                train.y[holdout], predicted, scores), "fit_audit": check})
    except (ValueError, FloatingPointError) as error:
        return {"status": "failed", "parameters": serializable(parameters),
                "error": str(error) if isinstance(error, CorpusError) else type(error).__name__,
                "completed_folds": results, "seconds": time.monotonic() - started}
    return {"status": "succeeded", "parameters": serializable(parameters), "folds": results,
            "mean": {key: float(np.mean([row["metrics"][key] for row in results]))
                     for key in METRICS},
            "std": {key: float(np.std([row["metrics"][key] for row in results]))
                    for key in METRICS}, "seconds": time.monotonic() - started}


def select_candidate(results: list) -> int:
    valid = [i for i, result in enumerate(results) if result["status"] == "succeeded"]
    if not valid:
        raise CorpusError("no_successful_candidates")
    return max(valid, key=lambda i: (results[i]["mean"]["f1"], results[i]["mean"]["roc_auc"],
                                    -results[i]["mean"]["false_positive_rate"], -i))


def validation_diagnostics(model, validation: Partition,
                           novel: np.ndarray) -> tuple[dict, np.ndarray, np.ndarray]:
    if isinstance(model, Pipeline) and isinstance(model.named_steps.get("scaler"), StandardScaler):
        snapshot = {"mean": model.named_steps["scaler"].mean_.copy(),
                    "var": model.named_steps["scaler"].var_.copy()}
    else:
        snapshot = None
    predicted = model.predict(validation.x)
    scores, kind = ranking_scores(model, validation.x)
    groups = {}
    for name, mask in (("novel_profile", novel), ("training_seen_profile", ~novel)):
        groups[name] = {"rows": int(mask.sum()), "metrics": validation_metrics(
            validation.y[mask], predicted[mask], scores[mask])
            if set(validation.y[mask]) == {0, 1} else None}
    if snapshot is not None:
        scaler = model.named_steps["scaler"]
        if not np.array_equal(scaler.mean_, snapshot["mean"]) or not np.array_equal(
                scaler.var_, snapshot["var"]):
            raise CorpusError("validation_modified_scaler")
    return {"metrics": validation_metrics(validation.y, predicted, scores), "score_kind": kind,
            "feature_profile_subgroups": groups}, predicted, scores


def importance(model, validation: Partition, repeats: int = REPEATS) -> dict:
    result = permutation_importance(model, validation.x, validation.y, scoring="f1",
                                    n_repeats=repeats, random_state=SEED, n_jobs=1)
    rows = [{"feature": name, "mean_f1_decrease": float(result.importances_mean[i]),
             "std_f1_decrease": float(result.importances_std[i]),
             "repeats": result.importances[i].tolist()}
            for i, name in enumerate(CONTRACT.names)]
    return {"partition": "validation", "scoring": "f1", "n_repeats": repeats,
            "seed": SEED, "ranking": sorted(rows, key=lambda row: -row["mean_f1_decrease"]),
            "used_for_feature_selection_or_retuning": False,
            "interpretation": "Model-specific marginal permutation diagnostic, not causal "
                              "importance; correlated signals can share or mask importance. "
                              "Repeat standard deviation is not a confidence interval."}


def candidate_digest(result: dict) -> str:
    return hashlib.sha256(json.dumps(result, sort_keys=True, allow_nan=False).encode()).hexdigest()


def run_tuning(root: Path, dataset_root: Path, corpus: Path, baseline_root: Path,
               workers: int = 2) -> dict:
    root, dataset_root, corpus, baseline_root = (private_path(p) for p in
                                               (root, dataset_root, corpus, baseline_root))
    if not 1 <= workers <= 4:
        raise CorpusError("search_workers_must_be_1_to_4")
    if any(root == source or source in root.parents or root in source.parents
           for source in (dataset_root, corpus, baseline_root)):
        raise CorpusError("tuning_output_must_be_separate")
    dataset, manifest, audit = load_release(dataset_root, corpus)
    train = load_partition(dataset_root, "train", dataset, manifest, audit)
    validation = load_partition(dataset_root, "validation", dataset, manifest, audit)
    baseline = verify_run(baseline_root)
    if baseline["protocol"]["dataset_sha256"] != sha256(dataset_root / "dataset.json"):
        raise CorpusError("baseline_dataset_mismatch")
    folds, fold_audit = grouped_folds(train)
    leakage, novel = leakage_audit(manifest, train, validation)
    models, candidates = search_candidates()
    protocol = {
        "format_version": 1, "task": "T22", "tuning_protocol_version": "1.0.0", "seed": SEED,
        "training_source_sha256": sha256(Path(__file__)),
        "baseline_source_sha256": sha256(Path(__file__).with_name("baselines.py")),
        "dataset_sha256": sha256(dataset_root / "dataset.json"),
        "baseline_report_sha256": sha256(baseline_root / "report.json"),
        "schema_version": CONTRACT.schema_version, "schema_fingerprint": CONTRACT.fingerprint,
        "train_rows": len(train.x), "validation_rows": len(validation.x),
        "cv": {"type": "StratifiedGroupKFold", "n_splits": FOLDS, "shuffle": True,
               "seed": SEED, "group_key": "frozen corpus group_id", "folds": fold_audit},
        "selection": "Max mean training-fold holdout F1; ties: ROC-AUC, lower FPR, earlier index.",
        "candidate_parameters": serializable(candidates), "candidate_zero": "T17 baseline",
        "preprocessing": "Refit inside each training fold; selected estimator refit on train only.",
        "workers": workers, "search_backend": "loky isolated processes",
        "native_threads_per_fit": 1,
        "importance": {"partition": "validation", "metric": "f1", "repeats": REPEATS,
                       "seed": SEED, "used_for_selection_or_retuning": False},
        "test_features_read": False, "calibration_or_threshold_tuning": False,
        "dependencies": {name: version(name) for name in PACKAGES},
    }
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(root, directory=True)
    with corpus_operation(root), threadpool_limits(limits=1):
        if (root / "lock.json").exists():
            raise CorpusError("tuning_run_already_complete")
        if (root / "protocol.json").exists():
            if read_private(root / "protocol.json") != protocol:
                raise CorpusError("tuning_protocol_changed_use_new_directory")
        else:
            if {p.name for p in root.iterdir()} != {".operation.lock"}:
                raise CorpusError("tuning_output_not_empty")
            write_private(root / "protocol.json", protocol, exclusive=True)
        cv_root = root / "candidates"
        cv_root.mkdir(exist_ok=True, mode=0o700)
        restrict_permissions(cv_root, directory=True)
        write_private(root / "leakage.json", leakage)
        reports, artifacts = {}, ["protocol.json", "leakage.json"]
        for name in MODEL_NAMES:
            choices = candidates[name]

            def calculate(index, name=name, choices=choices):
                path = cv_root / f"{name}-{index:03d}.json"
                if path.exists():
                    entry = read_private(path)
                    result = entry["result"]
                    if candidate_digest(result) != entry["sha256"]:
                        raise CorpusError("cached_candidate_changed")
                    if result["parameters"] != serializable(choices[index]):
                        raise CorpusError("cached_candidate_parameters_changed")
                    return result
                result = evaluate_candidate(models[name], choices[index], train, folds)
                write_private(path, {"result": result, "sha256": candidate_digest(result)},
                              exclusive=True)
                return result

            results = []
            print(f"Searching {name}: {len(choices)} candidates x {FOLDS} folds", flush=True)
            with joblib.parallel_config(backend="loky", n_jobs=workers,
                                        inner_max_num_threads=1):
                jobs = joblib.Parallel(return_as="generator", pre_dispatch=workers * 2,
                                       max_nbytes=None)(
                    joblib.delayed(calculate)(index) for index in range(len(choices)))
                for index, result in enumerate(jobs):
                    results.append(result)
                    value = result.get("mean", {}).get("f1")
                    print(f"{name} candidate={index + 1}/{len(choices)} "
                          f"status={result['status']} cv_f1={value}", flush=True)
            best = select_candidate(results)
            model = configured_model(models[name], choices[best])
            fit_audit = fit_checked(model, train)
            validation_result, predicted, scores = validation_diagnostics(model, validation, novel)
            scaler_check(model, train)
            feature_importance = importance(model, validation)
            scaler_check(model, train)
            save_model(root / f"{name}.joblib", model)
            restored = joblib.load(root / f"{name}.joblib")
            replay_scores, _ = ranking_scores(restored, validation.x)
            if (not np.array_equal(restored.predict(validation.x), predicted)
                or not np.array_equal(replay_scores, scores)):
                raise CorpusError("tuned_model_replay_mismatch")
            scaler_check(restored, train)
            t17 = baseline["models"][name]["validation_metrics"]
            comparison = {key: validation_result["metrics"][key] - t17[key] for key in METRICS}
            reports[name] = {
                "status": "succeeded", "candidate_count": len(results), "selected_index": best,
                "selected_parameters": serializable(choices[best]), "selected_cv": results[best],
                "baseline_cv": results[0], "candidate_failures": sum(
                    r["status"] != "succeeded" for r in results),
                "refit_audit": fit_audit, "validation": validation_result,
                "t17_validation": t17, "validation_delta_from_t17": comparison,
                "reload_prediction_and_score_match": True,
            }
            write_private(root / f"{name}-importance.json", feature_importance)
            write_private(root / f"{name}-comparison.json", reports[name])
            artifacts.extend([f"{name}.joblib", f"{name}-importance.json",
                              f"{name}-comparison.json"])
            print(f"Selected {name}: candidate={best} "
                  f"validation_f1={validation_result['metrics']['f1']:.4f}", flush=True)
        artifacts.extend(f"candidates/{p.name}" for p in sorted(cv_root.iterdir()))
        report = {"task": "T22", "status": "completed", "protocol": protocol,
                  "completed_at": datetime.now(UTC).isoformat(), "models": reports,
                  "artifacts": {name: sha256(root / name) for name in artifacts},
                  "deployment_model_selected": False,
                  "limits": ["Validation is a development set; no final test claim.",
                             "Importance is diagnostic; no feature removal or additional search.",
                             "Historical weak labels, corpus bias and extraction failures remain.",
                             "Recorded identity checks do not prove absence of all "
                             "near-duplicates."]}
        write_private(root / "report.json", report)
        write_private(root / "lock.json", {"report_sha256": sha256(root / "report.json")},
                      exclusive=True)
    return verify_tuning(root)


def verify_tuning(root: Path) -> dict:
    root = private_path(root)
    if sha256(root / "report.json") != read_private(root / "lock.json")["report_sha256"]:
        raise CorpusError("tuning_report_changed")
    report = read_private(root / "report.json")
    if (report["status"] != "completed" or set(report["models"]) != set(MODEL_NAMES)
        or report["protocol"]["test_features_read"]
        or report["protocol"]["schema_fingerprint"] != CONTRACT.fingerprint
        or read_private(root / "protocol.json") != report["protocol"]):
        raise CorpusError("invalid_tuning_manifest")
    expected = {"protocol.json", "leakage.json"}
    for model_name in MODEL_NAMES:
        row = report["models"][model_name]
        candidates = report["protocol"]["candidate_parameters"][model_name]
        index = row["selected_index"]
        if (row["status"] != "succeeded" or not row["reload_prediction_and_score_match"]
            or row["candidate_count"] != len(candidates) or not 0 <= index < len(candidates)
            or row["selected_parameters"] != candidates[index]
            or row["selected_cv"]["status"] != "succeeded"):
            raise CorpusError("invalid_selected_candidate")
        expected.update(f"{model_name}{suffix}" for suffix in
                        (".joblib", "-importance.json", "-comparison.json"))
        expected.update(f"candidates/{model_name}-{i:03d}.json" for i in range(len(candidates)))
        for metric in METRICS:
            value = row["validation"]["metrics"][metric]
            if not isinstance(value, (float, int)) or not 0 <= value <= 1:
                raise CorpusError("invalid_tuning_metric")
        importance_report = read_private(root / f"{model_name}-importance.json")
        if ({r["feature"] for r in importance_report["ranking"]} != set(CONTRACT.names)
            or len(importance_report["ranking"]) != 30
            or importance_report["n_repeats"] != report["protocol"]["importance"]["repeats"]):
            raise CorpusError("invalid_feature_importance_report")
    if set(report["artifacts"]) != expected:
        raise CorpusError("incomplete_tuning_artifacts")
    for name, digest in report["artifacts"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or sha256(root / path) != digest:
            raise CorpusError("tuning_artifact_changed")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, default=Path(".private/features/v1"))
    parser.add_argument("--corpus", type=Path, default=Path(".private/corpus/v1"))
    parser.add_argument("--baselines", type=Path, default=Path(".private/models/baselines/v1"))
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("action", choices=("run", "verify"))
    args = parser.parse_args()
    try:
        report = (run_tuning(args.root, args.dataset, args.corpus, args.baselines, args.workers)
                  if args.action == "run" else verify_tuning(args.root))
        metrics = {name: row["validation"]["metrics"]
                   for name, row in report["models"].items()}
        print(json.dumps({"status": report["status"], "models": metrics}, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        code = str(error) if isinstance(error, CorpusError) else type(error).__name__
        print(f"Tuning unavailable: {code}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
