"""Fixed T22 follow-up search; selection and stability checks use training only."""

import argparse
import json
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
from sklearn.model_selection import ParameterGrid, ParameterSampler
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from androidsafe.baselines import (
    MODEL_NAMES,
    PACKAGES,
    SEED,
    load_partition,
    load_release,
    make_models,
    ranking_scores,
    save_model,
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
from androidsafe.model_preprocessing import CountLog1p
from androidsafe.permissions import restrict_permissions
from androidsafe.tuning import (
    METRICS,
    candidate_digest,
    configured_model,
    evaluate_candidate,
    fit_checked,
    grouped_folds,
    importance,
    leakage_audit,
    scaler_check,
    select_candidate,
    serializable,
    validation_diagnostics,
    verify_tuning,
)

CONFIRMATION_SEED = 137


def search_plan(prior: dict) -> tuple[dict, dict, dict]:
    """Declare all candidates without consulting validation outcomes or importances."""
    models = make_models()
    for name in MODEL_NAMES:
        if name == "random_forest":
            continue
        original = models[name]
        classifier = (original.named_steps["classifier"]
                      if isinstance(original, Pipeline) else original)
        models[name] = Pipeline([
            ("counts", "passthrough"),
            ("scaler", StandardScaler() if name != "gaussian_nb" else "passthrough"),
            ("classifier", classifier),
        ])
    spaces = {
        "random_forest": {
            "n_estimators": [400, 800], "max_depth": [None, 24, 48],
            "min_samples_leaf": [1, 2, 3], "min_samples_split": [2, 4],
            "max_features": ["sqrt", .33, .5, .75, 1.],
            "class_weight": [None, "balanced_subsample"],
            "criterion": ["gini", "entropy"], "max_samples": [None, .9],
        },
        "rbf_svm": {
            "counts": ["passthrough", CountLog1p()],
            "classifier__C": [.1, .3, 1., 3., 10., 30., 100., 300., 1000.],
            "classifier__gamma": ["scale", .003, .01, .03, .1, .3, 1.],
            "classifier__class_weight": [None, "balanced"],
        },
        "gaussian_nb": {
            "counts": ["passthrough", CountLog1p()],
            "scaler": ["passthrough", StandardScaler()],
            "classifier__var_smoothing": np.logspace(-14, -1, 14).tolist(),
        },
        "logistic_regression": {
            "counts": ["passthrough", CountLog1p()],
            "classifier__C": np.logspace(-4, 4, 9).tolist(),
            "classifier__class_weight": [None, "balanced"],
        },
    }
    baselines = {
        "random_forest": {"n_estimators": 200},
        "rbf_svm": {"classifier__C": 1., "classifier__gamma": "scale",
                    "classifier__class_weight": None},
        "gaussian_nb": {"classifier__var_smoothing": 1e-9},
        "logistic_regression": {"classifier__C": 1., "classifier__class_weight": None},
    }
    candidates, incumbents = {}, {}
    for name in MODEL_NAMES:
        incumbent = dict(prior["models"][name]["selected_parameters"])
        # Only the original runner's explicit scaler encoding is supported, never arbitrary code.
        if isinstance(incumbent.get("scaler"), dict):
            encoded = incumbent["scaler"]
            if encoded != serializable(StandardScaler()):
                raise CorpusError("unsupported_prior_scaler")
            incumbent["scaler"] = StandardScaler()
        sampled = (list(ParameterSampler(spaces[name], n_iter=32 if name == "random_forest"
                                         else 48, random_state=SEED))
                   if name in ("random_forest", "rbf_svm") else list(ParameterGrid(spaces[name])))
        # Fill every searched parameter from the recipe so semantically identical candidates dedupe.
        keys = set(spaces[name]) | set(baselines[name]) | set(incumbent)
        defaults = {key: models[name].get_params()[key] for key in keys}
        seen, choices = {}, []
        for index, params in enumerate([baselines[name], incumbent, *sampled]):
            full = {**defaults, **params}
            key = json.dumps(serializable(full), sort_keys=True)
            if key not in seen:
                seen[key] = len(choices)
                choices.append(full)
            if index == 1:
                incumbents[name] = seen[key]
        candidates[name] = choices
    return models, candidates, incumbents


def stability_decision(challenger: dict, incumbent: dict) -> bool:
    """Training-only gate; a proposed change must improve F1 without increasing mean FPR."""
    if challenger["status"] != "succeeded":
        return False
    if incumbent["status"] != "succeeded":
        raise CorpusError("incumbent_confirmation_failed")
    return (challenger["mean"]["f1"] > incumbent["mean"]["f1"]
            and challenger["mean"]["false_positive_rate"]
            <= incumbent["mean"]["false_positive_rate"])


def cached_cv(path, model, parameters, train, folds):
    if path.exists():
        entry = read_private(path)
        if (entry["sha256"] != candidate_digest(entry["result"])
            or entry["result"]["parameters"] != serializable(parameters)):
            raise CorpusError("cached_refinement_candidate_changed")
        return entry["result"]
    result = evaluate_candidate(model, parameters, train, folds)
    write_private(path, {"result": result, "sha256": candidate_digest(result)}, exclusive=True)
    return result


def run_refinement(root: Path, dataset_root: Path, corpus: Path, prior_root: Path,
                   workers: int = 2) -> dict:
    root, dataset_root, corpus, prior_root = (private_path(p) for p in
                                            (root, dataset_root, corpus, prior_root))
    if not 1 <= workers <= 4:
        raise CorpusError("search_workers_must_be_1_to_4")
    for source in (dataset_root, corpus, prior_root):
        if root == source or root in source.parents or source in root.parents:
            raise CorpusError("refinement_output_must_be_separate")
    prior = verify_tuning(prior_root)
    dataset, manifest, audit = load_release(dataset_root, corpus)
    if prior["protocol"]["dataset_sha256"] != sha256(dataset_root / "dataset.json"):
        raise CorpusError("prior_dataset_mismatch")
    train = load_partition(dataset_root, "train", dataset, manifest, audit)
    folds, fold_audit = grouped_folds(train)
    confirmation, confirmation_audit = grouped_folds(train, seed=CONFIRMATION_SEED)
    models, choices, incumbents = search_plan(prior)
    protocol = {
        "task": "T22", "protocol_version": "2.0.0", "seed": SEED,
        "source_sha256": {p.name: sha256(p) for p in (
            Path(__file__), Path(__file__).with_name("tuning.py"),
            Path(__file__).with_name("baselines.py"),
            Path(__file__).with_name("model_preprocessing.py"))},
        "prior_report_sha256": sha256(prior_root / "report.json"),
        "dataset_sha256": sha256(dataset_root / "dataset.json"),
        "schema_fingerprint": CONTRACT.fingerprint,
        "train_rows": len(train.x),
        "validation_rows": audit["by_partition"]["validation"]["successful"],
        "search": {"fold_seed": SEED, "folds": fold_audit,
                   "candidates": serializable(choices), "incumbent_indexes": incumbents,
                   "objective": "Mean training-fold holdout F1; ties ROC-AUC, lower FPR, index."},
        "confirmation": {"fold_seed": CONFIRMATION_SEED, "folds": confirmation_audit,
                         "gate": "Challenger F1 strictly higher and FPR no higher than incumbent; "
                                 "otherwise retain incumbent. No replacement challenger search.",
                         "scope": "Training-only stability/selection check, not independent "
                                  "evaluation or nested CV."},
        "preprocessing": "Optional fixed log1p of nine count columns; independent scaler and "
                         "estimator fitted inside each training fold; no new feature columns.",
        "validation": "Read only after all four selections are frozen; reporting/importance only.",
        "prior_validation_already_seen": True,
        "test_features_read": False, "calibration_or_threshold_tuning": False,
        "importance": {"repeats": 10, "seed": SEED, "metric": "f1", "partition": "validation"},
        "workers": workers, "backend": "loky", "native_threads_per_fit": 1,
        "dependencies": {name: version(name) for name in PACKAGES},
    }
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(root, directory=True)
    with corpus_operation(root), threadpool_limits(limits=1):
        if (root / "lock.json").exists():
            raise CorpusError("refinement_already_complete")
        if (root / "protocol.json").exists():
            if read_private(root / "protocol.json") != protocol:
                raise CorpusError("refinement_protocol_changed_use_new_directory")
        else:
            if {p.name for p in root.iterdir()} != {".operation.lock"}:
                raise CorpusError("refinement_output_not_empty")
            write_private(root / "protocol.json", protocol, exclusive=True)
        for name in ("candidates", "confirmation"):
            directory = root / name
            directory.mkdir(mode=0o700, exist_ok=True)
            restrict_permissions(directory, directory=True)
        selections = {}
        for name in MODEL_NAMES:
            print(f"Searching {name}: {len(choices[name])} candidates x 5 training folds",
                  flush=True)
            results = []
            with joblib.parallel_config(backend="loky", n_jobs=workers, inner_max_num_threads=1):
                jobs = joblib.Parallel(return_as="generator", pre_dispatch=workers * 2,
                                       max_nbytes=None)(
                    joblib.delayed(cached_cv)(root / "candidates" / f"{name}-{i:03d}.json",
                                             models[name], parameters, train, folds)
                    for i, parameters in enumerate(choices[name]))
                for i, result in enumerate(jobs):
                    results.append(result)
                    print(f"{name} candidate={i + 1}/{len(choices[name])} "
                          f"status={result['status']} cv_f1={result.get('mean', {}).get('f1')}",
                          flush=True)
            best, incumbent = select_candidate(results), incumbents[name]
            checks = {}
            for i in sorted({best, incumbent}):
                checks[str(i)] = cached_cv(root / "confirmation" / f"{name}-{i:03d}.json",
                                          models[name], choices[name][i], train, confirmation)
            accepted = best != incumbent and stability_decision(checks[str(best)],
                                                               checks[str(incumbent)])
            if checks[str(incumbent)]["status"] != "succeeded":
                raise CorpusError("incumbent_confirmation_failed")
            selected = best if accepted else incumbent
            selections[name] = {
                "search_best_index": best, "incumbent_index": incumbent,
                "selected_index": selected, "changed_from_prior": accepted,
                "candidate_count": len(results),
                "failed_candidates": sum(r["status"] != "succeeded" for r in results),
                "selected_parameters": serializable(choices[name][selected]),
                "selected_search_cv": results[selected], "incumbent_search_cv": results[incumbent],
                "confirmation": checks,
            }
            print(f"Frozen {name}: index={selected} changed_from_prior={accepted}", flush=True)
        # Freeze every decision before loading this run's validation matrix.
        if (root / "selection.json").exists():
            if read_private(root / "selection.json") != selections:
                raise CorpusError("refinement_selection_changed")
        else:
            write_private(root / "selection.json", selections, exclusive=True)
        print("All four selections frozen; loading validation for reporting only", flush=True)
        validation = load_partition(dataset_root, "validation", dataset, manifest, audit)
        leakage, novel = leakage_audit(manifest, train, validation)
        write_private(root / "leakage.json", leakage)
        reports = {}
        for name in MODEL_NAMES:
            selected = selections[name]["selected_index"]
            model = configured_model(models[name], choices[name][selected])
            refit = fit_checked(model, train)
            metrics, predicted, scores = validation_diagnostics(model, validation, novel)
            feature_importance = importance(model, validation)
            scaler_check(model, train)
            save_model(root / f"{name}.joblib", model)
            restored = joblib.load(root / f"{name}.joblib")
            replay_scores, _ = ranking_scores(restored, validation.x)
            if (not np.array_equal(restored.predict(validation.x), predicted)
                or not np.array_equal(replay_scores, scores)):
                raise CorpusError("refined_model_replay_mismatch")
            scaler_check(restored, train)
            previous = prior["models"][name]["validation"]["metrics"]
            t17 = prior["models"][name]["t17_validation"]
            reports[name] = {
                "status": "succeeded", "selection": selections[name], "refit_audit": refit,
                "validation": metrics, "previous_validation": previous, "t17_validation": t17,
                "validation_delta_from_previous": {k: metrics["metrics"][k] - previous[k]
                                                   for k in METRICS},
                "reload_prediction_and_score_match": True,
            }
            write_private(root / f"{name}-importance.json", feature_importance)
            write_private(root / f"{name}-comparison.json", reports[name])
            print(f"Reported {name}: validation_f1={metrics['metrics']['f1']:.4f}", flush=True)
        artifacts = ["protocol.json", "selection.json", "leakage.json"]
        for name in MODEL_NAMES:
            artifacts.extend(f"{name}{suffix}" for suffix in
                             (".joblib", "-importance.json", "-comparison.json"))
        for directory in ("candidates", "confirmation"):
            artifacts.extend(f"{directory}/{p.name}" for p in sorted((root / directory).iterdir()))
        report = {
            "task": "T22", "status": "completed", "protocol": protocol, "models": reports,
            "completed_at": datetime.now(UTC).isoformat(),
            "artifacts": {name: sha256(root / name) for name in artifacts},
            "deployment_model_selected": False,
            "limits": ["Repeated development; prior validation results were already seen.",
                       "Search and confirmation CV are selection diagnostics, not unbiased "
                       "performance estimates or independent/nested evaluation.",
                       "Weak labels, corpus bias, feature collisions and unrecorded related "
                       "APKs remain; no final test performance or deployment claim.",
                       "Confirmation FPR gate does not guarantee non-regression on unseen data."],
        }
        write_private(root / "report.json", report)
        write_private(root / "lock.json", {"report_sha256": sha256(root / "report.json")},
                      exclusive=True)
    return verify_refinement(root)


def verify_refinement(root: Path) -> dict:
    root = private_path(root)
    if sha256(root / "report.json") != read_private(root / "lock.json")["report_sha256"]:
        raise CorpusError("refinement_report_changed")
    report = read_private(root / "report.json")
    protocol = report["protocol"]
    if (report["status"] != "completed" or protocol["protocol_version"] != "2.0.0"
        or protocol["test_features_read"] or set(report["models"]) != set(MODEL_NAMES)
        or protocol["schema_fingerprint"] != CONTRACT.fingerprint
        or read_private(root / "protocol.json") != protocol):
        raise CorpusError("invalid_refinement_report")
    selections = read_private(root / "selection.json")
    expected = {"protocol.json", "selection.json", "leakage.json"}
    for name in MODEL_NAMES:
        row = report["models"][name]
        selection = row["selection"]
        candidates = protocol["search"]["candidates"][name]
        selected = selection["selected_index"]
        if (row["status"] != "succeeded" or not row["reload_prediction_and_score_match"]
            or selection != selections[name] or not 0 <= selected < len(candidates)
            or selection["selected_parameters"] != candidates[selected]
            or selection["candidate_count"] != len(candidates)
            or selection["incumbent_index"] != protocol["search"]["incumbent_indexes"][name]):
            raise CorpusError("invalid_refinement_selection")
        best, incumbent = selection["search_best_index"], selection["incumbent_index"]
        checks = selection["confirmation"]
        accepted = (best != incumbent and stability_decision(checks[str(best)],
                                                            checks[str(incumbent)]))
        if (selection["changed_from_prior"] != accepted
            or selected != (best if accepted else incumbent)):
            raise CorpusError("refinement_gate_mismatch")
        expected.update(f"candidates/{name}-{i:03d}.json" for i in range(len(candidates)))
        expected.update(f"confirmation/{name}-{i:03d}.json" for i in {best, incumbent})
        expected.update(f"{name}{suffix}" for suffix in
                        (".joblib", "-importance.json", "-comparison.json"))
        for metric in METRICS:
            value = row["validation"]["metrics"][metric]
            if not isinstance(value, (int, float)) or not 0 <= value <= 1:
                raise CorpusError("invalid_refinement_metric")
        feature_importance = read_private(root / f"{name}-importance.json")
        if (len(feature_importance["ranking"]) != 30
            or {r["feature"] for r in feature_importance["ranking"]} != set(CONTRACT.names)
            or feature_importance["n_repeats"] != protocol["importance"]["repeats"]):
            raise CorpusError("invalid_refinement_importance")
    if set(report["artifacts"]) != expected:
        raise CorpusError("incomplete_refinement_artifacts")
    for name, digest in report["artifacts"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or sha256(root / path) != digest:
            raise CorpusError("refinement_artifact_changed")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, default=Path(".private/features/v1"))
    parser.add_argument("--corpus", type=Path, default=Path(".private/corpus/v1"))
    parser.add_argument("--prior", type=Path, default=Path(".private/models/tuning/v1"))
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("action", choices=("run", "verify"))
    args = parser.parse_args()
    try:
        report = (run_refinement(args.root, args.dataset, args.corpus, args.prior, args.workers)
                  if args.action == "run" else verify_refinement(args.root))
        print(json.dumps({"status": report["status"], "models": {
            name: row["validation"]["metrics"] for name, row in report["models"].items()}}))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        code = str(error) if isinstance(error, CorpusError) else type(error).__name__
        print(f"Refinement unavailable: {code}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
