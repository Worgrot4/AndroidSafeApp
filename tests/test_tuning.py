import json
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("sklearn")
from test_baselines import inputs as inputs

from androidsafe import tuning
from androidsafe.baselines import Partition, train_baselines
from androidsafe.corpus_sources import CorpusError
from androidsafe.feature_schema import CONTRACT


def partition(n=24):
    x = np.zeros((n, 30))
    x[:, 0] = np.arange(n) % 2
    x[:, 20] = np.arange(n)
    return Partition(x, np.arange(n) % 2, tuple(f"hash-{i}" for i in range(n)),
                     tuple(f"group-{i // 2}" for i in range(n)))


def test_grouped_cv_partitions_training_without_group_overlap():
    train = partition()
    folds, audit = tuning.grouped_folds(train, 3)
    seen = []
    for fit, holdout in folds:
        assert not set(train.groups[i] for i in fit) & set(train.groups[i] for i in holdout)
        seen.extend(holdout)
    assert sorted(seen) == list(range(len(train.x)))
    assert all(row["group_overlap"] == 0 for row in audit)


def test_all_searches_include_baselines_and_are_deterministic():
    _, candidates = tuning.search_candidates()
    _, again = tuning.search_candidates()
    assert tuning.serializable(candidates) == tuning.serializable(again)
    assert candidates["rbf_svm"][0]["classifier__C"] == 1
    assert candidates["random_forest"][0]["n_estimators"] == 200
    assert candidates["gaussian_nb"][0]["scaler"] == "passthrough"
    assert candidates["logistic_regression"][0]["classifier__C"] == 1
    assert len(candidates["random_forest"]) <= 17
    assert len(candidates["rbf_svm"]) <= 25


def test_scalers_are_deep_cloned_for_each_candidate_and_fold():
    models, candidates = tuning.search_candidates()
    params = next(p for p in candidates["gaussian_nb"] if p["scaler"] != "passthrough")
    a = tuning.configured_model(models["gaussian_nb"], params)
    b = tuning.configured_model(models["gaussian_nb"], params)
    assert a.named_steps["scaler"] is not b.named_steps["scaler"]
    train = partition()
    tuning.fit_checked(a, train)
    assert not hasattr(b.named_steps["scaler"], "mean_")
    assert a.named_steps["scaler"].n_samples_seen_ == len(train.x)


def test_parameter_selection_uses_cv_scores_and_predeclared_ties_only():
    rows = [{"status": "succeeded", "mean": {"f1": .8, "roc_auc": .9,
                                               "false_positive_rate": fpr}}
            for fpr in (.1, .05)]
    rows.append({"status": "failed"})
    assert tuning.select_candidate(rows) == 1
    rows[0]["mean"]["f1"] = .81
    assert tuning.select_candidate(rows) == 0


def test_feature_collisions_are_reported_without_relabeling_or_repartitioning():
    train = partition(12)
    validation = Partition(train.x[:4].copy(), 1 - train.y[:4],
                           tuple(f"v-{i}" for i in range(4)),
                           tuple(f"vg-{i}" for i in range(4)))
    manifest = {"records": [{"sha256": h, "group_id": g, "partition": p}
                            for part, p in ((train, "train"), (validation, "validation"))
                            for h, g in zip(part.hashes, part.groups, strict=True)]}
    audit, novel = tuning.leakage_audit(manifest, train, validation)
    assert not novel.any()
    assert audit["shared_train_validation_feature_profiles"] == 4
    assert audit["shared_profiles_with_conflicting_weak_labels"] == 4
    assert audit["test_features_read"] is False
    manifest["records"][-1]["group_id"] = train.groups[0]
    with pytest.raises(CorpusError, match="cross_partition_leakage"):
        tuning.leakage_audit(manifest, train, validation)


def test_cv_fits_only_fold_training_rows_and_collects_six_metrics():
    train = partition()
    folds, _ = tuning.grouped_folds(train, 3)
    models, candidates = tuning.search_candidates()
    result = tuning.evaluate_candidate(models["rbf_svm"], candidates["rbf_svm"][0], train, folds)
    assert result["status"] == "succeeded"
    assert set(result["mean"]) == set(tuning.METRICS)
    fitted_rows = [r["fit_audit"]["scaler_fit_rows"] for r in result["folds"]]
    assert fitted_rows == [len(f) for f, _ in folds]
    altered = dict(result)
    altered["seconds"] += 1
    assert tuning.candidate_digest(result) != tuning.candidate_digest(altered)


def test_tuning_resume_guard_importance_and_sealed_artifacts(inputs, monkeypatch):
    dataset_root, corpus, baseline_root = inputs
    train_baselines(baseline_root, dataset_root, corpus)
    models, choices = tuning.search_candidates()
    monkeypatch.setattr(tuning, "search_candidates", lambda: (models, {n: c[:1]
                                                                      for n, c in choices.items()}))
    monkeypatch.setattr(tuning, "FOLDS", 2)
    monkeypatch.setattr(tuning, "REPEATS", 1)
    original_importance = tuning.importance
    calls = []

    def importance(model, validation):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("Synthetic interruption after saving CV candidates")
        return original_importance(model, validation, repeats=1)

    monkeypatch.setattr(tuning, "importance", importance)
    root = baseline_root.parent / "tuned"
    with pytest.raises(RuntimeError, match="interruption"):
        tuning.run_tuning(root, dataset_root, corpus, baseline_root, workers=1)
    assert not (root / "lock.json").exists()
    cached_path = root / "candidates/random_forest-000.json"
    cached = cached_path.read_bytes()
    original_open = Path.open

    def guard(path, *args, **kwargs):
        assert path.name != "test.csv", "Held-out test file must stay closed"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guard)
    report = tuning.run_tuning(root, dataset_root, corpus, baseline_root, workers=1)
    assert cached_path.read_bytes() == cached
    assert report["status"] == "completed"
    assert report["protocol"]["test_features_read"] is False
    assert all(row["reload_prediction_and_score_match"] for row in report["models"].values())
    assert tuning.verify_tuning(root) == report
    for name in tuning.MODEL_NAMES:
        importance_data = json.loads((root / f"{name}-importance.json").read_text())
        assert len(importance_data["ranking"]) == len(CONTRACT.names)
        assert importance_data["used_for_feature_selection_or_retuning"] is False
    with pytest.raises(CorpusError, match="already_complete"):
        tuning.run_tuning(root, dataset_root, corpus, baseline_root, workers=1)
    (root / "rbf_svm-importance.json").write_text('{}')
    with pytest.raises((CorpusError, KeyError)):
        tuning.verify_tuning(root)


def test_parallel_warning_capture_is_process_isolated():
    import os
    import warnings

    import joblib
    from sklearn.exceptions import ConvergenceWarning

    class SyntheticFit:
        def __init__(self, should_warn):
            self.should_warn = should_warn

        def fit(self, x, y):
            if self.should_warn:
                warnings.warn("Synthetic nonconvergence", ConvergenceWarning, stacklevel=2)
            return self

    def fit_one(should_warn):
        try:
            return tuning.fit_checked(SyntheticFit(should_warn), partition())
        except CorpusError as error:
            return {"error": str(error), "fit_process_id": os.getpid()}

    with joblib.parallel_config(backend="loky", n_jobs=2, inner_max_num_threads=1):
        bad, good = joblib.Parallel(max_nbytes=None)(
            joblib.delayed(fit_one)(should_warn) for should_warn in (True, False))
    assert bad["error"] == "candidate_did_not_converge"
    assert good["training_only_scaler_passed"] is True
    assert all(row["fit_process_id"] != os.getpid() for row in (bad, good))
