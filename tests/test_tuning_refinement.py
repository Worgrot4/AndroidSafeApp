import json
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pytest

pytest.importorskip("sklearn")
from sklearn.exceptions import NotFittedError
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from test_baselines import inputs as inputs
from test_tuning import partition

from androidsafe import tuning
from androidsafe import tuning_refinement as refinement
from androidsafe.baselines import train_baselines
from androidsafe.corpus_sources import CorpusError, write_private
from androidsafe.model_preprocessing import COUNT_COLUMNS


def prior_from_baseline(baseline):
    _, recipes = tuning.search_candidates()
    return {"protocol": baseline["protocol"], "models": {
        name: {"selected_parameters": tuning.serializable(recipes[name][0]),
               "validation": {"metrics": row["validation_metrics"]},
               "t17_validation": row["validation_metrics"]}
        for name, row in baseline["models"].items()}}


def test_count_transform_preserves_flags_contract_order_and_input():
    x = partition().x
    before = x.copy()
    transformer = refinement.CountLog1p()
    with pytest.raises(NotFittedError):
        transformer.transform(x)
    result = transformer.fit_transform(x)
    counts = COUNT_COLUMNS
    flags = [i for i in range(30) if i not in counts]
    assert len(counts) == 9
    np.testing.assert_array_equal(x, before)
    np.testing.assert_array_equal(result[:, flags], x[:, flags])
    np.testing.assert_array_equal(result[:, counts], np.log1p(x[:, counts]))
    for invalid in (np.zeros((2, 29)), np.full((2, 30), np.nan), -np.ones((2, 30))):
        with pytest.raises(ValueError, match="invalid_count_transform"):
            transformer.fit(invalid)


def test_transformed_scaler_is_checked_against_fold_training_and_replays(tmp_path):
    train = partition()
    models, _ = tuning.search_candidates()
    model = Pipeline([("counts", refinement.CountLog1p()), ("scaler", StandardScaler()),
                      ("classifier", models["logistic_regression"].named_steps["classifier"])])
    audit = tuning.fit_checked(model, train)
    assert audit["scaler_fit_rows"] == len(train.x)
    expected = train.x.copy()
    expected[:, COUNT_COLUMNS] = np.log1p(expected[:, COUNT_COLUMNS])
    np.testing.assert_allclose(model.named_steps["scaler"].mean_, expected.mean(axis=0))
    path = tmp_path / "trusted.joblib"
    joblib.dump(model, path)
    restored = joblib.load(path)
    replay = subprocess.run([sys.executable, "-c",
                             "import joblib,sys; m=joblib.load(sys.argv[1]); "
                             "assert m.named_steps['counts'].n_features_in_ == 30", str(path)],
                            capture_output=True, text=True)
    assert replay.returncode == 0, replay.stderr
    np.testing.assert_array_equal(restored.predict(train.x), model.predict(train.x))
    tuning.scaler_check(restored, train)
    model.named_steps["scaler"].fit(np.concatenate([expected, expected + 10000]))
    with pytest.raises(CorpusError, match="training_only"):
        tuning.scaler_check(model, train)


@pytest.mark.parametrize(("f1", "fpr", "accepted"), [
    (.81, .09, True), (.81, .1, True), (.81, .11, False),
    (.8, .09, False), (.79, .09, False),
])
def test_stability_gate_requires_higher_f1_without_more_false_positives(f1, fpr, accepted):
    def result(f1, fpr):
        return {"status": "succeeded", "mean": {"f1": f1, "false_positive_rate": fpr}}
    assert refinement.stability_decision(result(f1, fpr), result(.8, .1)) is accepted
    assert not refinement.stability_decision({"status": "failed"}, result(.8, .1))
    with pytest.raises(CorpusError, match="incumbent_confirmation"):
        refinement.stability_decision(result(f1, fpr), {"status": "failed"})


def test_search_is_deterministic_retains_recipes_and_contains_transforms(inputs):
    dataset, corpus, baseline_root = inputs
    baseline = train_baselines(baseline_root, dataset, corpus)
    prior = prior_from_baseline(baseline)
    models, choices, incumbents = refinement.search_plan(prior)
    _, again, again_incumbents = refinement.search_plan(prior)
    assert tuning.serializable(choices) == tuning.serializable(again)
    assert incumbents == again_incumbents
    train = partition()
    old_models, old_choices = tuning.search_candidates()
    for name in tuning.MODEL_NAMES:
        old = tuning.configured_model(old_models[name], old_choices[name][0])
        current = tuning.configured_model(models[name], choices[name][incumbents[name]])
        old.fit(train.x, train.y)
        current.fit(train.x, train.y)
        np.testing.assert_array_equal(old.predict(train.x), current.predict(train.x))
        assert len(choices[name]) == len({json.dumps(tuning.serializable(p), sort_keys=True)
                                          for p in choices[name]})
        if name != "random_forest":
            assert any(isinstance(p["counts"], refinement.CountLog1p) for p in choices[name])


def test_refinement_freezes_before_validation_and_verifies_artifacts(inputs, monkeypatch):
    dataset, corpus, baseline_root = inputs
    baseline = train_baselines(baseline_root, dataset, corpus)
    prior = prior_from_baseline(baseline)
    prior_root = baseline_root.parent / "prior"
    prior_root.mkdir()
    write_private(prior_root / "report.json", prior)
    monkeypatch.setattr(refinement, "verify_tuning", lambda root: prior)
    models, choices, incumbents = refinement.search_plan(prior)
    assert all(i == 0 for i in incumbents.values())
    monkeypatch.setattr(refinement, "search_plan", lambda prior: (
        models, {name: rows[:1] for name, rows in choices.items()}, incumbents))
    root = baseline_root.parent / "refined"
    original_load = refinement.load_partition
    interrupted = []

    def guarded_load(path, name, *args):
        assert name != "test"
        if name == "validation":
            selections = json.loads((root / "selection.json").read_text())
            assert set(selections) == set(tuning.MODEL_NAMES)
            if not interrupted:
                interrupted.append(True)
                raise RuntimeError("Synthetic interruption after selection freeze")
        return original_load(path, name, *args)

    monkeypatch.setattr(refinement, "load_partition", guarded_load)
    original_open = Path.open

    def guard(path, *args, **kwargs):
        assert path.name != "test.csv"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guard)
    with pytest.raises(RuntimeError, match="after selection freeze"):
        refinement.run_refinement(root, dataset, corpus, prior_root, workers=1)
    assert not (root / "lock.json").exists()
    cached = (root / "candidates/random_forest-000.json").read_bytes()
    report = refinement.run_refinement(root, dataset, corpus, prior_root, workers=1)
    assert (root / "candidates/random_forest-000.json").read_bytes() == cached
    assert refinement.verify_refinement(root) == report
    assert all(not row["selection"]["changed_from_prior"] for row in report["models"].values())
    assert all(row["reload_prediction_and_score_match"] for row in report["models"].values())
    with pytest.raises(CorpusError, match="already_complete"):
        refinement.run_refinement(root, dataset, corpus, prior_root, workers=1)
    (root / "candidates/random_forest-000.json").write_text('{}')
    with pytest.raises(CorpusError, match="artifact_changed"):
        refinement.verify_refinement(root)


def test_refinement_cache_rejects_modified_metrics(tmp_path):
    train = partition()
    folds, _ = tuning.grouped_folds(train, 3)
    models, choices = tuning.search_candidates()
    directory = tmp_path / ".private"
    directory.mkdir()
    path = directory / "cv.json"
    first = refinement.cached_cv(path, models["rbf_svm"], choices["rbf_svm"][0], train, folds)
    replay = refinement.cached_cv(path, models["rbf_svm"], choices["rbf_svm"][0], train, folds)
    assert replay == first
    entry = json.loads(path.read_text())
    entry["result"]["mean"]["f1"] = .123
    path.write_text(json.dumps(entry))
    with pytest.raises(CorpusError, match="candidate_changed"):
        refinement.cached_cv(path, models["rbf_svm"], choices["rbf_svm"][0], train, folds)
