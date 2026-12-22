import csv
import hashlib
import json
import warnings
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip("sklearn")
from sklearn.exceptions import ConvergenceWarning
from sklearn.pipeline import Pipeline

from androidsafe.baselines import (
    MODEL_NAMES,
    Partition,
    load_partition,
    load_release,
    make_models,
    ranking_scores,
    scaler_audit,
    train_baselines,
    validation_metrics,
    verify_run,
)
from androidsafe.corpus_sources import CorpusError, write_private
from androidsafe.feature_dataset import COLUMNS, sha256
from androidsafe.feature_schema import CONTRACT


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.fixture
def inputs(tmp_path):
    dataset_root = tmp_path / ".private/features/v1"
    corpus = tmp_path / ".private/corpus/v1"
    dataset_root.mkdir(parents=True)
    corpus.mkdir(parents=True)
    records = []
    for partition, count in (("train", 20), ("validation", 6), ("test", 4)):
        rows = []
        for i in range(count):
            key = digest(f"{partition}-{i}")
            label = "malicious" if i % 2 else "benign"
            row = {"sha256": key, "label": label, "label_kind": "weak_vt_proxy",
                   "partition": partition, "group_id": hashlib.sha256(key.encode()).hexdigest(),
                   "package_name": f"example.{partition}.{i}",
                   "primary_dex_sha256": digest(f"dex-{partition}-{i}")}
            features = [i % 2] * 20 + [i if partition == "train" else i + 10000] * 9 + [0]
            rows.append([row[name] for name in COLUMNS[:5]] + features)
            records.append(row)
        with (dataset_root / f"{partition}.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(COLUMNS)
            writer.writerows(rows)
    manifest = {"corpus_version": "1.0.0", "records": records, "policy": {}, "summary": {}}
    write_private(corpus / "manifest.json", manifest)
    write_private(corpus / "lock.json", {
        "corpus_version": "1.0.0", "summary": {},
        "manifest_sha256": sha256(corpus / "manifest.json"),
        "policy_sha256": hashlib.sha256(b"{}").hexdigest(),
    })
    write_private(dataset_root / "audit.json", {"by_partition": {
        name: {"successful": count} for name, count in (("train", 20), ("validation", 6),
                                                      ("test", 4))}})
    (dataset_root / "failures.jsonl").write_text("")
    dataset = {"format_version": 1, "dataset_version": "1.0.0", "corpus_version": "1.0.0",
               "schema_version": CONTRACT.schema_version,
               "schema_fingerprint": CONTRACT.fingerprint,
               "corpus_manifest_sha256": sha256(corpus / "manifest.json"),
               "corpus_lock_sha256": sha256(corpus / "lock.json"), "columns": list(COLUMNS),
               "artifacts": {name: sha256(dataset_root / name) for name in
                             ("train.csv", "validation.csv", "test.csv", "audit.json",
                              "failures.jsonl")}}
    write_private(dataset_root / "dataset.json", dataset)
    write_private(dataset_root / "lock.json", {
        "dataset_sha256": sha256(dataset_root / "dataset.json")})
    return dataset_root, corpus, tmp_path / ".private/models/run1"


def test_all_four_fixed_recipes_and_only_svm_lr_scaled():
    models = make_models()
    assert tuple(models) == MODEL_NAMES
    assert models["random_forest"].n_estimators == 200
    assert models["random_forest"].random_state == 42
    assert isinstance(models["rbf_svm"], Pipeline)
    assert models["rbf_svm"].named_steps["classifier"].kernel == "rbf"
    assert isinstance(models["logistic_regression"], Pipeline)
    assert not isinstance(models["gaussian_nb"], Pipeline)


def test_training_never_opens_test_and_persisted_models_replay(inputs, monkeypatch):
    dataset_root, corpus, output = inputs
    original_open = Path.open
    opened = []

    def guard(path, *args, **kwargs):
        opened.append(path)
        assert path.name != "test.csv", "T17 must not read the held-out test file"
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guard)
    report = train_baselines(output, dataset_root, corpus)
    assert report["protocol"]["train_rows"] == 20
    assert report["protocol"]["validation_rows"] == 6
    assert report["protocol"]["test_partition_read"] is False
    assert all(model["serialized_prediction_replay_passed"] for model in report["models"].values())
    audit = json.loads((output / "scaler-audit.json").read_text())
    assert audit["rbf_svm"]["fitted_rows"] == 20
    assert audit["logistic_regression"]["fitted_rows"] == 20
    assert audit["rbf_svm"]["mean"][20] == 9.5
    assert audit["random_forest"] is None and audit["gaussian_nb"] is None
    assert len(report["protocol"]["feature_names"]) == 30
    assert verify_run(output) == report
    assert any(path.name == "train.csv" for path in opened)
    with pytest.raises(CorpusError, match="run_exists"):
        train_baselines(output, dataset_root, corpus)
    with (output / "rbf_svm.joblib").open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(CorpusError, match="artifact_changed"):
        verify_run(output)


def test_reserved_test_loader_rejected_before_any_read(inputs, monkeypatch):
    dataset_root, _, _ = inputs
    monkeypatch.setattr(Path, "open", lambda *a, **k: pytest.fail("No file should be opened"))
    with pytest.raises(CorpusError, match="reserved"):
        load_partition(dataset_root, "test", {}, {}, {})


def test_feature_partition_and_schema_tampering_rejected(inputs):
    dataset_root, corpus, _ = inputs
    dataset, manifest, audit = load_release(dataset_root, corpus)
    with (dataset_root / "train.csv").open("a") as stream:
        stream.write("changed\n")
    with pytest.raises(CorpusError, match="partition_changed"):
        load_partition(dataset_root, "train", dataset, manifest, audit)
    dataset["schema_fingerprint"] = "0" * 64
    write_private(dataset_root / "dataset.json", dataset)
    write_private(dataset_root / "lock.json", {
        "dataset_sha256": sha256(dataset_root / "dataset.json")})
    with pytest.raises(CorpusError, match="incompatible"):
        load_release(dataset_root, corpus)


def test_scaler_leakage_audit_rejects_validation_in_fit():
    model = make_models()["logistic_regression"]
    x = np.array([[0.] * 30, [1.] * 30])
    train = Partition(x, np.array([0, 1]), (), ())
    model.fit(np.vstack([x, np.full((1, 30), 10000.)]), np.array([0, 1, 1]))
    with pytest.raises(CorpusError, match="training_only"):
        scaler_audit(model, train)


def test_validation_metric_orientation_and_fpr():
    y = np.array([0, 0, 1, 1])
    predicted = np.array([0, 1, 0, 1])
    scores = np.array([.1, .7, .3, .9])
    metrics = validation_metrics(y, predicted, scores)
    assert metrics["confusion_matrix"] == {"tn": 1, "fp": 1, "fn": 1, "tp": 1}
    assert metrics["false_positive_rate"] == .5
    assert metrics["roc_auc"] == .75
    assert metrics["precision"] == metrics["recall"] == metrics["f1"] == .5


def test_nonconverged_fit_cannot_publish_complete_run(inputs, monkeypatch):
    dataset_root, corpus, output = inputs
    models = make_models()

    def bad_fit(*args):
        warnings.warn("Synthetic convergence failure", ConvergenceWarning, stacklevel=2)

    monkeypatch.setattr(models["random_forest"], "fit", bad_fit)
    monkeypatch.setattr("androidsafe.baselines.make_models", lambda: models)
    with pytest.raises(CorpusError, match="did_not_converge"):
        train_baselines(output, dataset_root, corpus)
    assert not (output / "lock.json").exists()


def test_score_orientation_is_explicit_and_nonfinite_values_fail():
    class BadModel:
        classes_ = np.array([0, 1])

        def decision_function(self, x):
            return np.full(len(x), np.nan)

    with pytest.raises(CorpusError, match="invalid_validation_scores"):
        ranking_scores(BadModel(), np.zeros((2, 30)))
    model = BadModel()
    model.classes_ = np.array([1, 0])
    with pytest.raises(CorpusError, match="unexpected_classifier_classes"):
        ranking_scores(model, np.zeros((2, 30)))
