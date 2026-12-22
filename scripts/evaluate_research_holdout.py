"""Score the frozen v2 test partition with a model selected on validation."""

import csv
from pathlib import Path

import joblib
import numpy as np

from androidsafe.baselines import load_release, validation_metrics
from androidsafe.calibration import predict_probability, verify_calibration
from androidsafe.corpus_sources import CorpusError, private_path, write_private
from androidsafe.feature_dataset import CONTRACT, sha256


def main():
    dataset_root = private_path(Path(".private/features/v2"))
    calibration = private_path(Path(".private/models/calibration/v2"))
    dataset, manifest, audit = load_release(dataset_root, Path(".private/corpus/v2"))
    report = verify_calibration(calibration)
    dataset_id = sha256(dataset_root / "dataset.json")
    if report["protocol"]["dataset_sha256"] != dataset_id:
        raise CorpusError("calibration_dataset_mismatch")
    # Deterministic selection before opening any test feature values.
    model = min(report["models"], key=lambda name: (
        -report["models"][name]["policy"]["validation_metrics"]["f1"], name))
    threshold = report["models"][model]["policy"]["threshold"]
    bundle = joblib.load(calibration / f"{model}.joblib")
    test = dataset_root / "test.csv"
    if sha256(test) != dataset["artifacts"]["test.csv"]:
        raise CorpusError("heldout_partition_changed")
    output = private_path(Path(".private/evaluation/v2"))
    identity = {"dataset_sha256": dataset_id, "calibration_sha256": sha256(calibration /
                "report.json"), "model": model, "threshold": threshold}
    write_private(output / "selection.json", identity, exclusive=True)
    expected = {r["sha256"]: r for r in manifest["records"] if r["partition"] == "test"}
    features, labels, seen = [], [], set()
    with test.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            key = row["sha256"]
            if key in seen or key not in expected or any(row[k] != expected[key][k]
                    for k in ("label", "label_kind", "group_id", "partition")):
                raise CorpusError("heldout_membership_changed")
            seen.add(key)
            vector = tuple(int(row[name]) for name in CONTRACT.names)
            CONTRACT.validate_ordered(CONTRACT.names, vector)
            features.append(vector)
            labels.append(int(row["label"] == "malicious"))
    if len(labels) != audit["by_partition"]["test"]["successful"] or set(labels) != {0, 1}:
        raise CorpusError("insufficient_heldout_classes")
    scores = predict_probability(bundle, np.asarray(features, dtype=np.float64))
    metrics = validation_metrics(np.asarray(labels), (scores >= threshold).astype(int), scores)
    write_private(output / "report.json", {**identity, "samples": len(labels), "metrics": metrics},
                  exclusive=True)
    print(model, len(labels), metrics)


if __name__ == "__main__":
    main()
