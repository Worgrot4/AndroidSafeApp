"""Read-only verification of the December v2 academic release. Run from the repo root."""

import json
from pathlib import Path

from androidsafe.baselines import load_release, verify_run
from androidsafe.calibration import verify_calibration
from androidsafe.corpus import verify_lock
from androidsafe.corpus_sources import CorpusError, read_private
from androidsafe.feature_dataset import sha256, verify_dataset
from androidsafe.inference import CalibratedClassifier
from androidsafe.repository_guard import main as guard
from androidsafe.tuning import verify_tuning
from androidsafe.tuning_refinement import verify_refinement

PINS = {
    "features/v2/dataset.json": "10f698de49e18c376fb6e782d45548c13af4df8ee5b3ba03409a499f065d65bb",
    "models/calibration/v2/report.json": (
        "cd5cc6120fb3e090e3057ba28dcbeae1d93ccde82fd6055673150a19a28a9fdc"),
    "evaluation/v2/report.json": "2c46465c700d0686ac7e12197d3b4ef148e0f1b9e7931ab0bf26519e57f12e90",
}


def verify_pins(root, pins):
    for name, expected in pins.items():
        if sha256(root / name) != expected:
            raise CorpusError("release_fingerprint_mismatch")


def verify():
    root = Path(".private")
    if guard():
        raise CorpusError("private_artifact_in_index")
    verify_pins(root, PINS)
    corpus = root / "corpus/v2"
    features = root / "features/v2"
    manifest = verify_lock(corpus)
    load_release(features, corpus)
    audit = verify_dataset(features, manifest)
    previous = None
    for path, verifier, link in (
        ("models/baselines/v2", verify_run, None),
        ("models/research-v2/tuning", verify_tuning, "baseline_report_sha256"),
        ("models/research-v2/refinement", verify_refinement, "prior_report_sha256"),
        ("models/calibration/v2", verify_calibration, "prior_report_sha256"),
    ):
        report = verifier(root / path)
        protocol = report["protocol"]
        if protocol["dataset_sha256"] != PINS["features/v2/dataset.json"]:
            raise CorpusError("dataset_mismatch")
        if link and protocol[link] != previous:
            raise CorpusError("prior_report_mismatch")
        previous = sha256(root / path / "report.json")
    evaluation = read_private(root / "evaluation/v2/report.json")
    if (evaluation["dataset_sha256"] != PINS["features/v2/dataset.json"]
        or evaluation["calibration_sha256"] != previous
        or evaluation["model"] != "logistic_regression"):
        raise CorpusError("evaluation_mismatch")
    calibration = root / "models/calibration/v2"
    CalibratedClassifier(calibration, evaluation["model"])
    print(json.dumps({"successful": audit["successful"], "fingerprints": PINS,
                      "model_sha256": sha256(calibration / "logistic_regression.joblib"),
                      **evaluation}, indent=2))


if __name__ == "__main__":
    try:
        verify()
    except Exception:
        raise SystemExit("release_verification_failed") from None
