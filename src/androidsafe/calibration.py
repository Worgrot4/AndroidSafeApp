"""T23 training-OOF sigmoid calibration and validation-fixed decision/routing policies."""

import argparse
import json
import math
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from threadpoolctl import threadpool_limits

from androidsafe.baselines import (
    MODEL_NAMES,
    PACKAGES,
    SEED,
    load_partition,
    load_release,
    ranking_scores,
    save_model,
    validation_metrics,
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

VERSION = "1.0.0"
BORDERLINE_FRACTION = .10


def probabilities(values):
    values = np.asarray(values, dtype=float)
    if values.ndim != 1 or not len(values) or not np.isfinite(values).all():
        raise CorpusError("invalid_probability_vector")
    if (values < 0).any() or (values > 1).any():
        raise CorpusError("invalid_probability_range")
    return values


def probability_audit(y, scores):
    scores = probabilities(scores)
    if len(y) != len(scores) or set(np.unique(y)) != {0, 1}:
        raise CorpusError("calibration_requires_both_labels")
    bins = []
    indexes = np.minimum((scores * 10).astype(int), 9)
    for index in range(10):
        mask = indexes == index
        bins.append({"lower": index / 10, "upper": (index + 1) / 10,
                     "rows": int(mask.sum()),
                     "mean_probability": float(scores[mask].mean()) if mask.any() else None,
                     "positive_fraction": float(y[mask].mean()) if mask.any() else None})
    ece = sum(row["rows"] / len(scores) * abs(row["mean_probability"] - row["positive_fraction"])
              for row in bins if row["rows"])
    return {"brier": float(brier_score_loss(y, scores)),
            "log_loss": float(log_loss(y, np.column_stack([1 - scores, scores]), labels=[0, 1])),
            "ece_10_equal_width_bins": ece, "reliability_bins": bins}


def choose_policy(y, scores, fraction=BORDERLINE_FRACTION):
    scores = probabilities(scores)
    if (len(y) != len(scores) or set(np.unique(y)) != {0, 1}
        or not 0 < fraction < 1):
        raise CorpusError("invalid_threshold_inputs")
    # Evaluate every distinct achievable cutoff, with >= semantics; never split tied scores.
    order = np.argsort(-scores, kind="stable")
    ordered, labels = scores[order], np.asarray(y)[order]
    ends = np.r_[np.flatnonzero(ordered[:-1] != ordered[1:]), len(scores) - 1]
    tp = np.cumsum(labels)[ends]
    fp = ends + 1 - tp
    positives, negatives = int(np.sum(y)), len(y) - int(np.sum(y))
    f1 = 2 * tp / (ends + 1 + positives)
    best = max(range(len(ends)), key=lambda i: (
        float(f1[i]), -float(fp[i] / negatives), float(tp[i] / positives), float(ordered[ends[i]])))
    threshold = float(ordered[ends[best]])
    distance = np.abs(scores - threshold)
    target = max(1, math.ceil(len(scores) * fraction))
    radius = float(np.sort(distance)[target - 1])
    lower, upper = max(0., threshold - radius), min(1., threshold + radius)
    nearest = scores[distance <= radius]
    lower, upper = min(lower, float(nearest.min())), max(upper, float(nearest.max()))
    routed = (scores >= lower) & (scores <= upper)
    predicted = (scores >= threshold).astype(int)
    errors = predicted != y
    return {
        "version": VERSION, "score_kind": "calibrated_probability", "threshold": threshold,
        "positive_comparison": ">=", "positive_label": "malicious",
        "borderline": {"version": VERSION, "lower": lower, "upper": upper,
                       "bounds": "inclusive", "radius": radius, "target_fraction": fraction,
                       "validation_rows": int(routed.sum()),
                       "validation_fraction": float(routed.mean()),
                       "validation_errors_in_band": int((routed & errors).sum()),
                       "validation_errors_outside_band": int((~routed & errors).sum()),
                       "ties_can_exceed_target": True,
                       "effect": "Explanation eligibility only; never change the verdict."},
        "validation_metrics": validation_metrics(y, predicted, scores),
    }


def is_borderline(value, policy):
    if (isinstance(value, bool) or not isinstance(value, (float, int))
        or not math.isfinite(value) or not 0 <= value <= 1):
        raise CorpusError("invalid_routing_probability")
    band = policy["borderline"]
    return band["lower"] <= value <= band["upper"]


def fit_calibrated(base, train, folds):
    from androidsafe.tuning import configured_model, fit_checked, scaler_check, subset
    oof, seen, audits = np.empty(len(train.x)), np.zeros(len(train.x), dtype=int), []
    for number, (fit, holdout) in enumerate(folds):
        model = configured_model(base, {})
        fold_train = subset(train, fit)
        audit = fit_checked(model, fold_train)
        values, kind = ranking_scores(model, train.x[holdout])
        scaler_check(model, fold_train)
        oof[holdout] = values
        seen[holdout] += 1
        audits.append({"fold": number, "fit_rows": len(fit), "holdout_rows": len(holdout),
                       "preprocessing": {k: v for k, v in audit.items() if k != "fit_process_id"}})
    if not np.all(seen == 1) or not np.isfinite(oof).all():
        raise CorpusError("invalid_calibration_oof_coverage")
    calibrator = make_pipeline(StandardScaler(), LogisticRegression(
        C=1e6, solver="lbfgs", max_iter=2000, random_state=SEED))
    calibrator.fit(oof.reshape(-1, 1), train.y)
    classifier = calibrator.steps[-1][1]
    if classifier.n_iter_.max() >= 2000 or classifier.coef_[0, 0] <= 0:
        raise CorpusError("nonconverged_or_nonmonotone_calibrator")
    scaler = calibrator.steps[0][1]
    if (int(scaler.n_samples_seen_) != len(oof)
        or not np.allclose(scaler.mean_, [oof.mean()])
        or not np.allclose(scaler.var_, [oof.var()])):
        raise CorpusError("calibrator_input_statistics_mismatch")
    fitted = configured_model(base, {})
    full_audit = fit_checked(fitted, train)
    return {"base_model": fitted, "calibrator": calibrator}, {
        "oof_rows": len(oof), "oof_coverage_once": True, "raw_score_kind": kind,
        "folds": audits, "full_training_refit": {
            k: v for k, v in full_audit.items() if k != "fit_process_id"},
        "calibrator_fit_rows": int(scaler.n_samples_seen_), "positive_slope": True,
    }


def predict_probability(bundle, x):
    scores, _ = ranking_scores(bundle["base_model"], x)
    return probabilities(bundle["calibrator"].predict_proba(scores.reshape(-1, 1))[:, 1])


def run_calibration(root, dataset_root, corpus, prior_root):
    from androidsafe.tuning import grouped_folds
    from androidsafe.tuning_refinement import verify_refinement
    root, dataset_root, corpus, prior_root = (private_path(p) for p in
                                            (root, dataset_root, corpus, prior_root))
    for source in (dataset_root, corpus, prior_root):
        if root == source or root in source.parents or source in root.parents:
            raise CorpusError("calibration_output_must_be_separate")
    prior = verify_refinement(prior_root)
    dataset, manifest, extraction = load_release(dataset_root, corpus)
    if prior["protocol"]["dataset_sha256"] != sha256(dataset_root / "dataset.json"):
        raise CorpusError("calibration_dataset_mismatch")
    train = load_partition(dataset_root, "train", dataset, manifest, extraction)
    folds, fold_audit = grouped_folds(train)
    protocol = {
        "task": "T23", "version": VERSION, "source_sha256": sha256(Path(__file__)),
        "helper_source_sha256": {name: sha256(Path(__file__).with_name(name)) for name in
                                 ("baselines.py", "tuning.py", "tuning_refinement.py",
                                  "model_preprocessing.py")},
        "prior_report_sha256": sha256(prior_root / "report.json"),
        "dataset_sha256": sha256(dataset_root / "dataset.json"),
        "model_release_version": dataset["dataset_version"],
        "schema_version": CONTRACT.schema_version, "schema_fingerprint": CONTRACT.fingerprint,
        "train_rows": len(train.x), "seed": SEED, "folds": fold_audit,
        "calibration": "Positive-slope logistic sigmoid, C=1e6; standardized grouped training "
                       "OOF scores only. Full-training base refit with frozen T22 parameters.",
        "threshold_selection": "Validation max F1; ties lower FPR, higher recall, higher cutoff.",
        "borderline_selection": "Symmetric score-distance band covering nearest ceil(10% of "
                                "validation); inclusive score ties may exceed target.",
        "test_features_read": False, "deployment_model_selected": False,
        "dependencies": {name: version(name) for name in PACKAGES},
    }
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(root, directory=True)
    with corpus_operation(root), threadpool_limits(limits=1):
        if {p.name for p in root.iterdir()} != {".operation.lock"}:
            raise CorpusError("calibration_output_not_empty_use_new_directory")
        write_private(root / "protocol.json", protocol, exclusive=True)
        reports = {}
        # No validation features loaded until every calibrator and full-training base is fitted.
        for name in MODEL_NAMES:
            # Verified local trusted producer only; hashes do not authenticate unknown publishers.
            base = joblib.load(prior_root / f"{name}.joblib")
            bundle, audit = fit_calibrated(base, train, folds)
            save_model(root / f"{name}.joblib", bundle)
            reports[name] = {"fit_audit": audit}
            print(f"Calibrated {name}: OOF rows={len(train.x)}", flush=True)
        validation = load_partition(dataset_root, "validation", dataset, manifest, extraction)
        policies = {}
        for name in MODEL_NAMES:
            bundle = joblib.load(root / f"{name}.joblib")
            scores = predict_probability(bundle, validation.x)
            policy = choose_policy(validation.y, scores)
            before = prior["models"][name]["validation"]["metrics"]
            raw_probability = (bundle["base_model"].predict_proba(validation.x)[:, 1]
                               if hasattr(bundle["base_model"], "predict_proba") else None)
            reports[name].update({
                "status": "succeeded", "calibration_version": VERSION,
                "score_kind": "calibrated_probability", "policy": policy,
                "probability_quality": probability_audit(validation.y, scores),
                "raw_probability_quality": probability_audit(validation.y, raw_probability)
                if raw_probability is not None else None,
                "t22_validation_metrics": before,
                "at_probability_half": validation_metrics(validation.y, (scores >= .5).astype(int),
                                                          scores),
                "t22_base_refit_predictions_match": bool(np.array_equal(
                    bundle["base_model"].predict(validation.x),
                    joblib.load(prior_root / f"{name}.joblib").predict(validation.x))),
            })
            if not reports[name]["t22_base_refit_predictions_match"]:
                raise CorpusError("base_refit_changed_predictions")
            scaler_check(bundle["base_model"], train)
            replay = predict_probability(joblib.load(root / f"{name}.joblib"), validation.x)
            if not np.array_equal(replay, scores):
                raise CorpusError("calibration_reload_mismatch")
            reports[name]["saved_probability_replay_match"] = True
            policies[name] = {k: v for k, v in policy.items() if k != "validation_metrics"}
            print(f"Fixed {name}: threshold={policy['threshold']:.6f} "
                  f"validation_f1={policy['validation_metrics']['f1']:.4f}", flush=True)
        write_private(root / "policy.json", {"version": VERSION, "schema_fingerprint":
                      CONTRACT.fingerprint, "models": policies})
        artifacts = {name: sha256(root / name) for name in
                     ["protocol.json", "policy.json", *(f"{name}.joblib" for name in MODEL_NAMES)]}
        report = {"task": "T23", "status": "completed", "protocol": protocol, "models": reports,
                  "completed_at": datetime.now(UTC).isoformat(), "artifacts": artifacts,
                  "limits": ["Probabilities estimate historical weak labels on this corpus, "
                             "not certainty of malware or deployment calibration.",
                             "T22 parameters reused training data for selection; OOF scores "
                             "are calibration inputs, not unbiased model-selection evaluation.",
                             "Validation previously inspected and now optimizes thresholds; "
                             "reported metrics are optimistic development metrics.",
                             "Borderline bands are routing heuristics, not uncertainty intervals.",
                             "No test evaluation, LLM calls, verdict overrides or deployment."]}
        write_private(root / "report.json", report)
        write_private(root / "lock.json", {"report_sha256": sha256(root / "report.json")},
                      exclusive=True)
    return verify_calibration(root)


def verify_calibration(root):
    root = private_path(root)
    if read_private(root / "lock.json")["report_sha256"] != sha256(root / "report.json"):
        raise CorpusError("calibration_report_changed")
    report = read_private(root / "report.json")
    expected = {"protocol.json", "policy.json", *(f"{name}.joblib" for name in MODEL_NAMES)}
    if (report["status"] != "completed" or set(report["models"]) != set(MODEL_NAMES)
        or report["protocol"] != read_private(root / "protocol.json")
        or report["protocol"]["schema_fingerprint"] != CONTRACT.fingerprint
        or report["protocol"]["test_features_read"] or set(report["artifacts"]) != expected):
        raise CorpusError("invalid_calibration_manifest")
    policy_file = read_private(root / "policy.json")
    for name in MODEL_NAMES:
        row = report["models"][name]
        policy = row["policy"]
        if (row["status"] != "succeeded" or not row["saved_probability_replay_match"]
            or not row["t22_base_refit_predictions_match"]
            or not 0 <= policy["borderline"]["lower"] <= policy["threshold"]
            <= policy["borderline"]["upper"] <= 1
            or policy_file["models"][name] != {k: v for k, v in policy.items()
                                              if k != "validation_metrics"}):
            raise CorpusError("invalid_calibration_policy")
    for name, digest in report["artifacts"].items():
        if sha256(root / name) != digest:
            raise CorpusError("calibration_artifact_changed")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--dataset", type=Path, default=Path(".private/features/v1"))
    parser.add_argument("--corpus", type=Path, default=Path(".private/corpus/v1"))
    parser.add_argument("--prior", type=Path, default=Path(".private/models/tuning/v2"))
    parser.add_argument("action", choices=("run", "verify"))
    args = parser.parse_args()
    try:
        report = (run_calibration(args.root, args.dataset, args.corpus, args.prior)
                  if args.action == "run" else verify_calibration(args.root))
        print(json.dumps({"status": report["status"], "models": {
            name: row["policy"] for name, row in report["models"].items()}}))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as error:
        code = str(error) if isinstance(error, CorpusError) else type(error).__name__
        print(f"Calibration unavailable: {code}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
