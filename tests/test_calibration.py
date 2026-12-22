import json
from pathlib import Path

import numpy as np
import pytest

pytest.importorskip('sklearn')
from test_baselines import inputs as inputs
from test_tuning import partition

from androidsafe import calibration
from androidsafe.baselines import make_models, save_model, validation_metrics
from androidsafe.corpus_sources import CorpusError
from androidsafe.tuning import grouped_folds


def test_threshold_selection_matches_exhaustive_f1_search_and_inclusive_ties():
    y = np.array([0, 0, 1, 1, 0, 1])
    p = np.array([.1, .3, .3, .8, .6, .9])
    policy = calibration.choose_policy(y, p)
    def objective(t):
        m = validation_metrics(y, (p >= t).astype(int), p)
        return m['f1'], -m['false_positive_rate'], m['recall'], t
    assert policy['threshold'] == max(np.unique(p), key=objective)
    assert policy['validation_metrics']['confusion_matrix']['tp'] == 2
    assert calibration.is_borderline(policy['borderline']['lower'], policy)
    assert calibration.is_borderline(policy['borderline']['upper'], policy)


def test_tied_probabilities_are_never_split_to_force_routing_budget():
    y, p = np.array([0, 1, 0, 1]), np.full(4, .5)
    policy = calibration.choose_policy(y, p)
    assert policy['threshold'] == .5
    assert policy['borderline']['validation_fraction'] == 1
    assert policy['validation_metrics']['recall'] == 1
    assert policy['validation_metrics']['false_positive_rate'] == 1
    for bad in (float('nan'), float('inf'), -1, 2, True):
        with pytest.raises(CorpusError):
            calibration.is_borderline(bad, policy)


def test_reliability_bins_include_zero_and_one_and_reject_invalid_inputs():
    audit = calibration.probability_audit(np.array([0, 1]), np.array([0., 1.]))
    assert audit['brier'] == audit['ece_10_equal_width_bins'] == 0
    assert sum(row['rows'] for row in audit['reliability_bins']) == 2
    for bad in ([float('nan')], [-.1, 1], [0, 1.1], []):
        with pytest.raises(CorpusError):
            calibration.probabilities(bad)


def test_sigmoid_fit_uses_oof_training_and_independent_fold_scalers():
    train = partition(40)
    folds, _ = grouped_folds(train)
    bundle, audit = calibration.fit_calibrated(make_models()['logistic_regression'], train, folds)
    assert audit['oof_rows'] == audit['calibrator_fit_rows'] == 40
    rows = [r['preprocessing']['scaler_fit_rows'] for r in audit['folds']]
    assert rows == [len(f) for f, _ in folds]
    p = calibration.predict_probability(bundle, train.x)
    assert np.isfinite(p).all() and ((0 <= p) & (p <= 1)).all()
    assert audit['positive_slope']


def test_calibration_freezes_training_before_validation_and_seals_artifacts(inputs, monkeypatch):
    dataset, corpus, prior = inputs
    prior.mkdir(parents=True)
    models = make_models()
    fake = {'protocol': {'dataset_sha256': calibration.sha256(dataset / 'dataset.json')},
            'models': {}}
    # Fit synthetic prior models on the same fixture training rows, never the validation rows.
    d, m, a = calibration.load_release(dataset, corpus)
    train = calibration.load_partition(dataset, 'train', d, m, a)
    for name, model in models.items():
        model.fit(train.x, train.y)
        save_model(prior / f'{name}.joblib', model)
        fake['models'][name] = {'validation': {'metrics': {'f1': 0}}}
    (prior / 'report.json').write_text('{}')
    monkeypatch.setattr(calibration, 'verify_refinement', lambda _: fake)
    root = prior.parent / 'calibration'
    original_load = calibration.load_partition
    def guarded_load(path, name, *args):
        if name == 'validation':
            assert all((root / f'{n}.joblib').exists() for n in calibration.MODEL_NAMES)
        assert name != 'test'
        return original_load(path, name, *args)
    monkeypatch.setattr(calibration, 'load_partition', guarded_load)
    original_open = Path.open
    def guard(path, *args, **kwargs):
        assert path.name != 'test.csv'
        return original_open(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', guard)
    report = calibration.run_calibration(root, dataset, corpus, prior)
    assert calibration.verify_calibration(root) == report
    assert all(row['saved_probability_replay_match'] for row in report['models'].values())
    assert not report['protocol']['test_features_read']
    with pytest.raises(CorpusError, match='output_not_empty'):
        calibration.run_calibration(root, dataset, corpus, prior)
    policy = json.loads((root / 'policy.json').read_text())
    policy['models']['random_forest']['threshold'] = 2
    (root / 'policy.json').write_text(json.dumps(policy))
    with pytest.raises(CorpusError):
        calibration.verify_calibration(root)
