import json

import numpy as np
import pytest

pytest.importorskip('sklearn')
from test_baselines import inputs as inputs

from androidsafe import calibration
from androidsafe.baselines import make_models, save_model
from androidsafe.explanation_jobs import routing_matches
from androidsafe.explanations import validate_classification
from androidsafe.feature_schema import CONTRACT, ExtractedVector, FeatureValidationError
from androidsafe.inference import CalibratedClassifier


def test_calibrated_adapters_bind_scores_policy_schema_before_unpickling(inputs, monkeypatch):
    dataset, corpus, prior = inputs
    prior.mkdir(parents=True)
    d, m, a = calibration.load_release(dataset, corpus)
    train = calibration.load_partition(dataset, 'train', d, m, a)
    models = make_models()
    for name, model in models.items():
        model.fit(train.x, train.y)
        save_model(prior / f'{name}.joblib', model)
    fake = {'protocol': {'dataset_sha256': calibration.sha256(dataset / 'dataset.json')},
            'models': {name: {'validation': {'metrics': {'f1': 0}}} for name in models}}
    (prior / 'report.json').write_text('{}')
    monkeypatch.setattr(calibration, 'verify_refinement', lambda _: fake)
    root = prior.parent / 'calibrated'
    report = calibration.run_calibration(root, dataset, corpus, prior)
    vector = ExtractedVector.from_mapping(dict.fromkeys(CONTRACT.names, 0))
    for name in models:
        adapter = CalibratedClassifier(root, name)
        result = adapter(vector)
        validate_classification(result)
        assert result['model']['name'] == name
        assert result['model']['artifact_sha256'] == calibration.sha256(root / 'report.json')
        assert result['score']['threshold'] == report['models'][name]['policy']['threshold']
        expected = calibration.predict_probability(
            calibration.joblib.load(root / f'{name}.joblib'), np.zeros((1, 30)))[0]
        assert result['score']['value'] == expected
        assert isinstance(routing_matches(result, adapter.routing_policy), bool)
        changed = adapter.routing_policy
        changed['model']['name'] = 'other'
        assert adapter.routing_policy['model']['name'] == name
    with pytest.raises(ValueError, match='Unknown'):
        CalibratedClassifier(root, 'not_a_model')
    bad = ExtractedVector(vector.schema_version, 'b' * 64, vector.feature_names, vector.values)
    with pytest.raises(FeatureValidationError):
        adapter(bad)
    (root / 'policy.json').write_text(json.dumps({'tampered': True}))
    monkeypatch.setattr(calibration.joblib, 'load', lambda _: pytest.fail('Must verify first'))
    with pytest.raises(ValueError):
        CalibratedClassifier(root, 'random_forest')
