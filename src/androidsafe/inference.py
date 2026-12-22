"""Explicitly selected, verified T23 local inference bundle; no automatic model choice."""

import copy
from pathlib import Path

import joblib
import numpy as np

from androidsafe.calibration import VERSION, predict_probability, verify_calibration
from androidsafe.corpus_sources import private_path
from androidsafe.feature_dataset import sha256
from androidsafe.feature_schema import CONTRACT, ExtractedVector


class CalibratedClassifier:
    """Only load artifacts produced by a trusted local operator; hashes are not signatures."""

    def __init__(self, root: Path, model_name: str):
        root = private_path(root)
        try:
            report = verify_calibration(root)
        except (OSError, ValueError, TypeError, KeyError):
            raise ValueError('Calibration bundle verification failed') from None
        if model_name not in report['models']:
            raise ValueError('Unknown explicitly selected model')
        row = report['models'][model_name]
        self._bundle = joblib.load(root / f'{model_name}.joblib')
        self._policy = copy.deepcopy(row['policy'])
        self._calibration_version = row['calibration_version']
        self._model = {'name': model_name,
                       'version': report.get('protocol', {}).get('model_release_version', VERSION),
                       'artifact_sha256': sha256(root / 'report.json')}
        self._schema = {'schema_version': CONTRACT.schema_version,
                        'schema_fingerprint': CONTRACT.fingerprint}

    @property
    def routing_policy(self):
        band = self._policy['borderline']
        return {'model': copy.deepcopy(self._model), 'feature_schema': copy.deepcopy(self._schema),
                'score_kind': self._policy['score_kind'],
                'calibration_version': self._calibration_version,
                'threshold_policy_version': self._policy['version'],
                'threshold': self._policy['threshold'],
                'borderline': {k: band[k] for k in ('version', 'lower', 'upper')}}

    def __call__(self, vector: ExtractedVector):
        values = vector.validate()
        value = float(predict_probability(self._bundle, np.asarray([values], dtype=float))[0])
        threshold = self._policy['threshold']
        return {'verdict': 'malicious' if value >= threshold else 'benign',
                'score': {'kind': 'calibrated_probability', 'value': value,
                          'positive_label': 'malicious', 'threshold': threshold,
                          'threshold_policy_version': self._policy['version'],
                          'calibration_version': self._calibration_version},
                'model': copy.deepcopy(self._model), 'feature_schema': copy.deepcopy(self._schema)}
