"""Serializable model preprocessing for the fixed AndroidSafe feature contract."""

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.utils.validation import check_is_fitted

from androidsafe.feature_schema import CONTRACT

COUNT_COLUMNS = tuple(i for i, name in enumerate(CONTRACT.names) if name.endswith("_count"))


class CountLog1p(TransformerMixin, BaseEstimator):
    """Fixed log1p of contract count columns, preserving binary flags and column order."""

    @staticmethod
    def _checked(x):
        values = np.asarray(x, dtype=np.float64)
        if (values.ndim != 2 or values.shape[1] != len(CONTRACT.names)
            or not np.isfinite(values).all() or (values < 0).any()):
            raise ValueError("invalid_count_transform_input")
        return values

    def fit(self, x, y=None):
        self.n_features_in_ = self._checked(x).shape[1]
        return self

    def transform(self, x):
        check_is_fitted(self, "n_features_in_")
        values = self._checked(x).copy()
        values[:, COUNT_COLUMNS] = np.log1p(values[:, COUNT_COLUMNS])
        return values
