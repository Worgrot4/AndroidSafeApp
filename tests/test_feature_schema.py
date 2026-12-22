import pytest

from androidsafe.feature_schema import (
    BINARY_FEATURES,
    COUNT_FEATURES,
    FEATURE_NAMES,
    FeatureValidationError,
    validate_feature_vector,
)


def valid_features():
    return {name: 0 for name in FEATURE_NAMES}


def test_schema_contains_exactly_thirty_features():
    assert len(FEATURE_NAMES) == 30
    assert len(set(FEATURE_NAMES)) == 30


def test_valid_vector_is_returned_in_schema_order():
    features = valid_features()
    features[FEATURE_NAMES[-1]] = 1

    vector = validate_feature_vector(features)

    assert len(vector) == 30
    assert vector[-1] == 1.0


@pytest.mark.parametrize("feature", BINARY_FEATURES)
def test_binary_features_reject_values_other_than_zero_or_one(feature):
    features = valid_features()
    features[feature] = 2

    with pytest.raises(FeatureValidationError):
        validate_feature_vector(features)


@pytest.mark.parametrize("feature", COUNT_FEATURES)
def test_counts_reject_negative_values(feature):
    features = valid_features()
    features[feature] = -1

    with pytest.raises(FeatureValidationError):
        validate_feature_vector(features)


def test_unknown_feature_is_rejected():
    features = valid_features()
    features["unknown"] = 0

    with pytest.raises(FeatureValidationError, match="unexpected=1"):
        validate_feature_vector(features)
