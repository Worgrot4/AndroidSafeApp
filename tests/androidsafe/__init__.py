"""AndroidSafe malware-detection package."""

from s5.AndroidSafe.tests.androidsafe.feature_schema import (
    CONTRACT,
    FEATURE_NAMES,
    SCHEMA_FINGERPRINT,
    SCHEMA_VERSION,
    ExtractedVector,
    FeatureContract,
    FeatureValidationError,
    SchemaCompatibilityError,
    SchemaIdentity,
    validate_feature_vector,
    validate_model_compatibility,
)

__all__ = [
    "CONTRACT",
    "FEATURE_NAMES",
    "SCHEMA_FINGERPRINT",
    "SCHEMA_VERSION",
    "ExtractedVector",
    "FeatureContract",
    "FeatureValidationError",
    "SchemaCompatibilityError",
    "SchemaIdentity",
    "validate_feature_vector",
    "validate_model_compatibility",
]
