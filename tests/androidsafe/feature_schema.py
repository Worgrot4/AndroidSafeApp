"""Immutable, fingerprinted contracts shared by extraction and model inference.

Only sanitized numeric data and contract metadata belong here. This module never
opens an APK, executes code from one, or reads service credentials.
"""

import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, fields
from importlib.resources import files
from numbers import Integral
from pathlib import Path
from typing import Any

MAX_COUNT = 2_147_483_647
MAX_DOCUMENT_BYTES = 1024 * 1024
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_CATEGORIES = {"permission": 20, "suspicious_api": 5, "manifest": 4, "native_library": 1}


class FeatureValidationError(ValueError):
    """A value, vector, or serialized document violates its contract."""

    def __init__(self, message: str, *, code: str = "invalid_document") -> None:
        super().__init__(message)
        self.code = code


class SchemaCompatibilityError(FeatureValidationError):
    """A model, vector, or contract has a different schema identity."""


def _fail(message: str, code: str = "invalid_document") -> None:
    raise FeatureValidationError(message, code=code)


def _canonical(document: Mapping[str, Any]) -> str:
    """Canonical JSON: ASCII, sorted object keys, compact separators, no NaN."""
    return json.dumps(
        document, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            _fail("Duplicate JSON object key")
        result[name] = value
    return result


def _nonfinite(_: str) -> None:
    _fail("Non-finite JSON numbers are forbidden", "non_finite")


def _document(payload: str | bytes, expected: set[str]) -> dict[str, Any]:
    try:
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        if not isinstance(raw, bytes) or len(raw) > MAX_DOCUMENT_BYTES:
            _fail("JSON document must be UTF-8 and at most 1 MiB")
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite
        )
    except FeatureValidationError:
        raise
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise FeatureValidationError("Malformed UTF-8 JSON document") from None
    if type(document) is not dict or set(document) != expected:
        _fail("JSON document has missing or unexpected fields")
    return document


def _read(path: Path) -> bytes:
    with path.open("rb") as stream:
        return stream.read(MAX_DOCUMENT_BYTES + 1)


@dataclass(frozen=True)
class SchemaIdentity:
    """Persist these two fields with every trained model; never guess them."""

    schema_version: str
    schema_fingerprint: str

    def __post_init__(self) -> None:
        if not isinstance(self.schema_version, str) or not _VERSION.fullmatch(self.schema_version):
            _fail("Schema version must be a release SemVer X.Y.Z")
        if not isinstance(self.schema_fingerprint, str) or not _FINGERPRINT.fullmatch(
            self.schema_fingerprint
        ):
            _fail("Schema fingerprint must be a lowercase SHA-256 hex string")

    def to_json(self) -> str:
        return _canonical(asdict(self))

    @classmethod
    def from_json(cls, payload: str | bytes) -> "SchemaIdentity":
        return cls(**_document(payload, {"schema_version", "schema_fingerprint"}))


@dataclass(frozen=True)
class FeatureDefinition:
    name: str
    index: int
    category: str
    data_type: str
    semantics: str
    minimum: int
    maximum: int
    default: int
    default_behavior: str
    extraction_meaning: str
    missing_value_policy: str

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", self.name):
            _fail("Feature name must be a stable lowercase identifier")
        if type(self.index) is not int or not 0 <= self.index < 30:
            _fail("Feature index must be an integer in [0, 29]")
        if not isinstance(self.category, str) or self.category not in _CATEGORIES:
            _fail("Unknown feature category")
        expected = "count" if self.category in ("suspicious_api", "manifest") else "binary"
        if self.data_type != "integer" or self.semantics != expected:
            _fail("Feature type or semantics contradict its category")
        if (
            any(type(value) is not int for value in (self.minimum, self.maximum, self.default))
            or self.minimum != 0
            or self.maximum != (1 if expected == "binary" else MAX_COUNT)
            or self.default != 0
        ):
            _fail("Feature range/default contradict the integer contract")
        if self.default_behavior != "zero_only_after_successful_extraction":
            _fail("Only proven absence may produce a default zero")
        if self.missing_value_policy != "reject":
            _fail("Missing and failed extraction values must be rejected")
        if not isinstance(self.extraction_meaning, str) or not self.extraction_meaning.strip():
            _fail("Every feature requires a precise extraction meaning")


@dataclass(frozen=True)
class FeatureContract:
    schema_version: str
    extraction_scope: str
    features: tuple[FeatureDefinition, ...]
    contract_format_version: int = 1

    def __post_init__(self) -> None:
        if type(self.contract_format_version) is not int or self.contract_format_version != 1:
            _fail("Unsupported contract document format")
        if not isinstance(self.schema_version, str) or not _VERSION.fullmatch(self.schema_version):
            _fail("Schema version must be a release SemVer X.Y.Z")
        if not isinstance(self.extraction_scope, str) or not self.extraction_scope.strip():
            _fail("The contract requires an extraction scope")
        if (
            type(self.features) is not tuple
            or len(self.features) != 30
            or any(type(feature) is not FeatureDefinition for feature in self.features)
        ):
            _fail("Contract must contain exactly 30 immutable feature definitions")
        if tuple(feature.index for feature in self.features) != tuple(range(30)):
            _fail("Contract indexes must be contiguous and match list order")
        if len(set(self.names)) != 30:
            _fail("Contract feature names must be unique")
        if Counter(feature.category for feature in self.features) != _CATEGORIES:
            _fail("Contract must contain 20 permission, 5 API, 4 manifest, and 1 native feature")

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(feature.name for feature in self.features)

    @property
    def fingerprint(self) -> str:
        """Hash all contract fields, excluding the computed fingerprint itself."""
        return hashlib.sha256(_canonical(asdict(self)).encode("ascii")).hexdigest()

    @property
    def identity(self) -> SchemaIdentity:
        return SchemaIdentity(self.schema_version, self.fingerprint)

    def to_json(self) -> str:
        return _canonical({**asdict(self), "schema_fingerprint": self.fingerprint})

    @classmethod
    def from_json(cls, payload: str | bytes) -> "FeatureContract":
        document = _document(
            payload,
            {
                "contract_format_version",
                "schema_version",
                "extraction_scope",
                "features",
                "schema_fingerprint",
            },
        )
        definitions = document.pop("features")
        fingerprint = document.pop("schema_fingerprint")
        if type(definitions) is not list:
            _fail("Contract features must be a JSON array")
        expected = {field.name for field in fields(FeatureDefinition)}
        if any(type(item) is not dict or set(item) != expected for item in definitions):
            _fail("Feature definition has missing or unexpected fields")
        contract = cls(
            features=tuple(FeatureDefinition(**item) for item in definitions), **document
        )
        if not isinstance(fingerprint, str) or fingerprint != contract.fingerprint:
            raise SchemaCompatibilityError(
                "Contract fingerprint does not match its contents", code="schema_fingerprint"
            )
        return contract

    @classmethod
    def load(cls, path: Path) -> "FeatureContract":
        return cls.from_json(_read(path))

    def validate_mapping(self, features: Mapping[str, object]) -> tuple[int, ...]:
        if not isinstance(features, Mapping) or any(type(name) is not str for name in features):
            _fail("Features must be a mapping with string keys", "feature_names")
        missing = set(self.names) - features.keys()
        extra = features.keys() - set(self.names)
        if missing or extra:
            # Never echo arbitrary extracted values or unknown keys into logs.
            code = "missing_features" if missing else "unexpected_features"
            _fail(f"Invalid feature names: missing={len(missing)}, unexpected={len(extra)}", code)
        return tuple(
            self._validate_value(feature, features[feature.name]) for feature in self.features
        )

    @staticmethod
    def _validate_value(feature: FeatureDefinition, value: object) -> int:
        if isinstance(value, float) and not math.isfinite(value):
            _fail(f"{feature.name} cannot be NaN or infinity", "non_finite")
        if not isinstance(value, Integral) or isinstance(value, bool):
            _fail(
                f"{feature.name} must be an integer; booleans/floats are forbidden", "invalid_type"
            )
        if not feature.minimum <= value <= feature.maximum:
            code = "binary_value" if feature.semantics == "binary" else "out_of_range"
            _fail(f"{feature.name} must be in [{feature.minimum}, {feature.maximum}]", code)
        return int(value)

    def validate_ordered(
        self,
        names: Sequence[str],
        values: Sequence[object],
    ) -> tuple[int, ...]:
        if (
            isinstance(names, (str, bytes))
            or not isinstance(names, Sequence)
            or tuple(names) != self.names
        ):
            _fail("Ordered feature names must exactly match the contract", "feature_order")
        if (
            isinstance(values, (str, bytes))
            or not isinstance(values, Sequence)
            or len(values) != 30
        ):
            _fail("Ordered vector must contain exactly 30 values", "vector_length")
        return tuple(
            self._validate_value(feature, value)
            for feature, value in zip(self.features, values, strict=True)
        )


CONTRACT = FeatureContract.from_json(
    files("androidsafe").joinpath("contracts", "feature-contract-1.0.0.json").read_bytes()
)
SCHEMA_VERSION = CONTRACT.schema_version
SCHEMA_FINGERPRINT = CONTRACT.fingerprint
FEATURE_NAMES = CONTRACT.names
PERMISSION_FEATURES = tuple(f.name for f in CONTRACT.features if f.category == "permission")
API_COUNT_FEATURES = tuple(f.name for f in CONTRACT.features if f.category == "suspicious_api")
MANIFEST_COUNT_FEATURES = tuple(f.name for f in CONTRACT.features if f.category == "manifest")
BINARY_FEATURES = tuple(f.name for f in CONTRACT.features if f.semantics == "binary")
COUNT_FEATURES = tuple(f.name for f in CONTRACT.features if f.semantics == "count")


def validate_feature_vector(features: Mapping[str, object]) -> tuple[float, ...]:
    """Named-mapping adapter; emit floats only after strict integer validation.

    Mapping insertion order is irrelevant. Model-facing vectors should use
    ExtractedVector so schema identity and explicit order travel with values.
    """
    return tuple(float(value) for value in CONTRACT.validate_mapping(features))


@dataclass(frozen=True)
class ExtractedVector:
    schema_version: str
    schema_fingerprint: str
    feature_names: tuple[str, ...]
    values: tuple[int, ...]

    def __post_init__(self) -> None:
        SchemaIdentity(self.schema_version, self.schema_fingerprint)
        if type(self.feature_names) is not tuple or type(self.values) is not tuple:
            _fail("Vector names and values must be immutable tuples")

    @classmethod
    def from_mapping(
        cls,
        features: Mapping[str, object],
        contract: FeatureContract = CONTRACT,
    ) -> "ExtractedVector":
        values = contract.validate_mapping(features)
        return cls(contract.schema_version, contract.fingerprint, contract.names, values)

    def validate(self, contract: FeatureContract = CONTRACT) -> tuple[int, ...]:
        _check_identity(
            contract.identity, SchemaIdentity(self.schema_version, self.schema_fingerprint)
        )
        return contract.validate_ordered(self.feature_names, self.values)

    def to_json(self, contract: FeatureContract = CONTRACT) -> str:
        values = self.validate(contract)
        return _canonical(
            {
                "schema_version": self.schema_version,
                "schema_fingerprint": self.schema_fingerprint,
                "feature_names": self.feature_names,
                "values": values,
            }
        )

    @classmethod
    def from_json(
        cls,
        payload: str | bytes,
        contract: FeatureContract = CONTRACT,
    ) -> "ExtractedVector":
        document = _document(
            payload,
            {
                "schema_version",
                "schema_fingerprint",
                "feature_names",
                "values",
            },
        )
        if type(document["feature_names"]) is not list or type(document["values"]) is not list:
            _fail("Serialized vector names and values must be JSON arrays")
        vector = cls(
            document["schema_version"],
            document["schema_fingerprint"],
            tuple(document["feature_names"]),
            tuple(document["values"]),
        )
        vector.validate(contract)
        return vector

    @classmethod
    def load(cls, path: Path, contract: FeatureContract = CONTRACT) -> "ExtractedVector":
        return cls.from_json(_read(path), contract)


def _check_identity(expected: SchemaIdentity, actual: SchemaIdentity) -> None:
    if expected.schema_version != actual.schema_version:
        raise SchemaCompatibilityError(
            "Schema version mismatch; explicit migration/retraining required", code="schema_version"
        )
    if expected.schema_fingerprint != actual.schema_fingerprint:
        raise SchemaCompatibilityError(
            "Schema fingerprint mismatch; feature meanings may differ", code="schema_fingerprint"
        )


def validate_model_compatibility(
    expected: SchemaIdentity,
    vector: ExtractedVector,
    contract: FeatureContract = CONTRACT,
) -> tuple[float, ...]:
    """Fail closed before inference; equal SemVer major versions are insufficient."""
    _check_identity(expected, contract.identity)
    return tuple(float(value) for value in vector.validate(contract))
