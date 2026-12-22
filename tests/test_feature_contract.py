"""Golden contract invariants and synthetic vectors; no APK parsing or labels."""

import copy
import hashlib
import json
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import FrozenInstanceError, replace
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

import pytest

from androidsafe.feature_schema import (
    API_COUNT_FEATURES,
    BINARY_FEATURES,
    CONTRACT,
    COUNT_FEATURES,
    FEATURE_NAMES,
    MANIFEST_COUNT_FEATURES,
    MAX_COUNT,
    PERMISSION_FEATURES,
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

FIXTURE = Path(__file__).parent / "fixtures" / "feature_contract" / "golden-1.0.0.json"
GOLDEN = json.loads(FIXTURE.read_text(encoding="utf-8"))
# A published 1.0.0 contract is immutable. Do not regenerate this pin to accept drift.
PUBLISHED_1_0_0 = "592292c7a1585eca393b66e46b6c4ebd8a2a5ca9a46722865891e7adff0e396f"


def example() -> dict[str, object]:
    return GOLDEN["valid_examples"][0]["features"].copy()


def test_published_contract_identity_order_and_composition() -> None:
    assert SCHEMA_VERSION == GOLDEN["schema_version"] == "1.0.0"
    assert SCHEMA_FINGERPRINT == GOLDEN["schema_fingerprint"] == PUBLISHED_1_0_0
    assert FEATURE_NAMES == tuple(GOLDEN["feature_names"])
    assert len(FEATURE_NAMES) == len(set(FEATURE_NAMES)) == 30
    assert [feature.index for feature in CONTRACT.features] == list(range(30))
    assert Counter(feature.category for feature in CONTRACT.features) == {
        "permission": 20,
        "suspicious_api": 5,
        "manifest": 4,
        "native_library": 1,
    }
    assert FEATURE_NAMES == (
        *PERMISSION_FEATURES,
        *API_COUNT_FEATURES,
        *MANIFEST_COUNT_FEATURES,
        "has_native_library",
    )
    assert len(BINARY_FEATURES) == 21 and len(COUNT_FEATURES) == 9


def test_every_definition_is_explicit_and_immutable() -> None:
    for feature in CONTRACT.features:
        assert feature.data_type == "integer"
        assert feature.minimum == feature.default == 0
        assert feature.maximum == (1 if feature.semantics == "binary" else MAX_COUNT)
        assert feature.missing_value_policy == "reject"
        assert feature.default_behavior == "zero_only_after_successful_extraction"
        assert feature.extraction_meaning.strip()
        with pytest.raises(FrozenInstanceError):
            feature.index = 99
    with pytest.raises(FrozenInstanceError):
        CONTRACT.schema_version = "2.0.0"


def test_serialization_and_fingerprint_are_independently_reproducible(tmp_path: Path) -> None:
    serialized = CONTRACT.to_json()
    document = json.loads(serialized)
    assert document.pop("schema_fingerprint") == PUBLISHED_1_0_0
    canonical = json.dumps(
        document, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    ).encode("ascii")
    assert hashlib.sha256(canonical).hexdigest() == PUBLISHED_1_0_0
    assert FeatureContract.from_json(serialized) == CONTRACT
    path = tmp_path / "contract.json"
    path.write_text(serialized, encoding="utf-8")
    assert FeatureContract.load(path) == CONTRACT
    assert (
        FeatureContract.from_json(
            json.dumps(
                document
                | {
                    "schema_fingerprint": PUBLISHED_1_0_0,
                },
                indent=4,
            )
        ).to_json()
        == serialized
    )
    # Object key order and platform line endings are not part of the fingerprint.
    reordered = dict(reversed(list(json.loads(serialized).items())))
    pretty = json.dumps(reordered, indent=2).replace("\n", "\r\n")
    assert FeatureContract.from_json(pretty).fingerprint == SCHEMA_FINGERPRINT


def test_fingerprint_is_stable_in_an_independent_process() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "from androidsafe import SCHEMA_FINGERPRINT; print(SCHEMA_FINGERPRINT)",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout.strip() == PUBLISHED_1_0_0


@pytest.mark.parametrize("sample", GOLDEN["valid_examples"], ids=lambda sample: sample["id"])
def test_synthetic_golden_examples(sample: dict, tmp_path: Path) -> None:
    assert sample["synthetic"] is True and sample["label"] is None
    vector = ExtractedVector.from_mapping(sample["features"])
    assert json.loads(vector.to_json()) == sample["vector"]
    assert ExtractedVector.from_json(json.dumps(sample["vector"])) == vector
    assert vector.validate() == tuple(sample["vector"]["values"])
    assert validate_feature_vector(sample["features"]) == tuple(float(v) for v in vector.values)
    assert validate_model_compatibility(CONTRACT.identity, vector) == validate_feature_vector(
        sample["features"]
    )
    path = tmp_path / "synthetic-vector.json"
    path.write_text(vector.to_json(), encoding="utf-8")
    assert ExtractedVector.load(path) == vector


@pytest.mark.parametrize(
    "case",
    GOLDEN["invalid_examples"]["cases"],
    ids=lambda case: case["id"],
)
def test_golden_invalid_examples(case: dict) -> None:
    """Apply documented fixture mutations to the explicitly identified base example."""
    base = next(
        sample
        for sample in GOLDEN["valid_examples"]
        if sample["id"] == GOLDEN["invalid_examples"]["base_example"]
    )
    features = base["features"].copy()
    document = copy.deepcopy(base["vector"])
    operation = case["operation"]
    with pytest.raises(FeatureValidationError) as error:
        if operation == "remove_feature":
            del features[case["feature"]]
            ExtractedVector.from_mapping(features)
        elif operation in ("set_feature", "set_special_float"):
            features[case["feature"]] = (
                float(case["special"]) if operation == "set_special_float" else case["value"]
            )
            ExtractedVector.from_mapping(features)
        else:
            if operation == "swap_names":
                left, right = case["positions"]
                names = document["feature_names"]
                names[left], names[right] = names[right], names[left]
            elif operation == "remove_value":
                document["values"].pop()
            elif operation == "append_value":
                document["values"].append(case["value"])
            elif operation == "set_vector_field":
                document[case["field"]] = case["value"]
            else:
                pytest.fail("Unknown golden fixture operation")
            ExtractedVector.from_json(json.dumps(document))
    assert error.value.code == case["code"]


def test_mapping_order_is_irrelevant_but_explicit_vector_order_is_checked() -> None:
    features = example()
    reversed_mapping = dict(reversed(list(features.items())))
    assert ExtractedVector.from_mapping(features) == ExtractedVector.from_mapping(reversed_mapping)
    with pytest.raises(FeatureValidationError, match="Ordered feature names"):
        CONTRACT.validate_ordered(tuple(reversed(FEATURE_NAMES)), [0] * 30)
    # Permute both names and values: even a consistent foreign order must fail.
    vector = ExtractedVector.from_mapping(features)
    permuted = replace(vector, feature_names=vector.feature_names[::-1], values=vector.values[::-1])
    with pytest.raises(FeatureValidationError) as error:
        validate_model_compatibility(CONTRACT.identity, permuted)
    assert error.value.code == "feature_order"


@pytest.mark.parametrize("name", COUNT_FEATURES)
def test_count_boundaries_are_exactly_representable_as_model_floats(name: str) -> None:
    features = example()
    features[name] = MAX_COUNT
    vector = ExtractedVector.from_mapping(features)
    result = validate_model_compatibility(CONTRACT.identity, vector)
    assert result[FEATURE_NAMES.index(name)] == MAX_COUNT
    features[name] = MAX_COUNT + 1
    with pytest.raises(FeatureValidationError):
        ExtractedVector.from_mapping(features)


@pytest.mark.parametrize(
    "value",
    [Decimal("1"), Fraction(10**1000), [], {}, b"1", 1 + 0j],
    ids=["decimal", "large_fraction", "list", "dict", "bytes", "complex"],
)
def test_no_numeric_or_container_coercion(value: object) -> None:
    features = example()
    features[COUNT_FEATURES[0]] = value
    with pytest.raises(FeatureValidationError) as error:
        CONTRACT.validate_mapping(features)
    assert error.value.code == "invalid_type"


def test_model_metadata_serialization_and_exact_compatibility() -> None:
    expected = SchemaIdentity.from_json(CONTRACT.identity.to_json())
    assert expected == CONTRACT.identity
    vector = ExtractedVector.from_mapping(example())
    for metadata, code in (
        (replace(expected, schema_version="1.0.1"), "schema_version"),
        (replace(expected, schema_version="2.0.0"), "schema_version"),
        (replace(expected, schema_fingerprint="0" * 64), "schema_fingerprint"),
    ):
        with pytest.raises(SchemaCompatibilityError) as error:
            validate_model_compatibility(metadata, vector)
        assert error.value.code == code
    with pytest.raises(SchemaCompatibilityError):
        validate_model_compatibility(expected, replace(vector, schema_fingerprint="0" * 64))


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "permission_read_sms_v2"),
        ("extraction_meaning", "Changed extraction rule"),
        ("index", 1),
        ("data_type", "float"),
    ],
)
def test_semantic_edits_cannot_reuse_the_published_fingerprint(field: str, value: object) -> None:
    document = json.loads(CONTRACT.to_json())
    document["features"][0][field] = value
    with pytest.raises(FeatureValidationError):
        FeatureContract.from_json(json.dumps(document))


def test_explicitly_versioned_alternative_contract_requires_matching_model() -> None:
    changed_feature = replace(CONTRACT.features[0], extraction_meaning="New intentional semantics")
    changed = replace(
        CONTRACT,
        schema_version="2.0.0",
        features=(
            changed_feature,
            *CONTRACT.features[1:],
        ),
    )
    assert changed.fingerprint != CONTRACT.fingerprint
    assert FeatureContract.from_json(changed.to_json()) == changed
    vector = ExtractedVector.from_mapping(example(), changed)
    assert ExtractedVector.from_json(vector.to_json(changed), changed) == vector
    assert len(validate_model_compatibility(changed.identity, vector, changed)) == 30
    with pytest.raises(SchemaCompatibilityError):
        validate_model_compatibility(CONTRACT.identity, vector, changed)
    # A content edit without a version bump still fails an existing model's fingerprint.
    unversioned = replace(changed, schema_version=SCHEMA_VERSION)
    unversioned_vector = ExtractedVector.from_mapping(example(), unversioned)
    with pytest.raises(SchemaCompatibilityError) as error:
        validate_model_compatibility(CONTRACT.identity, unversioned_vector, unversioned)
    assert error.value.code == "schema_fingerprint"


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_feature",
        "duplicate_name",
        "duplicate_index",
        "wrong_category",
        "wrong_semantics",
        "missing_meaning",
        "boolean_index",
        "float_maximum",
        "bad_version",
        "bad_format",
        "missing_policy",
        "extra_field",
        "extra_feature_field",
    ],
)
def test_malformed_contract_documents_are_rejected(mutation: str) -> None:
    document = json.loads(CONTRACT.to_json())
    first = document["features"][0]
    if mutation == "missing_feature":
        document["features"].pop()
    elif mutation == "duplicate_name":
        document["features"][1]["name"] = first["name"]
    elif mutation == "duplicate_index":
        document["features"][1]["index"] = 0
    elif mutation == "wrong_category":
        first["category"] = "manifest"
    elif mutation == "wrong_semantics":
        first["semantics"] = "count"
    elif mutation == "missing_meaning":
        first["extraction_meaning"] = ""
    elif mutation == "boolean_index":
        first["index"] = False
    elif mutation == "float_maximum":
        first["maximum"] = 1.0
    elif mutation == "bad_version":
        document["schema_version"] = "01.0.0"
    elif mutation == "bad_format":
        document["contract_format_version"] = True
    elif mutation == "missing_policy":
        first["missing_value_policy"] = "impute"
    elif mutation == "extra_field":
        document["unknown"] = 1
    else:
        first["unknown"] = 1
    with pytest.raises(FeatureValidationError):
        FeatureContract.from_json(json.dumps(document))


@pytest.mark.parametrize(
    "loader", [FeatureContract.from_json, ExtractedVector.from_json, SchemaIdentity.from_json]
)
@pytest.mark.parametrize(
    "payload",
    [
        "[]",
        "null",
        "{}",
        '{"schema_version":"1.0.0","schema_version":"2.0.0"}',
        '{"value":NaN}',
        '{"value":Infinity}',
        b"\xff",
        b"x" * (1024 * 1024 + 1),
    ],
    ids=[
        "array",
        "null",
        "empty_object",
        "duplicate_key",
        "nan",
        "infinity",
        "bad_encoding",
        "oversized",
    ],
)
def test_malformed_or_ambiguous_json_is_rejected(
    loader: Callable[[str | bytes], object],
    payload: str | bytes,
) -> None:
    with pytest.raises(FeatureValidationError):
        loader(payload)


def test_serialized_vector_cannot_bypass_value_validation() -> None:
    document = copy.deepcopy(GOLDEN["valid_examples"][0]["vector"])
    for value in (None, True, "0", 0.0, -1, 2):
        document["values"][0] = value
        with pytest.raises(FeatureValidationError):
            ExtractedVector.from_json(json.dumps(document))
    vector = ExtractedVector.from_mapping(example())
    with pytest.raises(FeatureValidationError):
        replace(vector, values=(2, *vector.values[1:])).to_json()
