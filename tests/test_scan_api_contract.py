"""T09 contract snapshots only; no HTTP server, database or model is exercised."""

import copy
import json
from importlib.resources import files
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from openapi_spec_validator import OpenAPIV31SpecValidator

from androidsafe.config import AnalysisLimits
from androidsafe.feature_schema import SCHEMA_FINGERPRINT, SCHEMA_VERSION

CONTRACT = json.loads(files("androidsafe").joinpath(
    "contracts/scan-api-1.0.0.json",
).read_text(encoding="utf-8"))
EXAMPLES = json.loads((Path(__file__).parent / "fixtures/scan_api/examples-1.0.0.json").read_text(
    encoding="utf-8",
))["examples"]


def validator(schema: dict) -> Draft202012Validator:
    return Draft202012Validator(
        {**schema, "components": CONTRACT["components"]}, format_checker=FormatChecker(),
    )


def scan_validator(name: str = "Scan") -> Draft202012Validator:
    return validator({"$ref": f"#/components/schemas/{name}"})


def test_component_schemas_and_local_references() -> None:
    assert CONTRACT["openapi"] == "3.1.1"
    assert CONTRACT["info"]["version"] == "1.0.0"
    for schema in CONTRACT["components"]["schemas"].values():
        Draft202012Validator.check_schema(schema)

    def walk(value):
        if isinstance(value, dict):
            if "$ref" in value:
                reference = value["$ref"]
                assert reference.startswith("#/"), "Contract must resolve offline"
                target = CONTRACT
                for part in reference[2:].split("/"):
                    target = target[part]
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(CONTRACT)


def test_openapi_document_conforms_to_specification() -> None:
    OpenAPIV31SpecValidator(CONTRACT).validate()


@pytest.mark.parametrize("name", EXAMPLES)
def test_valid_scan_snapshots(name: str) -> None:
    scan_validator().validate(EXAMPLES[name])
    classification = EXAMPLES[name]["classification"]
    if classification is not None:
        assert classification["feature_schema"] == {
            "schema_version": SCHEMA_VERSION, "schema_fingerprint": SCHEMA_FINGERPRINT,
        }
        score = classification["score"]
        assert (classification["verdict"] == "malicious") == (
            score["value"] >= score["threshold"]
        )


@pytest.mark.parametrize(("example", "path", "value"), [
    ("queued", ("scan_id",), "not-a-scan-id"),
    ("queued", ("scan_id",), "00000000-0000-4000-8000-000000000001\n"),
    ("queued", ("sample", "sha256"), "../../secret"),
    ("queued", ("sample", "sha256"), "a" * 64 + "\n"),
    ("queued", ("sample", "size_bytes"), 0),
    ("queued", ("sample", "size_bytes"), True),
    ("queued", ("created_at",), "yesterday"),
    ("queued", ("created_at",), "2026-02-30T12:00:00Z"),
    ("queued", ("created_at",), "2026-11-13T12:00:00+01:00"),
    ("queued", ("classification",), EXAMPLES["calibrated_benign"]["classification"]),
    ("analyzing", ("error",), {"code": "parse_failed"}),
    ("queued", ("explanation",), EXAMPLES["explanation_pending"]["explanation"]),
    ("completed_without_explanation", ("classification",), None),
    ("completed_without_explanation", ("error",), {"code": "parse_failed"}),
    ("scan_failed", ("error",), None),
    ("scan_failed", ("explanation",), EXAMPLES["explanation_failed"]["explanation"]),
    ("explanation_pending", ("explanation", "text"), "Premature explanation"),
    ("explanation_completed", ("explanation", "text"), None),
    ("explanation_completed", ("explanation", "text"), ""),
    ("explanation_completed", ("explanation", "text"), "x" * 8001),
    ("explanation_failed", ("explanation", "error"), None),
    ("explanation_failed", ("explanation", "error", "code"), "raw provider secret"),
    ("calibrated_benign", ("classification", "score", "value"), 1.1),
    ("calibrated_benign", ("classification", "score", "threshold"), -0.1),
    ("calibrated_benign", ("classification", "score", "calibration_version"), None),
    ("completed_without_explanation", ("classification", "score", "calibration_version"), "1.0.0"),
    ("calibrated_benign", ("classification", "model", "version"), "latest"),
    ("calibrated_benign", ("classification", "model", "version"), "1.0.0\n"),
    ("calibrated_benign", ("classification", "feature_schema", "schema_fingerprint"), "unknown"),
])
def test_rejects_inconsistent_or_invalid_snapshots(example: str, path: tuple, value) -> None:
    document = copy.deepcopy(EXAMPLES[example])
    target = document
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value
    with pytest.raises(ValidationError):
        scan_validator().validate(document)


@pytest.mark.parametrize("name", EXAMPLES)
def test_no_private_path_or_unexpected_fields(name: str) -> None:
    document = copy.deepcopy(EXAMPLES[name])
    document["storage_path"] = "/private/internal/sample.apk"
    with pytest.raises(ValidationError):
        scan_validator().validate(document)
    del document["storage_path"]
    del document["explanation"]
    with pytest.raises(ValidationError):
        scan_validator().validate(document)


def test_acceptance_cannot_claim_a_completed_scan() -> None:
    scan_validator("AcceptedScan").validate(EXAMPLES["queued"])
    with pytest.raises(ValidationError):
        scan_validator("AcceptedScan").validate(EXAMPLES["completed_without_explanation"])


def test_explanation_outage_preserves_classification_fixture() -> None:
    completed = EXAMPLES["completed_without_explanation"]
    for name in ("explanation_pending", "explanation_completed", "explanation_failed"):
        assert EXAMPLES[name]["status"] == completed["status"] == "completed"
        assert EXAMPLES[name]["classification"] == completed["classification"]
        assert EXAMPLES[name]["scan_id"] == completed["scan_id"]


def test_decision_scores_are_not_limited_to_probability_range() -> None:
    document = copy.deepcopy(EXAMPLES["completed_without_explanation"])
    document["classification"]["score"]["value"] = 12.5
    scan_validator().validate(document)


def test_state_tables_cover_all_states_and_terminal_results() -> None:
    tables = CONTRACT["x-state-transitions"]
    for name, schema_name in (("scan", "Scan"), ("explanation", "Explanation")):
        statuses = CONTRACT["components"]["schemas"][schema_name]["properties"]["status"]["enum"]
        assert set(tables[name]) == set(statuses)
        assert all(set(targets) <= set(statuses) for targets in tables[name].values())
        assert tables[name]["completed"] == tables[name]["failed"] == []
    assert tables["scan"]["queued"] == ["analyzing", "failed"]
    assert tables["explanation"]["not_requested"] == ["pending"]


def test_http_surface_authentication_privacy_and_error_codes() -> None:
    assert CONTRACT["security"] == [{"bearerAuth": []}]
    assert set(CONTRACT["paths"]) == {"/api/v1/scans", "/api/v1/scans/{scan_id}"}
    post = CONTRACT["paths"]["/api/v1/scans"]["post"]
    assert post["requestBody"]["required"] is True
    upload = post["requestBody"]["content"]["multipart/form-data"]["schema"]
    assert upload["required"] == ["apk"] and upload["additionalProperties"] is False
    assert str(AnalysisLimits().max_apk_bytes) in post["description"]
    assert post["responses"]["202"]["headers"]["Location"]["required"] is True
    for item in CONTRACT["paths"].values():
        for operation in item.values():
            assert "security" not in operation  # Inherit mandatory root authentication.
            for status, response in operation["responses"].items():
                headers = response["headers"]
                assert headers["Cache-Control"]["schema"] == {"const": "no-store"}
                if status == "401":
                    assert headers["WWW-Authenticate"]["schema"] == {"const": "Bearer"}
                schema = response["content"]["application/json"]["schema"]
                if int(status) >= 400:
                    code = schema["allOf"][1]["properties"]["error"]["properties"]["code"]["const"]
                    validator(schema).validate({"api_version": "1.0.0", "error": {"code": code}})
                    with pytest.raises(ValidationError):
                        validator(schema).validate({
                            "api_version": "1.0.0", "error": {"code": "raw_exception"},
                        })
