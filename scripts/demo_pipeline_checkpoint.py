"""Replay T11 against the private, pinned T06/T08/T10 pilot; never execute APK code."""

import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from androidsafe.analysis import analyze
from androidsafe.config import load_analysis_limits
from androidsafe.feature_schema import CONTRACT, ExtractedVector
from androidsafe.permissions import restrict_permissions
from androidsafe.pilot import audit_inventory
from androidsafe.storage import PrivateStorage
from androidsafe.tools import verify_apktool

REPO = Path(__file__).resolve().parents[1]


def pinned_document(relative: str, expected: str) -> dict:
    raw = (REPO / relative).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Pinned pilot evidence changed; review before replaying")
    return json.loads(raw)


def main() -> int:
    baseline = json.loads((REPO / "verification/t08-t10.json").read_text())
    evidence = baseline["private_evidence"]
    inventory = pinned_document(evidence["inventory.json"]["path"],
                                evidence["inventory.json"]["sha256"])
    reference = pinned_document(evidence["audit.json"]["path"],
                                evidence["audit.json"]["sha256"])
    jar = verify_apktool(REPO / ".private/tools/apktool_2.12.1.jar")
    audit = audit_inventory(inventory)
    if not audit["valid"] or audit["records_verified"] != 11:
        raise ValueError("Pilot provenance/integrity audit failed")
    if reference["schema_fingerprint"] != CONTRACT.fingerprint:
        raise ValueError("Feature contract changed; review the reference comparison")
    expected = {record["sha256"]: record for record in reference["records"]}
    if set(expected) != {record["sha256"] for record in audit["records"]}:
        raise ValueError("Pilot and reference membership differ")

    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    workspace = REPO / ".private/checkpoints/t11" / run_id
    storage = PrivateStorage(workspace, load_analysis_limits(REPO / "analysis-policy.toml"))
    for directory in (REPO / ".private/checkpoints", workspace.parent, workspace):
        restrict_permissions(directory, directory=True)
    # Keep fresh evidence separate from the pinned November 9 audit.
    private_audit = workspace / "pilot-audit.json"
    private_audit.write_text(json.dumps(audit, indent=2) + "\n")
    restrict_permissions(private_audit, directory=False)
    records = []
    comparisons = 0
    mismatches = 0
    for index, sample in enumerate(audit["records"], 1):
        admitted = storage.intake(Path(sample["apk_path"]))
        if admitted.sha256 != sample["sha256"]:
            raise ValueError("Admitted sample differs from audited source")
        report = analyze(storage, admitted.sha256, jar)
        old = expected[admitted.sha256]
        match = report["status"] == old["status"]
        item = {"sha256": admitted.sha256, "weak_label": sample["label"],
                "status": report["status"], "expected_status": old["status"]}
        if report["status"] == "succeeded":
            vector = ExtractedVector.from_json(json.dumps(report["vector"]))
            actual = dict(zip(vector.feature_names, vector.values, strict=True))
            differences = [name for name in CONTRACT.names
                           if actual[name] != old.get("independent_values", {}).get(name)]
            comparisons += len(vector.values)
            mismatches += len(differences)
            match = match and not differences
            item.update(vector=json.loads(vector.to_json()), mismatches=differences)
        else:
            item["error"] = report["error"]
            match = match and report["error"] == old.get("error") and "vector" not in report
        item["matches_reference"] = match
        records.append(item)
        print(f"sample={index:02d} status={report['status']} reference_match={match}", flush=True)

    counts = Counter(record["status"] for record in records)
    passed = (len(records) == 11 and counts == {"succeeded": 10, "failed": 1}
              and comparisons == 300 and mismatches == 0
              and all(record["matches_reference"] for record in records))
    summary = {
        "task": "T11", "run_id": run_id, "passed": passed,
        "purpose": "Static parsing and real feature vectors; no classification or accuracy claim",
        "pilot_records_verified": audit["records_verified"], "weak_labels": audit["labels"],
        "parser_counts": dict(counts), "feature_comparisons": comparisons,
        "feature_mismatches": mismatches, "schema_version": CONTRACT.schema_version,
        "schema_fingerprint": CONTRACT.fingerprint,
        "reference": {"path": evidence["audit.json"]["path"],
                      "sha256": evidence["audit.json"]["sha256"],
                      "comparison": "Fresh extraction versus pinned independently checked values; "
                                    "the independent disassembler was not rerun"},
        "successful_vectors_by_weak_label": dict(Counter(
            r["weak_label"] for r in records if r["status"] == "succeeded")),
        "failed_samples_have_no_vector": all(
            "vector" not in r for r in records if r["status"] == "failed"),
    }
    result = workspace / "replay.json"
    result.write_text(json.dumps({**summary, "records": records}, indent=2) + "\n")
    restrict_permissions(result, directory=False)
    summary_path = workspace / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    restrict_permissions(summary_path, directory=False)
    print(f"T11 passed={passed} vectors={counts['succeeded']} rejected={counts['failed']} "
          f"comparisons={comparisons} mismatches={mismatches}", flush=True)
    print(f"Private evidence: {workspace.relative_to(REPO).as_posix()}", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"T11 replay unavailable ({type(error).__name__}); check private pilot and tools.")
        sys.exit(1)
