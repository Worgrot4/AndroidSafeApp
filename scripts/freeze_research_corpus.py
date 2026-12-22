"""Seal the audited local academic corpus for the 30-feature extractor."""

import hashlib
import json
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from androidsafe.corpus import allocate_groups, check_disjoint, verify_lock
from androidsafe.corpus_sources import CorpusError, private_path, read_private, write_private
from androidsafe.feature_dataset import sha256
from androidsafe.permissions import restrict_permissions


def main():
    source = private_path(Path(".private/research-import-v2"))
    root = private_path(Path(".private/corpus/v2"))
    if root.exists():
        verify_lock(root)
        print("Verified existing frozen research corpus")
        return
    audit_path = source / "grouping" / "group-audit.json"
    audit = read_private(audit_path)
    if any(reason.startswith("archive_worker_") for reason in audit["excluded"]):
        raise CorpusError("resolve_worker_failures_before_freeze")
    eligible = [row for row in audit["records"] if "excluded" not in row]
    if any(not row.get("signer_sha256s") or not row.get("package_name") or
           (row["label"] == "malicious" and not row.get("malware_family")) for row in eligible):
        raise CorpusError("missing_group_metadata")
    assigned = allocate_groups(eligible, {}, minimum_train_groups=5)
    check_disjoint(assigned)
    policy = {"labels": "source_assigned", "grouping": ["sha256", "primary_dex_sha256",
              "package_name", "signer_sha256s", "malware_family"], "seed": 42,
              "split": {"train": 0.8, "validation": 0.1, "test": 0.1,
                        "minimum_training_groups_per_class": 5},
              "scope": "Readable researcher-supplied archives with complete grouping metadata."}
    summary = {"accepted": len(assigned), "excluded": audit["excluded"],
               "partition_labels": {p: dict(Counter(r["label"] for r in assigned
                                                    if r["partition"] == p))
                                    for p in ("train", "validation", "test")},
               "cross_partition_relatedness_conflicts": 0}
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as temporary:
        staging = Path(temporary) / "release"
        samples = staging / "samples"
        samples.mkdir(parents=True)
        restrict_permissions(staging, directory=True)
        for row in assigned:
            name = row["sha256"] + ".apk"
            shutil.copyfile(private_path(source / name), samples / name)
            row["apk_path"] = "samples/" + name
        manifest = {"format_version": 1, "corpus_version": "2.0.0", "policy": policy,
                    "inventory_sha256": sha256(source / "inventory.json"),
                    "observations_sha256": sha256(source / "observations.jsonl"),
                    "audit_sha256": sha256(audit_path),
                    "summary": summary, "records": assigned}
        write_private(staging / "manifest.json", manifest, exclusive=True)
        write_private(staging / "lock.json", {"format_version": 1, "corpus_version": "2.0.0",
                      "manifest_sha256": sha256(staging / "manifest.json"), "summary": summary,
                      "policy_sha256": hashlib.sha256(json.dumps(policy, sort_keys=True)
                                                      .encode()).hexdigest()}, exclusive=True)
        verify_lock(staging)
        staging.rename(root)
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
