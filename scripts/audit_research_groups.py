"""Build private grouping metadata from the imported research APKs."""

import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

from androidsafe.apk_validation import valid_digest
from androidsafe.corpus import allocate_groups, check_disjoint
from androidsafe.corpus_sources import CorpusError, inspect_sample, private_path, write_private


def inspect_record(record):
    digest = record["sha256"]
    if not valid_digest(digest):
        raise CorpusError("invalid_digest")
    path = private_path(Path(".private/research-import-v2") / f"{digest}.apk")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise CorpusError("sample_changed")
    try:
        metadata = inspect_sample(path, signing=True)
    except CorpusError as exc:
        return {"sha256": digest, "excluded": str(exc)}
    family = None
    if record["source"] == "amd":
        parts = PurePosixPath(record["entry"]).parts
        if len(parts) < 3 or parts[0] != "amd_data":
            raise CorpusError("unknown_amd_family_layout")
        family = parts[1].casefold()
    return {**metadata, "sha256": digest, "size_bytes": path.stat().st_size,
            "malware_family": family, "label": record["label"], "label_kind": record["label_kind"]}


def main():
    root = private_path(Path(".private/research-import-v2"))
    records = {}
    conflicts = set(json.loads((root / "excluded-conflicts.json").read_text()))
    with (root / "observations.jsonl").open(encoding="utf-8") as ledger:
        for line in ledger:
            row = json.loads(line)
            if row["sha256"] in conflicts:
                continue
            previous = records.setdefault(row["sha256"], row)
            if previous != row:
                raise CorpusError("reconcile_duplicate_provenance_before_split")
    with ThreadPoolExecutor(max_workers=4) as pool:
        inspected = []
        for index, result in enumerate(pool.map(inspect_record, records.values()), 1):
            inspected.append(result)
            if index % 250 == 0:
                print(f"Audited {index}/{len(records)}", flush=True)
    excluded = Counter(row["excluded"] for row in inspected if "excluded" in row)
    eligible = [row for row in inspected if "excluded" not in row]
    audit = {"records": inspected, "excluded": dict(excluded)}
    write_private(root / "grouping" / "group-audit.json", audit)
    print("Eligible", len(eligible), "excluded", dict(excluded), flush=True)
    assigned = allocate_groups(eligible, {})
    check_disjoint(assigned)
    print("Candidate partition counts", dict(Counter((r["partition"], r["label"])
                                                     for r in assigned)))


if __name__ == "__main__":
    main()
