"""T15 corpus acquisition, related-app audit and immutable grouped split manifests."""

import argparse
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from importlib.resources import files
from pathlib import Path

from androidsafe.apk_validation import valid_digest
from androidsafe.config import load_settings
from androidsafe.corpus_sources import (
    CorpusError,
    acquire,
    corpus_operation,
    family_annotations,
    inspect_sample,
    label_for_metadata,
    private_path,
    read_private,
    select_candidates,
    write_private,
)
from androidsafe.storage import StorageError

PARTITIONS = ("train", "validation", "test")


def load_policy() -> dict:
    return json.loads(files("androidsafe").joinpath(
        "contracts", "corpus-policy-1.0.0.json",
    ).read_text(encoding="utf-8"))


def related_keys(row: dict):
    for key in ("sha256", "package_name", "primary_dex_sha256", "explicit_related_group",
                "malware_family"):
        if row.get(key):
            yield key, row[key]
    for signer in row.get("signer_sha256s", []):
        yield "signer_sha256", signer


def group_records(records: list[dict]) -> list[list[dict]]:
    parents = list(range(len(records)))

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    seen = {}
    for index, record in enumerate(records):
        for marker in related_keys(record):
            if marker in seen:
                parents[find(index)] = find(seen[marker])
            seen[marker] = index
    groups = {}
    for index, record in enumerate(records):
        groups.setdefault(find(index), []).append(record)
    return list(groups.values())


def allocate_groups(records: list[dict], pilot_keys: dict[str, set], seed: int = 42,
                    *, minimum_train_groups: int = 1) -> list[dict]:
    """Deterministic, label-aware allocation; never inspect extracted features or scores."""
    if len({record["sha256"] for record in records}) != len(records):
        raise CorpusError("duplicate_hash")
    if {record["label"] for record in records} != {"benign", "malicious"}:
        raise CorpusError("both_labels_required")
    totals = Counter(record["label"] for record in records)
    ratios = load_policy()["split"]
    counts = {name: Counter() for name in PARTITIONS}
    groups = []
    for members in group_records(records):
        members = sorted(members, key=lambda record: record["sha256"])
        group_id = hashlib.sha256("\n".join(row["sha256"] for row in members).encode()).hexdigest()
        forced = any(value in pilot_keys.get(key, ()) for row in members
                     for key, value in related_keys(row))
        tie = hashlib.sha256(f"{seed}:{group_id}".encode()).hexdigest()
        groups.append((not forced, -len(members), tie, group_id, members))
    assigned = []
    remaining = Counter(label for *_, members in groups for label in {r["label"] for r in members})
    train_groups = Counter()
    for unforced, _, _, group_id, members in sorted(groups):
        labels = Counter(row["label"] for row in members)

        def cost(partition, labels=labels):
            return sum(
                ((counts[partition][label] + labels[label] - totals[label] * ratios[partition])**2
                 - (counts[partition][label] - totals[label] * ratios[partition])**2)
                / max(totals[label] * ratios[partition], 1)
                for label in totals
            )

        reserve = any(train_groups[label] + remaining[label] <= minimum_train_groups
                      for label in labels)
        partition = (min(PARTITIONS, key=lambda name: (cost(name), PARTITIONS.index(name)))
                     if unforced and not reserve else "train")
        remaining.subtract(labels.keys())
        if partition == "train":
            train_groups.update(labels.keys())
        counts[partition].update(labels)
        assigned.extend({**row, "group_id": group_id, "partition": partition,
                         "inspected_pilot_related": not unforced} for row in members)
    if (any(train_groups[label] < minimum_train_groups for label in totals)
        or any(not all(counts[part][label] for label in totals) for part in PARTITIONS)):
        raise CorpusError("insufficient_independent_groups_for_both_labels")
    return sorted(assigned, key=lambda row: row["sha256"])


def check_disjoint(records: list[dict]) -> None:
    hashes = set()
    keys = {}
    for row in records:
        digest = row.get("sha256")
        if type(digest) is not str or not valid_digest(digest) or digest in hashes:
            raise CorpusError("duplicate_or_invalid_hash")
        hashes.add(digest)
        part = row.get("partition")
        if part not in PARTITIONS:
            raise CorpusError("invalid_partition")
        if row.get("inspected_pilot_related") and part != "train":
            raise CorpusError("pilot_leakage")
        for key in [*related_keys(row), ("group_id", row["group_id"])]:
            if key in keys and keys[key] != part:
                raise CorpusError("related_group_leakage")
            keys[key] = part


def _pilot_keys(path: Path) -> dict[str, set]:
    audit = read_private(path)
    if audit.get("valid") is not True or not audit.get("records"):
        raise CorpusError("valid_pilot_audit_required")
    keys = {"sha256": set(), "package_name": set(), "primary_dex_sha256": set(),
            "explicit_related_group": set()}
    for record in audit["records"]:
        keys["sha256"].add(record["sha256"])
        keys["package_name"].add(record["package_name"])
        if record.get("explicit_related_group"):
            keys["explicit_related_group"].add(record["explicit_related_group"])
        source = private_path(Path(record["apk_path"]))
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
                raise CorpusError("pilot_changed")
        try:
            keys["primary_dex_sha256"].add(inspect_sample(source)["primary_dex_sha256"])
        except CorpusError as error:
            # The known malformed pilot still excludes its hash/package.
            if str(error) not in {"dex_header", "archive_rejected", "manifest_rejected"}:
                raise
    return keys


def audit_records(root: Path, plan: dict) -> tuple[list[dict], dict]:
    candidates = {}
    duplicate_candidates = 0
    for record in plan["records"]:
        digest = record["sha256"]
        if digest in candidates:
            if record["label"] != candidates[digest]["label"]:
                raise CorpusError("conflicting_hash_labels")
            duplicate_candidates += 1
        candidates[digest] = record
    latest, failures, duplicate_entries = {}, Counter(), 0
    with (root / "acquisition.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            if not line.endswith("\n") or len(line) > 64 * 1024:
                raise CorpusError("incomplete_or_oversized_journal_record")
            item = json.loads(line)
            if item.get("status") != "verified":
                failures[item.get("reason", "unknown")] += 1
                continue
            digest = item["sha256"]
            if digest not in candidates:
                raise CorpusError("sample_not_in_selection")
            if digest in latest:
                duplicate_entries += 1
                if item["label"] != latest[digest]["label"]:
                    raise CorpusError("conflicting_hash_labels")
            latest[digest] = item
    verified = []
    for digest, row in latest.items():
        metadata = candidates[digest]["source_record"]
        if (label_for_metadata(metadata) != row["label"] or row["source_record"] != metadata
            or row.get("family") != candidates[digest].get("family")
            or row["package_name"] != metadata["pkg_name"]
            or not valid_digest(row["primary_dex_sha256"])):
            raise CorpusError("metadata_or_group_identity_mismatch")
        path = private_path(root / "samples" / f"{digest}.apk")
        if path.stat().st_nlink != 1 or path.stat().st_size != int(metadata["apk_size"]):
            raise CorpusError("sample_size_or_link")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise CorpusError("sample_content_changed")
        row = {**row, "apk_path": f"samples/{digest}.apk"}
        verified.append(row)
    return verified, {"accepted": len(verified), "rejected_attempts": dict(failures),
                      "duplicate_journal_entries_collapsed": duplicate_entries,
                      "duplicate_candidate_hashes_collapsed": duplicate_candidates,
                      "exact_sample_duplicates": 0}


def freeze(root: Path, pilot_audit: Path, *, version: str, allow_shortfall: bool = False) -> dict:
    root = private_path(root)
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise CorpusError("version_required")
    with corpus_operation(root):
        if (root / "manifest.json").exists() or (root / "lock.json").exists():
            raise CorpusError("corpus_already_frozen_or_incomplete_freeze")
        plan = read_private(root / "selection.json")
        selection_sha = hashlib.sha256((root / "selection.json").read_bytes()).hexdigest()
        if read_private(root / "acquisition-state.json").get("selection_sha256") != selection_sha:
            raise CorpusError("selection_changed")
        records, audit = audit_records(root, plan)
        if len(records) < plan["target"] and not allow_shortfall:
            raise CorpusError("target_not_met_use_explicit_shortfall")
        assigned = allocate_groups(records, _pilot_keys(pilot_audit))
        check_disjoint(assigned)
        families = Counter(row["family"] for row in assigned if row.get("family"))
        counts = {part: dict(Counter(row["label"] for row in assigned if row["partition"] == part))
                  for part in PARTITIONS}
        scan_dates = [datetime.fromisoformat(row["source_record"]["vt_scan_date"]).date()
                      for row in assigned]
        summary = {
            **audit, "labels": dict(Counter(row["label"] for row in assigned)),
            "family_counts": dict(families), "known_family_count": len(families),
            "unknown_malicious_family_count": sum(r["label"] == "malicious" and not r.get("family")
                                                  for r in assigned),
            "benign_family_not_applicable_count": sum(row["label"] == "benign" for row in assigned),
            "related_groups": len({row["group_id"] for row in assigned}),
            "repeated_packages": len(assigned) - len({row["package_name"] for row in assigned}),
            "repeated_primary_dex": len(assigned) - len({r["primary_dex_sha256"]
                                                        for r in assigned}),
            "partition_labels": counts,
            "achieved_fractions": {part: sum(counts[part].values()) / len(assigned)
                                   for part in PARTITIONS},
            "inspected_pilot_related_training_samples": sum(r["inspected_pilot_related"]
                                                            for r in assigned),
            "oldest_vt_scan_date": min(scan_dates).isoformat(),
            "newest_vt_scan_date": max(scan_dates).isoformat(),
            "target_met": len(assigned) >= plan["target"], "four_families_met": len(families) >= 4,
            "requested_target": plan["target"],
            "cross_partition_relatedness_conflicts": 0,
            "retained_apk_bytes": sum(row["size_bytes"] for row in assigned),
        }
        policy = load_policy()
        manifest = {
            "format_version": 1, "corpus_version": version, "policy": policy,
            "created_at": datetime.now(UTC).isoformat(), "selection_sha256": selection_sha,
            "analysis_dependencies": {name: package_version(name)
                                      for name in ("androguard", "defusedxml")},
            "pilot_audit_sha256": hashlib.sha256(pilot_audit.read_bytes()).hexdigest(),
            "source": plan["source"], "family_source": plan["family_source"],
            "selection_bias": plan["selection_bias"], "summary": summary, "records": assigned,
        }
        write_private(root / "manifest.json", manifest, exclusive=True)
        manifest_sha = hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()
        policy_sha = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
        lock = {"format_version": 1, "corpus_version": version,
                "manifest_sha256": manifest_sha, "policy_sha256": policy_sha,
                "summary": summary}
        write_private(root / "lock.json", lock, exclusive=True)
        return lock


def verify_lock(root: Path, *, verify_files: bool = True) -> dict:
    root = private_path(root)
    lock = read_private(root / "lock.json")
    manifest_path = private_path(root / "manifest.json")
    if manifest_path.stat().st_size > 64 * 1024**2:
        raise CorpusError("manifest_size_limit")
    raw = manifest_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != lock.get("manifest_sha256"):
        raise CorpusError("manifest_changed")
    manifest = json.loads(raw)
    if (manifest["corpus_version"] != lock["corpus_version"]
        or manifest["summary"] != lock["summary"]
        or hashlib.sha256(json.dumps(manifest["policy"], sort_keys=True).encode()).hexdigest()
        != lock["policy_sha256"]):
        raise CorpusError("lock_identity_mismatch")
    check_disjoint(manifest["records"])
    for members in group_records(manifest["records"]):
        identity = hashlib.sha256("\n".join(sorted(row["sha256"] for row in members))
                                  .encode()).hexdigest()
        if any(row.get("group_id") != identity for row in members):
            raise CorpusError("group_identity_changed")
    if verify_files:
        for row in manifest["records"]:
            expected = f"samples/{row['sha256']}.apk"
            if row["apk_path"] != expected:
                raise CorpusError("sample_path")
            path = private_path(root / expected)
            if path.stat().st_nlink != 1 or path.stat().st_size != row["size_bytes"]:
                raise CorpusError("sample_size_or_link")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != row["sha256"]:
                    raise CorpusError("sample_content_changed")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(".private/corpus/v1"))
    actions = parser.add_subparsers(dest="action", required=True)
    select = actions.add_parser("select")
    select.add_argument("--target", type=int, default=10000)
    select.add_argument("--max-apk-bytes", type=int, default=512 * 1024)
    select.add_argument("--family-labels", type=Path, required=True)
    select.add_argument("--family-source-url", required=True)
    get = actions.add_parser("acquire")
    get.add_argument("--workers", type=int, default=8)
    get.add_argument("--reserve-bytes", type=int, default=512 * 1024**2)
    get.add_argument("--fill-class-shortfall", action="store_true")
    lock = actions.add_parser("freeze")
    lock.add_argument("--pilot-audit", type=Path, default=Path(".private/pilot/t06-audit.json"))
    lock.add_argument("--version", required=True)
    lock.add_argument("--allow-shortfall", action="store_true")
    actions.add_parser("verify")
    args = parser.parse_args()
    try:
        root = private_path(args.root)
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        if args.action == "select":
            if (root / "selection.json").exists():
                raise CorpusError("selection_already_exists")
            labels, source = family_annotations(args.family_labels, args.family_source_url)
            plan = select_candidates(target=args.target, max_apk_bytes=args.max_apk_bytes,
                                     families=labels, family_source=source)
            write_private(root / "selection.json", plan, exclusive=True)
            print(json.dumps({"candidate_counts": plan["candidate_counts"],
                              "stop_reason": plan["stop_reason"]}))
        elif args.action == "acquire":
            print(json.dumps(acquire(root / "selection.json", key=load_settings().androzo_api_key,
                                     workers=args.workers, reserve_bytes=args.reserve_bytes,
                                     fill_class_shortfall=args.fill_class_shortfall)))
        elif args.action == "freeze":
            print(json.dumps(freeze(root, args.pilot_audit, version=args.version,
                                    allow_shortfall=args.allow_shortfall)["summary"]))
        else:
            print(json.dumps(verify_lock(root)["summary"]))
    except CorpusError as error:
        print(f"Corpus operation failed: {error}")
        return 1
    except (OSError, ValueError, TypeError, KeyError, StorageError):
        # Authenticated request URLs and provider diagnostics never reach the CLI.
        print("Corpus operation failed; inspect private inputs, disk reserve and source access")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
