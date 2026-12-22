"""Local academic archive audit and optional content-addressed corpus import."""

import argparse
import hashlib
import json
import os
import re
import tempfile
from collections import Counter
from pathlib import Path
from zipfile import BadZipFile, ZipFile, _EndRecData

from androidsafe.permissions import restrict_permissions
from androidsafe.storage import check_path

SOURCES = {
    "Drebin_dataset.zip": ("drebin", "malicious"),
    "amd_data.zip": ("amd", "malicious"),
    "benign_apps_1.zip": ("benign_1", "benign"),
    "benign_apps_2.zip": ("benign_2", "benign"),
}
CHUNK = 1024 * 1024


def bounded_zip(stream):
    # Read the same ZIP64-aware trailer used by ZipFile before it allocates
    # the central directory. The feature-vector archive has over 129k entries.
    end = _EndRecData(stream)
    if not end or end[4] > 200000 or end[5] > 32 * CHUNK:
        raise ValueError("Invalid or oversized central directory")
    return ZipFile(stream)


def copy_member(archive, member, output, limit, password=None):
    if member.file_size > limit:
        raise ValueError("Member exceeds import budget")
    digest = hashlib.sha256()
    count = 0
    with archive.open(member, pwd=password) as source:
        while chunk := source.read(CHUNK):
            count += len(chunk)
            if count > limit:
                raise ValueError("Expanded member exceeds import budget")
            digest.update(chunk)
            if output is not None:
                output.write(chunk)
    if count != member.file_size:
        raise ValueError("Incomplete member")
    return digest.hexdigest()


def inspect(stream, name, source, label, root, ledger, seen, password, *, nested=False):
    stream.seek(0)
    report = {"archive": name, "bytes": stream.seek(0, 2)}
    stream.seek(0)
    report["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    children = []
    counts = Counter()
    with bounded_zip(stream) as archive:
        members = archive.infolist()
        counts["entries"] = len(members)
        counts["duplicate_names"] = len(members) - len({m.filename for m in members})
        counts["expanded_bytes"] = sum(m.file_size for m in members)
        if counts["expanded_bytes"] > 32 * 1024**3:
            raise ValueError("Archive exceeds expansion budget")
        for member in members:
            path = Path(member.filename)
            if (path.is_absolute() or path.drive or ".." in path.parts
                    or "\\" in member.filename or ":" in member.filename
                    or member.filename.startswith("/")):
                counts["unsafe_paths"] += 1
                continue
            if member.is_dir():
                continue
            if not nested and source == "drebin" and path.suffix.lower() == ".zip":
                with tempfile.TemporaryFile(dir=root) as scratch:
                    copy_member(archive, member, scratch, 2 * 1024**3)
                    children.append(inspect(scratch, path.name, source, label, root, ledger,
                                            seen, password, nested=True))
                continue
            candidate = path.suffix.lower() == ".apk" or (
                source == "drebin" and name.startswith("drebin-")
                and re.fullmatch("[a-fA-F0-9]{64}", path.name))
            if not candidate:
                continue
            counts["candidates"] += 1
            if member.flag_bits & 1 and not password:
                counts["encrypted_unread"] += 1
                continue
            with tempfile.TemporaryFile(dir=root) as scratch:
                digest = copy_member(archive, member, scratch, 128 * CHUNK, password)
                try:
                    with bounded_zip(scratch) as apk:
                        apk.getinfo("AndroidManifest.xml")
                except (BadZipFile, ValueError, KeyError):
                    counts["invalid_apk"] += 1
                    continue
                counts["apk_count"] += 1
                if digest in seen:
                    counts["duplicate_content"] += 1
                elif ledger is not None:
                    scratch.seek(0)
                    with (root / f"{digest}.apk").open("xb") as output:
                        while chunk := scratch.read(CHUNK):
                            output.write(chunk)
                seen.setdefault(digest, set()).add(label)
                if ledger is not None:
                    ledger.write(json.dumps({
                        "sha256": digest, "source": source, "archive": name,
                        "entry": member.filename, "label": label, "label_kind": "source_assigned",
                    }) + "\n")
    return {**report, **counts, "nested": children}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Directory containing the four research ZIPs")
    parser.add_argument("--import-apks", action="store_true")
    args = parser.parse_args()
    private = Path.cwd() / ".private"
    check_path(private)
    private.mkdir(mode=0o700, exist_ok=True)
    restrict_permissions(private, directory=True)
    destination = private / ("research-import-v2" if args.import_apks else "research-audit-v2")
    if destination.exists():
        parser.error("Release already exists")
    root = Path(tempfile.mkdtemp(dir=private, prefix="research-incomplete-"))
    restrict_permissions(root, directory=True)
    password = os.getenv("ANDROIDSAFE_DREBIN_PASSWORD", "").encode() or None
    seen = {}
    reports = []
    ledger = (root / "observations.jsonl").open("x") if args.import_apks else None
    try:
        for archive, (source, label) in SOURCES.items():
            with (args.directory / archive).open("rb") as stream:
                reports.append(inspect(stream, archive, source, label, root, ledger, seen,
                                       password if source == "drebin" else None))
            print(f"Audited {source}", flush=True)
    finally:
        if ledger:
            ledger.close()
    conflicts = sorted(digest for digest, labels in seen.items() if len(labels) > 1)
    if args.import_apks:
        (root / "excluded-conflicts.json").write_text(json.dumps(conflicts))
    summary = {"archives": reports, "unique_readable_apks": len(seen),
               "conflicting_labels": len(conflicts)}
    (root / "inventory.json").write_text(json.dumps(summary, indent=2))
    root.rename(destination)
    print(f"Private inventory saved. Unique readable APKs={len(seen)} conflicts={len(conflicts)}")


if __name__ == "__main__":
    main()
