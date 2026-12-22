"""Aggregate ZIP inventory without extracting or executing archive members."""

import argparse
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path, PurePosixPath
from zipfile import BadZipFile, ZipFile

from androidsafe.scan_store import ScanStore, write_private_json


def inventory(path: Path, *, max_directory_bytes: int = 64 * 1024 * 1024) -> dict:
    """Bound central-directory allocation before ZipFile reads member metadata.

    ZIP64 directory sizes are checked before allocation. Member content is never read, so
    duplicate content cannot be established by this metadata-only operation.
    """
    with path.open("rb") as stream:
        before = path.stat()
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(max(0, before.st_size - 65557))
        tail = stream.read()
        offset = tail.rfind(b"PK\x05\x06")
        if offset < 0 or len(tail) - offset < 22:
            raise ValueError("Missing ZIP directory")
        fields = struct.unpack_from("<4s4H2LH", tail, offset)
        _, disk, directory_disk, disk_entries, entries, size, start, comment = fields
        if offset + 22 + comment != len(tail):
            raise ValueError("Invalid ZIP trailer")
        if disk or directory_disk or disk_entries != entries:
            raise ValueError("Multi-disk ZIP unsupported")
        if entries == 65535 or size == 0xffffffff or start == 0xffffffff:
            if offset < 20:
                raise ValueError("Missing ZIP64 locator")
            signature, zip_disk, position, disks = struct.unpack_from("<4sLQL", tail, offset - 20)
            if signature != b"PK\x06\x07" or zip_disk or disks != 1:
                raise ValueError("Invalid ZIP64 locator")
            stream.seek(position)
            record = stream.read(56)
            if len(record) != 56:
                raise ValueError("Truncated ZIP64 directory")
            values = struct.unpack("<4sQ2H2L4Q", record)
            if values[0] != b"PK\x06\x06" or values[4] or values[5]:
                raise ValueError("Invalid ZIP64 directory")
            disk_entries, entries, size, start = values[6:]
            if disk_entries != entries or entries > 100000:
                raise ValueError("ZIP64 entry budget exceeded")
        if size > max_directory_bytes or start + size > before.st_size:
            raise ValueError("ZIP directory exceeds inventory budget")
        stream.seek(0)
        with ZipFile(stream) as archive:
            members = archive.infolist()
            if len(members) != entries:
                raise ValueError("Inconsistent ZIP entry count")
            names = Counter(member.filename for member in members)
            files = [member for member in members if not member.is_dir()]
            apk_count = sum(member.filename.lower().endswith(".apk") for member in files)
            unsafe = sum(
                name.startswith(("/", "\\")) or "\\" in name or ":" in name
                or ".." in PurePosixPath(name).parts
                for name in (member.filename for member in members)
            )
            result = {
                "archive_size_bytes": before.st_size, "sha256": digest,
                "entry_count": len(members), "directory_count": len(members) - len(files),
                "apk_count": apk_count, "non_apk_count": len(files) - apk_count,
                "total_uncompressed_bytes": sum(member.file_size for member in files),
                "duplicate_filename_count": sum(count - 1 for count in names.values()),
                "unsafe_path_count": unsafe, "duplicate_content_checked": False,
            }
        after = path.stat()
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("Archive changed during inventory")
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", nargs="+", type=Path)
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        reports = [inventory(path) for path in args.archives]
        store = ScanStore(args.workspace)
        destination = store.root.parent / "archive-inventory.json"
        write_private_json(destination, {"format_version": 1, "archives": reports})
        print(json.dumps({"archives_in_input_order": reports}, indent=2))
        print("Private report saved to .private/archive-inventory.json")
    except (OSError, ValueError, BadZipFile, struct.error):
        print("Inventory failed; check archive structure, permissions and directory limits")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
