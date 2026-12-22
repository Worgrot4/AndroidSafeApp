"""Bounded ZIP validation. No extraction, DEX loading, or APK execution."""

import re
import stat
import struct
import time
import unicodedata
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

from androidsafe.config import AnalysisLimits


class InvalidApk(ValueError):
    """An APK failed intake policy. Messages never contain untrusted names."""


def _check_directory(path: Path, limits: AnalysisLimits) -> None:
    """Bound central-directory allocation before ZipFile parses any entries.

    Deliberately reject ZIP64, split ZIPs, appended data and oversized metadata.
    APK signing blocks before the central directory remain supported.
    """
    size = path.stat().st_size
    if not 0 < size <= limits.max_apk_bytes:
        raise InvalidApk("APK size exceeds intake policy")
    with path.open("rb") as stream:
        stream.seek(max(0, size - 65_557))
        tail = stream.read(65_557)
        offset = tail.rfind(b"PK\x05\x06")
        if offset < 0 or len(tail) - offset < 22:
            raise InvalidApk("Missing ZIP end record")
        _, disk, cd_disk, disk_count, count, cd_size, cd_start, comment = struct.unpack_from(
            "<4s4H2LH", tail, offset
        )
        end_start = size - len(tail) + offset
        if (
            disk or cd_disk or disk_count != count or count == 65_535
            or cd_size == 0xFFFFFFFF or cd_start == 0xFFFFFFFF
            or offset + 22 + comment != len(tail)
            or cd_start + cd_size != end_start
        ):
            raise InvalidApk("Unsupported or inconsistent ZIP directory")
        if not 0 < count <= limits.max_entries or cd_size > limits.max_entries * 4096:
            raise InvalidApk("ZIP directory exceeds intake policy")
        # Count actual records as well: a forged EOCD count must not bypass the limit.
        stream.seek(cd_start)
        consumed = 0
        actual = 0
        while consumed < cd_size:
            header = stream.read(46)
            if len(header) != 46 or header[:4] != b"PK\x01\x02":
                raise InvalidApk("Malformed ZIP directory")
            name_len, extra_len, comment_len = struct.unpack_from("<3H", header, 28)
            length = 46 + name_len + extra_len + comment_len
            actual += 1
            if length > 4096 or consumed + length > cd_size or actual > limits.max_entries:
                raise InvalidApk("ZIP metadata exceeds intake policy")
            stream.seek(length - 46, 1)
            consumed += length
        if actual != count:
            raise InvalidApk("Inconsistent ZIP entry count")


def _safe_name(info: zipfile.ZipInfo) -> str:
    name = info.orig_filename
    if not name or len(name.encode("utf-8")) > 1024:
        raise InvalidApk("Invalid archive entry name")
    # ZIP paths are POSIX-style regardless of host OS. Block controls, backslash
    # separators, and drive-prefixed paths; allow ordinary Unicode and punctuation.
    if any(ord(char) < 32 or 0x7F <= ord(char) <= 0x9F or char == "\\" for char in name):
        raise InvalidApk("Unsafe archive entry name")
    parts = name.removesuffix("/").split("/")
    if parts and re.match(r"^[A-Za-z]:", parts[0]):
        raise InvalidApk("Absolute or drive-prefixed archive path")
    for part in parts:
        if not part or part in (".", ".."):
            raise InvalidApk("Nonportable or escaping archive entry name")
    mode = info.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise InvalidApk("Archive links and special files are forbidden")
    if (file_type == stat.S_IFDIR and not info.is_dir()) or (
        file_type == stat.S_IFREG and info.is_dir()
    ):
        raise InvalidApk("Inconsistent archive entry type")
    # APK/ZIP paths are case-sensitive. Android resource tables routinely use
    # names that differ only by case (for example res/2F.xml and res/2f.xml).
    # Normalize Unicode spellings for portable duplicate detection, but retain
    # case for all path and parent/child conflict checks.
    return unicodedata.normalize("NFC", "/".join(parts))


def _android_special_name(name: str) -> str | None:
    """Return a case-insensitive key only for Android's recognized root entries."""
    folded = name.casefold()
    if "/" not in name and (
        folded in {"androidmanifest.xml", "resources.arsc"}
        or re.fullmatch(r"classes(?:[2-9][0-9]*)?\.dex", folded)
    ):
        return folded
    return None


def _check_content(
    path: Path, info: zipfile.ZipInfo, limits: AnalysisLimits, check_time: Callable[[], None],
) -> int:
    """Measure actual DEFLATE output, independent of attacker-declared file_size.

    ZipExtFile truncates reads to the declared length. Using it alone can accept
    a forged short size/CRC while a different extractor expands much more data.
    """
    actual = 0
    crc = 0
    decompressor = zlib.decompressobj(-15) if info.compress_type == zipfile.ZIP_DEFLATED else None
    with path.open("rb") as source:
        source.seek(info.header_offset)
        header = source.read(30)
        if len(header) != 30 or header[:4] != b"PK\x03\x04":
            raise InvalidApk("Malformed ZIP local header")
        flags, method = struct.unpack_from("<2H", header, 6)
        crc_expected, compressed_size, expanded_size = struct.unpack_from("<3L", header, 14)
        if flags != info.flag_bits or method != info.compress_type:
            raise InvalidApk("Inconsistent ZIP local header")
        if not flags & 8 and (
            crc_expected != info.CRC or compressed_size != info.compress_size
            or expanded_size != info.file_size
        ):
            raise InvalidApk("Inconsistent ZIP local sizes or CRC")
        name_length, extra_length = struct.unpack_from("<2H", header, 26)
        source.seek(name_length + extra_length, 1)
        remaining = info.compress_size
        while remaining:
            check_time()
            compressed = source.read(min(remaining, 64 * 1024))
            if not compressed:
                raise InvalidApk("Truncated ZIP content")
            remaining -= len(compressed)
            pending = compressed
            while True:
                check_time()
                if decompressor is None:
                    chunk, pending = pending, b""
                else:
                    chunk = decompressor.decompress(pending, 64 * 1024)
                    pending = decompressor.unconsumed_tail
                    if decompressor.unused_data:
                        raise InvalidApk("Trailing compressed data")
                actual += len(chunk)
                if actual > info.file_size or actual > limits.max_extracted_bytes:
                    raise InvalidApk("Expanded entry exceeds declared size or intake policy")
                crc = zlib.crc32(chunk, crc)
                if not pending and (decompressor is None or len(chunk) < 64 * 1024):
                    break
        if decompressor is not None and not decompressor.eof:
            raise InvalidApk("Incomplete DEFLATE stream")
    if actual != info.file_size or crc != info.CRC:
        raise InvalidApk("Malformed ZIP content size or CRC")
    return actual


def validate_apk(path: Path, limits: AnalysisLimits, *, require_dex: bool = False) -> None:
    """Validate all entry CRCs with bounded streaming; intended for the worker.

    Every APK needs AndroidManifest.xml. Resource-only split APKs may omit DEX;
    callers expecting a standalone code-bearing APK can require classes.dex.
    This validates structure, not Android semantics, signatures or malware labels.
    """
    deadline = time.monotonic() + limits.timeout_seconds

    def check_time() -> None:
        if time.monotonic() >= deadline:
            raise InvalidApk("APK validation timed out")

    try:
        _check_directory(path, limits)
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            names: dict[str, bool] = {}
            android_special_names: set[str] = set()
            total = 0
            for info in entries:
                check_time()
                key = _safe_name(info)
                if key in names:
                    raise InvalidApk("Duplicate or ambiguous archive paths")
                special_name = _android_special_name(key)
                if special_name is not None:
                    if special_name in android_special_names:
                        raise InvalidApk("Duplicate or ambiguous Android entry paths")
                    android_special_names.add(special_name)
                names[key] = info.is_dir()
                if info.flag_bits & 1 or info.compress_type not in (
                    zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
                ):
                    raise InvalidApk("Encrypted or unsupported ZIP compression")
                if info.file_size > max(info.compress_size, 1) * limits.max_compression_ratio:
                    raise InvalidApk("Suspicious ZIP compression ratio")
                total += info.file_size
                if total > limits.max_extracted_bytes:
                    raise InvalidApk("Expanded archive exceeds intake policy")
                if info.is_dir() and info.file_size:
                    raise InvalidApk("Archive directory contains data")
            for key in names:
                parts = key.split("/")
                if any(names.get("/".join(parts[:n])) is False for n in range(1, len(parts))):
                    raise InvalidApk("Conflicting archive paths")
            originals = {info.filename: info for info in entries}
            required = ["AndroidManifest.xml"] + (["classes.dex"] if require_dex else [])
            if any(
                name not in originals or originals[name].is_dir() or not originals[name].file_size
                for name in required
            ):
                raise InvalidApk("Required Android entry is missing or empty")
            actual_total = 0
            for info in entries:
                # Let ZipFile check local names, flags and overlapping offsets,
                # but measure the complete raw stream rather than trusting its size.
                with archive.open(info):
                    pass
                actual_total += _check_content(path, info, limits, check_time)
                if actual_total > limits.max_extracted_bytes:
                    raise InvalidApk("Expanded archive exceeds intake policy")
    except InvalidApk:
        raise
    except (OSError, ValueError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error):
        raise InvalidApk("Malformed or unreadable APK archive") from None


def valid_digest(value: str) -> bool:
    """Only lowercase SHA-256 identifiers are accepted as storage names."""
    return re.fullmatch(r"[0-9a-f]{64}", value) is not None
