"""Synthetic ZIPs only; no real APKs, credentials, or malware fixtures."""

import hashlib
import os
import stat
import struct
import subprocess
import time
import zipfile
import zlib
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from androidsafe.apk_validation import InvalidApk, validate_apk
from androidsafe.config import AnalysisLimits, load_analysis_limits
from androidsafe.storage import AREAS, PrivateStorage, StorageError


def make_apk(path: Path, extra: str | zipfile.ZipInfo | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic manifest; not an Android binary")
        archive.writestr("classes.dex", b"synthetic data; not executable DEX")
        if extra is not None:
            archive.writestr(extra, b"test")
    return path


@pytest.fixture
def storage(tmp_path: Path) -> PrivateStorage:
    return PrivateStorage(tmp_path / "workspace")


def test_valid_intake_hash_and_private_layout(tmp_path: Path, storage: PrivateStorage) -> None:
    source = make_apk(tmp_path / "untrusted-original.apk")
    result = storage.intake(source, require_dex=True)
    assert result.sha256 == hashlib.sha256(source.read_bytes()).hexdigest()
    assert result.path == storage.root / "incoming" / f"{result.sha256}.apk"
    assert result.path.read_bytes() == source.read_bytes()
    assert result.size_bytes == source.stat().st_size
    assert all((storage.root / area).is_dir() for area in AREAS)
    assert not list((storage.root / "tmp").iterdir())
    assert not (storage.root / ".lock").exists()
    if os.name == "posix":
        assert stat.S_IMODE(result.path.stat().st_mode) == 0o600
        assert stat.S_IMODE(storage.root.stat().st_mode) == 0o700


def test_repeated_intake_is_content_addressed(tmp_path: Path, storage: PrivateStorage) -> None:
    source = make_apk(tmp_path / "one.apk")
    first = storage.intake(source)
    second = storage.intake(source)
    assert first == second
    assert len(list(first.path.parent.iterdir())) == 1


def test_intake_worker_does_not_inherit_credentials(
    tmp_path: Path, storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_apk(tmp_path / "valid.apk")
    sensitive = ("ANDROZOO_API_KEY", "LLM_API_KEY", "PYTHONPATH", "JAVA_TOOL_OPTIONS")
    for key in sensitive:
        monkeypatch.setenv(key, "synthetic-private-value")
    original = subprocess.run
    observed = []

    def run(command, **kwargs):
        observed.append((command, kwargs))
        assert all(key not in kwargs["env"] for key in sensitive)
        assert kwargs["cwd"] == Path(__file__).resolve().parents[1] / "src"
        for key in ("HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR"):
            assert kwargs["env"][key] == str(storage.root / "tmp")
        return original(command, **kwargs)

    monkeypatch.setattr("androidsafe.storage.subprocess.run", run)
    result = storage.intake(source)
    assert observed and observed[0][0][-1] == "1"
    assert result.path.read_bytes() == source.read_bytes()


def test_lambda_intake_disables_only_the_virtual_address_space_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_apk(tmp_path / "valid-lambda.apk")
    storage = PrivateStorage(tmp_path / "workspace", address_space_limit=False)
    observed = []

    def run(command, **kwargs):
        observed.append(command)
        return subprocess.CompletedProcess(command, 0, stderr=b"")

    monkeypatch.setattr("androidsafe.storage.subprocess.run", run)
    result = storage.intake(source)

    assert observed[0][-1] == "0"
    assert result.path.is_file()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode repair")
def test_reinitialization_repairs_storage_directory_permissions(storage: PrivateStorage) -> None:
    directories = (storage.root.parent, storage.root, *(storage.root / area for area in AREAS))
    for directory in directories:
        directory.chmod(0o755)
    PrivateStorage(storage.root.parent.parent)
    assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in directories)


def test_oversize_discarded(tmp_path: Path) -> None:
    source = make_apk(tmp_path / "large.apk")
    storage = PrivateStorage(tmp_path / "workspace", AnalysisLimits(max_apk_bytes=10))
    with pytest.raises(InvalidApk, match="size"):
        storage.intake(source)
    assert all(not list((storage.root / area).iterdir()) for area in AREAS)


def test_malformed_quarantined_by_hash(tmp_path: Path, storage: PrivateStorage) -> None:
    source = tmp_path / "broken.apk"
    source.write_bytes(b"not a ZIP")
    with pytest.raises(InvalidApk):
        storage.intake(source)
    expected = hashlib.sha256(source.read_bytes()).hexdigest()
    assert (storage.root / "quarantine" / f"{expected}.apk").read_bytes() == source.read_bytes()
    assert not list((storage.root / "incoming").iterdir())


@pytest.mark.parametrize("name", [
    "../escape", "/absolute", "dir/../../escape", "C:/escape", "dir\\escape",
    "dir//file", "./file", "foo\x00bar",
])
def test_unsafe_names_rejected(tmp_path: Path, name: str) -> None:
    source = make_apk(tmp_path / "bad.apk", name)
    # ZipFile truncates NUL at creation, so patch bytes to model hostile raw input.
    if "\x00" in name:
        source = make_apk(source, "fooXbar")
        source.write_bytes(source.read_bytes().replace(b"fooXbar", b"foo\x00bar"))
    if "\\" in name:
        source = make_apk(source, "dirXescape")
        source.write_bytes(source.read_bytes().replace(b"dirXescape", b"dir\\escape"))
    with pytest.raises(InvalidApk):
        validate_apk(source, AnalysisLimits())
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize(
    "name",
    ["file:stream", "NUL.txt", "dir/COM1", "trailing.", "trailing ", "café", "assets/icon?.png"],
)
def test_valid_posix_and_unicode_entry_names_are_accepted(tmp_path: Path, name: str) -> None:
    validate_apk(make_apk(tmp_path / "valid-names.apk", name), AnalysisLimits())


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR, stat.S_IFSOCK])
def test_special_entries_rejected(tmp_path: Path, kind: int) -> None:
    info = zipfile.ZipInfo("special")
    info.create_system = 3
    info.external_attr = (kind | 0o777) << 16
    with pytest.raises(InvalidApk, match="special"):
        validate_apk(make_apk(tmp_path / "special.apk", info), AnalysisLimits())


def test_compression_bomb_rejected(tmp_path: Path) -> None:
    path = make_apk(tmp_path / "bomb.apk")
    with zipfile.ZipFile(path, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/bomb", b"0" * 1_000_000)
    with pytest.raises(InvalidApk, match="compression ratio"):
        validate_apk(path, AnalysisLimits())


def test_expanded_size_and_entry_limits(tmp_path: Path) -> None:
    source = make_apk(tmp_path / "limits.apk")
    with pytest.raises(InvalidApk, match="Expanded"):
        validate_apk(source, AnalysisLimits(max_extracted_bytes=10))
    with pytest.raises(InvalidApk, match="directory"):
        validate_apk(source, AnalysisLimits(max_entries=1))
    data = bytearray(source.read_bytes())
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<2H", data, eocd + 8, 1, 1)
    source.write_bytes(data)
    with pytest.raises(InvalidApk, match="metadata"):
        validate_apk(source, AnalysisLimits(max_entries=1))


@pytest.mark.parametrize("extra", ["CLASSES.DEX", "classes.dex/child"])
def test_ambiguous_paths(tmp_path: Path, extra: str) -> None:
    with pytest.raises(InvalidApk):
        validate_apk(make_apk(tmp_path / "ambiguous.apk", extra), AnalysisLimits())


def test_case_sensitive_android_resource_paths_are_valid(tmp_path: Path) -> None:
    path = tmp_path / "case-sensitive-resources.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic")
        archive.writestr("res/2F.xml", b"upper")
        archive.writestr("res/2f.xml", b"lower")
    validate_apk(path, AnalysisLimits())


def test_case_variant_android_manifest_is_ambiguous(tmp_path: Path) -> None:
    path = make_apk(tmp_path / "ambiguous-manifest.apk", "androidmanifest.xml")
    with pytest.raises(InvalidApk, match="Android entry"):
        validate_apk(path, AnalysisLimits())


def test_required_manifest_and_optional_dex(tmp_path: Path) -> None:
    path = tmp_path / "split.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"synthetic")
    validate_apk(path, AnalysisLimits())
    with pytest.raises(InvalidApk, match="Required"):
        validate_apk(path, AnalysisLimits(), require_dex=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", b"synthetic")
    with pytest.raises(InvalidApk, match="Required"):
        validate_apk(path, AnalysisLimits())


def test_crc_corruption_rejected(tmp_path: Path) -> None:
    source = make_apk(tmp_path / "crc.apk")
    source.write_bytes(source.read_bytes().replace(b"synthetic manifest", b"corrupted manifest"))
    with pytest.raises(InvalidApk, match="Malformed"):
        validate_apk(source, AnalysisLimits())


def test_forged_small_expanded_size_is_rejected(tmp_path: Path) -> None:
    source = make_apk(tmp_path / "forged.apk")
    with zipfile.ZipFile(source, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/hidden-expansion", b"A" * 100_000)
    with zipfile.ZipFile(source) as archive:
        offset = archive.getinfo("assets/hidden-expansion").header_offset
    data = bytearray(source.read_bytes())
    crc = zlib.crc32(b"A")
    struct.pack_into("<L", data, offset + 14, crc)
    struct.pack_into("<L", data, offset + 22, 1)
    central = data.find(b"PK\x01\x02")
    while data[central:central + 4] == b"PK\x01\x02":
        name_length, extra_length, comment_length = struct.unpack_from("<3H", data, central + 28)
        if data[central + 46:central + 46 + name_length] == b"assets/hidden-expansion":
            struct.pack_into("<L", data, central + 16, crc)
            struct.pack_into("<L", data, central + 24, 1)
        central += 46 + name_length + extra_length + comment_length
    source.write_bytes(data)
    with pytest.raises(InvalidApk, match="Expanded entry"):
        validate_apk(source, AnalysisLimits())


def test_valid_deflate_stream(tmp_path: Path) -> None:
    source = make_apk(tmp_path / "deflate.apk")
    with zipfile.ZipFile(source, "a", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("assets/bytes", bytes(range(256)) * 1024)
    validate_apk(source, AnalysisLimits(max_compression_ratio=1000))


@pytest.mark.parametrize("mutation", ["encrypted", "zip64", "appended", "truncated"])
def test_unsupported_and_malformed_structures(tmp_path: Path, mutation: str) -> None:
    source = make_apk(tmp_path / "malformed.apk")
    data = bytearray(source.read_bytes())
    if mutation == "encrypted":
        central = data.find(b"PK\x01\x02")
        struct.pack_into("<H", data, central + 8, 1)
    elif mutation == "zip64":
        end = data.rfind(b"PK\x05\x06")
        struct.pack_into("<2H", data, end + 8, 65535, 65535)
    elif mutation == "appended":
        data.extend(b"trailing garbage")
    else:
        del data[-20:]
    source.write_bytes(data)
    with pytest.raises(InvalidApk):
        validate_apk(source, AnalysisLimits())


def test_wrong_extension_and_empty_file(tmp_path: Path, storage: PrivateStorage) -> None:
    with pytest.raises(InvalidApk, match=".apk"):
        storage.intake(make_apk(tmp_path / "file.zip"))
    empty = tmp_path / "empty.apk"
    empty.touch()
    with pytest.raises(InvalidApk, match="size"):
        storage.intake(empty)


def test_atomic_publish_failure_leaves_no_partial_file(
    tmp_path: Path, storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_apk(tmp_path / "valid.apk")
    replace_mock = Mock(side_effect=OSError("simulated disk failure"))
    monkeypatch.setattr("androidsafe.storage.os.replace", replace_mock)
    with pytest.raises(OSError):
        storage.intake(source)
    assert replace_mock.call_count == 1
    assert not list((storage.root / "incoming").iterdir())
    assert not list((storage.root / "tmp").iterdir())


def test_timeout_quarantines_and_suppresses_output(
    tmp_path: Path, storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_apk(tmp_path / "valid.apk")
    worker = Mock(side_effect=subprocess.TimeoutExpired("worker", 1))
    monkeypatch.setattr("androidsafe.storage.subprocess.run", worker)
    with pytest.raises(InvalidApk, match="timed out"):
        storage.intake(source)
    assert len(list((storage.root / "quarantine").iterdir())) == 1
    kwargs = worker.call_args.kwargs
    assert kwargs["stdout"] == subprocess.DEVNULL
    assert kwargs["stderr"] == subprocess.PIPE
    assert 0 < kwargs["timeout"] <= storage.limits.timeout_seconds


def test_worker_timeout_never_exceeds_budget_after_clock_rounding(
    tmp_path: Path, storage: PrivateStorage, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = make_apk(tmp_path / "valid.apk")
    # The same coarse clock tick yields (150.1 + 120) - 150.1 > 120 in binary64.
    monkeypatch.setattr("androidsafe.storage.time.monotonic", lambda: 150.1)
    worker = Mock(return_value=Mock(returncode=0))
    monkeypatch.setattr("androidsafe.storage.subprocess.run", worker)
    storage.intake(source)
    assert worker.call_args.kwargs["timeout"] == storage.limits.timeout_seconds


def test_retention_dry_run_boundary_and_no_escape(storage: PrivateStorage, tmp_path: Path) -> None:
    now = time.time()
    cutoff = now - storage.limits.retention_days * 86_400
    expired = []
    for area in AREAS:
        path = storage.root / area / "expired"
        path.write_bytes(b"private")
        os.utime(path, (cutoff - 1, cutoff - 1))
        expired.append(path)
    fresh = storage.root / "incoming" / "fresh"
    fresh.write_bytes(b"keep")
    os.utime(fresh, (cutoff, cutoff))
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep")
    corpus = storage.root.parent / "corpus" / "v1"
    corpus.mkdir(parents=True)
    preserved = [corpus / "sample.apk", corpus / "manifest.json", corpus / "lock.json"]
    tool = storage.root.parent / "tools" / "installed.jar"
    tool.parent.mkdir()
    preserved.append(tool)
    for path in preserved:
        path.write_bytes(b"preserve")
        os.utime(path, (cutoff - 1, cutoff - 1))
    assert set(storage.cleanup(now=now)) == set(expired)
    assert all(path.exists() for path in expired)
    assert set(storage.cleanup(now=now, dry_run=False)) == set(expired)
    assert all(not path.exists() for path in expired)
    assert fresh.exists() and outside.read_bytes() == b"keep"
    assert all(path.read_bytes() == b"preserve" for path in preserved)


def test_cleanup_fails_before_deleting_on_unexpected_directory(storage: PrivateStorage) -> None:
    old = storage.root / "incoming" / "old"
    old.write_bytes(b"keep")
    os.utime(old, (1, 1))
    (storage.root / "logs" / "unexpected").mkdir()
    with pytest.raises(StorageError, match="Cleanup refuses"):
        storage.cleanup(dry_run=False)
    assert old.exists()


def test_storage_lock_serializes_cleanup(storage: PrivateStorage) -> None:
    with storage.locked(), pytest.raises(StorageError, match="busy"):
        storage.cleanup(dry_run=False)


def test_symlink_cleanup_never_touches_target(storage: PrivateStorage, tmp_path: Path) -> None:
    target = tmp_path / "outside"
    target.write_bytes(b"keep")
    link = storage.root / "logs" / "link"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("Creating symlinks requires Windows developer mode or privilege")
    with pytest.raises(StorageError, match="Links"):
        storage.cleanup(dry_run=False)
    assert target.read_bytes() == b"keep"


def test_symlink_root_is_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    try:
        (workspace / ".private").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Creating symlinks requires Windows developer mode or privilege")
    with pytest.raises(StorageError, match="Links"):
        PrivateStorage(workspace)
    assert not list(outside.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="Windows junction behavior")
def test_junction_area_is_rejected(storage: PrivateStorage, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "sentinel"
    sentinel.write_bytes(b"keep")
    area = storage.root / "logs"
    area.rmdir()
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "New-Item -ItemType Junction -Path $env:TEST_LINK -Target $env:TEST_TARGET | Out-Null"],
        env={**os.environ, "TEST_LINK": str(area), "TEST_TARGET": str(outside)},
        check=True, capture_output=True,
    )
    try:
        with pytest.raises(StorageError, match="reparse"):
            storage.cleanup(dry_run=False)
        assert sentinel.read_bytes() == b"keep"
    finally:
        area.rmdir()  # Removes the junction itself, never its target.


def test_hardlink_cleanup_is_rejected(storage: PrivateStorage, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.write_bytes(b"keep")
    (storage.root / "logs" / "hardlink").hardlink_to(outside)
    with pytest.raises(StorageError, match="Cleanup refuses"):
        storage.cleanup(dry_run=False)
    assert outside.read_bytes() == b"keep"


def test_policy_defaults_and_validation() -> None:
    assert load_analysis_limits(Path("analysis-policy.toml")) == AnalysisLimits()
    for name in ("max_entries", "retention_days", "timeout_seconds", "memory_bytes"):
        with pytest.raises(ValueError):
            replace(AnalysisLimits(), **{name: 0})
    for cpu in (0, -1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            replace(AnalysisLimits(), cpu_count=cpu)
    with pytest.raises(ValueError):
        AnalysisLimits(allowed_extension=".zip")
