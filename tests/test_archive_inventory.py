from zipfile import ZipFile

import pytest

from androidsafe.archive_inventory import inventory


def test_aggregate_inventory_never_extracts_and_does_not_claim_content_dedup(tmp_path):
    path = tmp_path / "input.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("a.apk", b"same")
        archive.writestr("b.apk", b"same")
        archive.writestr("../escape.txt", b"x")
        archive.writestr("folder/", b"")
        with pytest.warns(UserWarning):
            archive.writestr("a.apk", b"different")
    result = inventory(path)
    assert result["apk_count"] == 3
    assert result["non_apk_count"] == 1
    assert result["entry_count"] == 5
    assert result["duplicate_filename_count"] == 1
    assert result["unsafe_path_count"] == 1
    assert result["duplicate_content_checked"] is False
    assert result["total_uncompressed_bytes"] == 18
    assert len(result["sha256"]) == 64
    assert list(tmp_path.iterdir()) == [path]


def test_malformed_archive(tmp_path):
    path = tmp_path / "bad.zip"
    path.write_bytes(b"bad")
    with pytest.raises(ValueError):
        inventory(path)


def test_directory_budget_checked_before_metadata_allocation(tmp_path):
    path = tmp_path / "input.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("a.apk", b"x")
    with pytest.raises(ValueError, match="budget"):
        inventory(path, max_directory_bytes=1)
