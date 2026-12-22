import hashlib
from io import BytesIO
from pathlib import Path

import pytest

from androidsafe.tools import install_apktool, verify_apktool


def test_install_verified_jar_is_atomic_and_reusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = b"synthetic test tool, never executable"
    monkeypatch.setattr("androidsafe.tools.APKTOOL_SHA256", hashlib.sha256(content).hexdigest())
    monkeypatch.setattr("androidsafe.tools.urlopen", lambda *args, **kwargs: BytesIO(content))
    jar = install_apktool(tmp_path / "tools")
    assert verify_apktool(jar) == jar
    assert jar.read_bytes() == content
    monkeypatch.setattr(
        "androidsafe.tools.urlopen", lambda *args, **kwargs: pytest.fail("redownload"),
    )
    assert install_apktool(jar.parent) == jar
    assert list(jar.parent.iterdir()) == [jar]


def test_corrupt_download_not_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("androidsafe.tools.urlopen", lambda *args, **kwargs: BytesIO(b"corrupt"))
    with pytest.raises(ValueError, match="checksum"):
        install_apktool(tmp_path)
    assert not list(tmp_path.iterdir())


def test_corrupt_existing_tool_not_overwritten(tmp_path: Path) -> None:
    jar = tmp_path / "apktool_2.12.1.jar"
    jar.write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="checksum"):
        install_apktool(tmp_path)
    assert jar.read_bytes() == b"corrupt"
