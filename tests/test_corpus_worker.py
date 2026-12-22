import hashlib
from zipfile import ZipFile

import pytest
from dex_factory import make_dex

from androidsafe.corpus_sources import CorpusError, inspect_sample


def make_archive(path, *, dex=None, package="example.app"):
    with ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml",
                         f'<manifest package="{package}"><application/></manifest>')
        archive.writestr("classes.dex", make_dex() if dex is None else dex)
    return path


def test_real_subprocess_records_identity_without_extracting_features(tmp_path):
    raw = make_dex()
    result = inspect_sample(make_archive(tmp_path / "synthetic.apk", dex=raw))
    assert result == {"status": "verified", "package_name": "example.app",
                      "primary_dex_sha256": hashlib.sha256(raw).hexdigest(), "dex_count": 1}
    assert "vector" not in result


def test_malformed_dex_header_rejected(tmp_path):
    with pytest.raises(CorpusError, match="dex_header"):
        inspect_sample(make_archive(tmp_path / "synthetic.apk", dex=b"malformed"))


def test_archive_rejection_and_unbounded_protocol_text_prevented(tmp_path):
    source = tmp_path / "synthetic.apk"
    source.write_bytes(b"not zip")
    with pytest.raises(CorpusError, match="archive_rejected"):
        inspect_sample(source)
    with pytest.raises(CorpusError, match="manifest_rejected"):
        inspect_sample(make_archive(source, package="x" * 256))
