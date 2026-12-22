import hashlib
import runpy
from pathlib import Path

import pytest

from androidsafe.corpus_sources import CorpusError


def test_release_pin_rejects_modified_or_missing_artifact(tmp_path):
    verify = runpy.run_path(str(Path(__file__).parents[1] / "scripts/verify_release.py"))
    root = tmp_path / ".private"
    root.mkdir()
    target = root / "report.json"
    target.write_bytes(b"fixture")
    pins = {target.name: hashlib.sha256(b"fixture").hexdigest()}
    verify["verify_pins"](root, pins)
    target.write_bytes(b"changed")
    with pytest.raises(CorpusError):
        verify["verify_pins"](root, pins)
    target.unlink()
    with pytest.raises(FileNotFoundError):
        verify["verify_pins"](root, pins)
