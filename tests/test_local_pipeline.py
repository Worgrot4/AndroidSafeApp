"""Optional real-tool integration using generated, unlabeled APK fixtures."""

import json
import os
from pathlib import Path
from zipfile import ZipFile

import pytest
from axml_factory import make_axml
from dex_factory import make_dex

from androidsafe.analysis import analyze
from androidsafe.feature_schema import ExtractedVector
from androidsafe.storage import PrivateStorage


@pytest.mark.skipif(
    not os.environ.get("APKTOOL_JAR"), reason="Set APKTOOL_JAR for real-tool checks",
)
@pytest.mark.parametrize("malformed", [False, True])
def test_intake_to_local_tools_to_persistent_result(tmp_path: Path, malformed: bool) -> None:
    jar = Path(os.environ["APKTOOL_JAR"])
    apk = tmp_path / "synthetic.apk"
    with ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", make_axml())
        archive.writestr("classes.dex", make_dex(bad_opcode=malformed))
    storage = PrivateStorage(tmp_path)
    admitted = storage.intake(apk)
    report = analyze(storage, admitted.sha256, jar)
    saved = storage.root / "results" / f"{admitted.sha256}.analysis.json"
    assert json.loads(saved.read_text()) == report
    if malformed:
        assert report["status"] == "failed" and report["error"] == "parse_failed"
        assert "vector" not in report
    else:
        assert report["status"] == "succeeded", report
        vector = ExtractedVector.from_json(json.dumps(report["vector"]))
        values = dict(zip(vector.feature_names, vector.validate(), strict=True))
        assert values["api_crypto_count"] == 2
        assert values["obfuscated_string_count"] == 1
        assert values["manifest_activity_count"] == values["manifest_provider_count"] == 1
        assert report["manifest_xml"] and report["apktool_manifest_xml"]
        assert report["dex"][0]["instructions"] == 3
