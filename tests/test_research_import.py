import io
import json
from zipfile import ZipFile

from androidsafe.research_import import inspect


def zipped(entries):
    stream = io.BytesIO()
    with ZipFile(stream, "w") as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def test_nested_extensionless_apks_deduplicate_across_sources(tmp_path):
    apk = zipped([("AndroidManifest.xml", b"fixture")])
    nested = zipped([("a" * 64, apk), ("../escape.apk", apk)])
    outer = zipped([("drebin-0.zip", nested)])
    seen = {}
    ledger = io.StringIO()
    report = inspect(io.BytesIO(outer), "outer.zip", "drebin", "malicious", tmp_path,
                     ledger, seen, None)
    assert report["nested"][0]["unsafe_paths"] == 1
    repeated = inspect(io.BytesIO(zipped([("safe.apk", apk)])), "second.zip", "benign_1",
                       "benign", tmp_path, ledger, seen, None)
    assert repeated["duplicate_content"] == 1
    assert list(seen.values()) == [{"malicious", "benign"}]
    assert len(list(tmp_path.iterdir())) == 1
    assert [json.loads(line)["source"] for line in ledger.getvalue().splitlines()] == [
        "drebin", "benign_1",
    ]
