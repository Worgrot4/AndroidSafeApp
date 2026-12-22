"""Run the selected private model through upload, real parsing, and scan lookup."""

import csv
import tempfile
from pathlib import Path

from starlette.testclient import TestClient

from androidsafe.api import create_app
from androidsafe.api_auth import provision
from androidsafe.corpus_sources import CorpusError, private_path, read_private
from androidsafe.feature_dataset import sha256
from androidsafe.inference import CalibratedClassifier
from androidsafe.scan_store import ScanStore, validate_snapshot
from androidsafe.scan_worker import process_one
from androidsafe.storage import PrivateStorage
from androidsafe.tools import verify_apktool


def main():
    corpus = private_path(Path(".private/corpus/v2"))
    features = private_path(Path(".private/features/v2"))
    bundle = private_path(Path(".private/models/calibration/v2"))
    report = read_private(Path(".private/evaluation/v2/report.json"))
    if (report["calibration_sha256"] != sha256(bundle / "report.json")
        or report["dataset_sha256"] != sha256(features / "dataset.json")):
        raise CorpusError("smoke_release_mismatch")
    model = CalibratedClassifier(bundle, report["model"])
    jar = verify_apktool(Path(".private/tools/apktool_2.12.1.jar"))
    samples = {}
    with (features / "train.csv").open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            samples.setdefault(row["label"], row["sha256"])
    if set(samples) != {"benign", "malicious"}:
        raise CorpusError("missing_smoke_class")
    with tempfile.TemporaryDirectory(dir=private_path(Path(".private"))) as temporary:
        workspace = Path(temporary)
        token = provision(workspace, "research-smoke")
        headers = {"Authorization": f"Bearer {token}"}
        with TestClient(create_app(workspace)) as client:
            for label, digest in samples.items():
                path = private_path(corpus / "samples" / f"{digest}.apk")
                if sha256(path) != digest:
                    raise CorpusError("smoke_input_changed")
                with path.open("rb") as apk:
                    accepted = client.post("/api/v1/scans", headers=headers,
                                           files={"apk": ("sample.apk", apk,
                                                          "application/octet-stream")})
                if accepted.status_code != 202:
                    raise CorpusError("smoke_upload_failed")
                process_one(PrivateStorage(workspace), ScanStore(workspace), jar, classify=model)
                result = client.get(accepted.headers["location"], headers=headers)
                result.raise_for_status()
                snapshot = result.json()
                validate_snapshot(snapshot)
                if snapshot["status"] != "completed" or snapshot["sample"]["sha256"] != digest:
                    raise CorpusError("smoke_scan_failed")
                print("Completed private training-sample scan for source class", label)


if __name__ == "__main__":
    main()
