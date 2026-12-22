"""Time static extraction on class/size-stratified training APKs only."""

import argparse
import json
import random
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from androidsafe.analysis import analyze
from androidsafe.config import load_analysis_limits
from androidsafe.corpus import verify_lock
from androidsafe.corpus_sources import private_path, write_private
from androidsafe.feature_dataset import sha256
from androidsafe.storage import PrivateStorage


def select_training_samples(manifest: dict) -> list:
    selected = []
    for label in ("benign", "malicious"):
        rows = sorted([r for r in manifest["records"]
                       if r["partition"] == "train" and r["label"] == label],
                      key=lambda r: (r["size_bytes"], r["sha256"]))
        if len(rows) < 60:
            raise ValueError("At least 60 training samples per class are required")
        for index in range(10):
            bucket = rows[len(rows) * index // 10:len(rows) * (index + 1) // 10]
            random.Random(42 + index).shuffle(bucket)
            selected.extend(bucket[:6])
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="New private timing directory")
    parser.add_argument("--workers", type=int, choices=range(1, 9), default=4)
    args = parser.parse_args()
    base = Path.cwd()
    corpus = base / ".private/corpus/v1"
    root = private_path(args.root)
    if root.exists():
        parser.error("Use a new timing directory to preserve earlier measurements")
    manifest = verify_lock(corpus)
    selected = select_training_samples(manifest)
    write_private(root / "selection.json", {
        "source_manifest_sha256": sha256(corpus / "manifest.json"),
        "selection": "120 training samples: six per class and size decile; seed 42",
        "records": selected,
    })
    limits = load_analysis_limits(base / "analysis-policy.toml")
    jar = base / ".private/tools/apktool_2.12.1.jar"

    def one(row):
        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="timing-", dir=root) as directory:
            storage = PrivateStorage(Path(directory), limits)
            sample = storage.intake(corpus / row["apk_path"])
            if sample.sha256 != row["sha256"]:
                raise ValueError("Source changed during timing")
            report = analyze(storage, sample.sha256, jar)
        result = {"sha256": row["sha256"], "label": row["label"],
                  "size_bytes": row["size_bytes"], "family": row["family"],
                  "status": report["status"], "error": report.get("error"),
                  "elapsed_seconds": time.monotonic() - start}
        write_private(root / f"{row['sha256']}.json", result)
        return result

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        results = list(pool.map(one, selected))
    elapsed = time.monotonic() - started
    times = sorted(r["elapsed_seconds"] for r in results)
    summary = {
        "samples": len(results), "workers": args.workers, "wall_seconds": elapsed,
        "throughput_apks_per_second": len(results) / elapsed,
        "mean_task_seconds": statistics.mean(times),
        "median_task_seconds": statistics.median(times),
        "p95_task_seconds": times[int(.95 * (len(times) - 1))],
        "extrapolated_10000_wall_hours": elapsed / len(results) * 10000 / 3600,
        "successful": sum(r["status"] == "succeeded" for r in results),
        "failed": sum(r["status"] != "succeeded" for r in results),
        "training_only": True,
        "source": "Class/size-stratified training sample; extrapolation not a guarantee",
    }
    write_private(root / "summary.json", summary)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
