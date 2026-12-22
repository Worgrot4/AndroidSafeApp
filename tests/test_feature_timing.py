import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "feature_timing", Path(__file__).parents[1] / "scripts/benchmark_feature_extraction.py",
)
timing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timing)


def test_timing_selection_is_repeatable_balanced_and_training_only():
    rows = [
        {"sha256": f"{i:064x}", "partition": partition, "label": label,
         "size_bytes": i + 1}
        for partition in ("train", "validation", "test")
        for label in ("benign", "malicious") for i in range(100)
    ]
    chosen = timing.select_training_samples({"records": rows})
    assert len(chosen) == 120
    assert all(r["partition"] == "train" for r in chosen)
    assert sum(r["label"] == "benign" for r in chosen) == 60
    assert timing.select_training_samples({"records": list(reversed(rows))}) == chosen
    for label in ("benign", "malicious"):
        for decile in range(10):
            assert sum(r["label"] == label and decile * 10 <= r["size_bytes"] - 1
                       < (decile + 1) * 10 for r in chosen) == 6
