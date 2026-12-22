"""Resume the private v2 release pipeline at the first unfinished stage."""

import json
import subprocess
import sys
from pathlib import Path


def main():
    workspace = Path(__file__).resolve().parents[1]
    corpus = ".private/corpus/v2"
    features = ".private/features/v2"
    baseline = ".private/models/baselines/v2"
    tuning = ".private/models/research-v2/tuning"
    refined = ".private/models/research-v2/refinement"
    calibration = ".private/models/calibration/v2"

    def run(*arguments):
        subprocess.run([sys.executable, *arguments], cwd=workspace, check=True)

    run("scripts/freeze_research_corpus.py")
    extract = ("-m", "androidsafe.feature_dataset", "--root", features, "--corpus", corpus,
               "--dataset-version", "2.0.0")
    if not (workspace / features / "lock.json").exists():
        run(*extract, "extract", "--workers", "4")
        run(*extract, "finalize")
    else:
        run(*extract, "verify")
    for module, root, inputs, action in (
        ("baselines", baseline, (), "train"),
        ("tuning", tuning, ("--baselines", baseline), "run"),
        ("tuning_refinement", refined, ("--prior", tuning), "run"),
        ("calibration", calibration, ("--prior", refined), "run"),
    ):
        command = ("-m", f"androidsafe.{module}", "--root", root, "--dataset", features,
                   "--corpus", corpus, *inputs)
        if not (workspace / root / "lock.json").exists():
            run(*command, action)
        run(*command, "verify")
    evaluation = workspace / ".private/evaluation/v2/report.json"
    if not evaluation.exists():
        run("scripts/evaluate_research_holdout.py")
    run("scripts/smoke_research_model.py")
    result = json.loads(evaluation.read_bytes())
    print(json.dumps({k: result[k] for k in ("model", "samples", "metrics")}, indent=2))


if __name__ == "__main__":
    main()
