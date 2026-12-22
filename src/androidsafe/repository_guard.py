"""Reject private artifacts in Git's index, including force-added files."""

import subprocess
from pathlib import PurePosixPath

PRIVATE_PARTS = {
    ".private", ".venv", "data", "datasets", "artifacts", "models", "outputs", "work",
    "__pycache__", ".pytest_cache", ".ruff_cache", "build", "dist", "node_modules", ".vite",
}
PRIVATE_SUFFIXES = {
    ".apk", ".zip", ".aab", ".dex", ".odex", ".vdex", ".jks", ".keystore",
    ".pkl", ".joblib", ".onnx", ".pt", ".pth", ".pyc", ".tsbuildinfo",
}


def forbidden_path(name: str) -> bool:
    path = PurePosixPath(name.lower())
    return (
        any(part in PRIVATE_PARTS for part in path.parts)
        or path.suffix in PRIVATE_SUFFIXES
        or path.name == "androidmanifest.xml"
        or (path.name.startswith(".env") and path.name != ".env.example")
    )


def main() -> int:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "-z"], capture_output=True, check=True,
    )
    names = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    if any(forbidden_path(name) for name in names if name):
        print("Commit blocked: private artifacts are staged or tracked; unstage them first.")
        return 1
    for name in names:
        if PurePosixPath(name).name == ".env.example":
            template = subprocess.run(
                ["git", "show", f":{name}"], capture_output=True, check=True,
            ).stdout.decode("utf-8")
            for line in template.splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    if "=" not in line or line.partition("=")[2].strip():
                        print("Commit blocked: environment templates must contain blank values.")
                        return 1
    print("Private artifact guard passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
