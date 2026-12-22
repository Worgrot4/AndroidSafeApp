"""Build the AWS scan-worker Lambda zip without private artifacts."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from package_lambda import ROOT, _copy_package

OUTPUT = ROOT / "deploy" / "lambda" / "androidsafe-worker.zip"
REQUIREMENTS = ROOT / "deploy" / "lambda" / "worker_requirements.txt"

_METADATA_FILES = {
    "RECORD",
    "INSTALLER",
    "REQUESTED",
    "METADATA",
    "WHEEL",
    "top_level.txt",
    "entry_points.txt",
}


def _should_archive(path: Path, dependency_file: Path) -> bool:
    """Exclude packaging-only files that add no Lambda runtime value."""
    if not path.is_file() or path.name == dependency_file.name:
        return False
    if "__pycache__" in path.parts or path.suffix == ".pyc":
        return False
    if "tests" in path.parts or path.suffix == ".pyi":
        return False
    if path.name in _METADATA_FILES and not (
        path.name == "METADATA" and any(part.startswith("androguard-4.1.3.dist-info")
                                        for part in path.parts)
    ):
        return False
    if path.name == "direct_url.json" and any(
        part.endswith(".dist-info") for part in path.parts
    ):
        return False
    relative = path.as_posix().split("/")
    if "scipy" in relative and relative[relative.index("scipy") + 1:] and \
            relative[relative.index("scipy") + 1] in {"io"}:
            return False
    if any(part in {"pygments", "pydot", "pyparsing"} for part in relative):
        return False
    if "sklearn" in relative and relative[relative.index("sklearn") + 1:] and \
            relative[relative.index("sklearn") + 1] in {"cluster", "datasets", "decomposition", "ensemble", "manifold", "mixture", "neighbors", "tree", "naive_bayes", "cross_decomposition", "dummy", "experimental", "feature_extraction", "gaussian_process", "impute", "kernel_approximation", "kernel_ridge", "neural_network", "random_projection", "semi_supervised", "tests"}:
        return False
    return True


def build_worker() -> int:
    """Build without Androguard's optional Frida/IPython/Matplotlib stack."""
    output = OUTPUT
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="androidsafe-worker-") as temporary:
        root = Path(temporary)
        common = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                  "--no-compile", "--ignore-installed", "--only-binary=:all:",
                  "--platform", "manylinux_2_28_x86_64", "--implementation", "cp",
                  "--python-version", "3.12", "--abi", "cp312", "--target", str(root)]
        subprocess.run(common + ["--no-deps", "androguard==4.1.3"], check=True)
        requirements = [line for line in REQUIREMENTS.read_text().splitlines()
                        if line.strip() and not line.lstrip().startswith("#")
                        and not line.startswith("androguard")
                        and not line.startswith("psycopg[")
                        and not line.startswith("dataset")]
        dependency_file = root / "worker-dependencies.txt"
        dependency_file.write_text("\n".join(requirements) + "\n")
        # Some dependencies need to be split because pip's cross-platform
        # resolver cannot resolve their extras against Lambda's wheel tags.
        # Install pure-Python psycopg separately, then add its AL2023 native
        # binary wheel. Likewise, jsonschema's pure pieces and rpds-py are
        # installed separately into the same target directory.
        requirements = [line for line in requirements
                        if not line.startswith("jsonschema")]
        # cryptography currently publishes its compatible cffi dependency for
        # manylinux_2_17, while the rest of the bundle targets manylinux_2_28.
        # Install this native pair separately so pip's cross-platform resolver
        # does not reject an otherwise valid Lambda package.
        requirements = [line for line in requirements
                        if not line.startswith("cryptography")]
        dependency_file.write_text("\n".join(requirements) + "\n")
        subprocess.run(common + ["-r", str(dependency_file)], check=True)
        native_crypto = [arg.replace("manylinux_2_28_x86_64", "manylinux_2_17_x86_64")
                         for arg in common]
        subprocess.run(native_crypto + ["--no-deps", "cffi>=2.0,<3", "cryptography"], check=True)
        subprocess.run(common + ["--no-deps", "psycopg>=3.2,<4"], check=True)
        pure_jsonschema = [
            "attrs>=22.2.0", "jsonschema-specifications>=2023.03.6",
            "referencing>=0.28.4", "jsonschema>=4.18,<5.0",
        ]
        subprocess.run(common + ["--no-deps", *pure_jsonschema], check=True)
        # psycopg-binary and rpds-py publish portable manylinux_2_17 wheels
        # rather than manylinux_2_34 wheels. They run on Lambda AL2023
        # because its glibc is newer than the wheels' minimum requirement.
        psycopg_binary = [arg.replace("manylinux_2_28_x86_64", "manylinux_2_17_x86_64")
                          for arg in common]
        subprocess.run(psycopg_binary + ["--no-deps", "psycopg-binary>=3.2,<4"], check=True)
        subprocess.run(psycopg_binary + ["--no-deps", "rpds-py>=0.25.0"], check=True)
        _copy_package(root)
        files = [path for path in sorted(root.rglob("*")) if _should_archive(path, dependency_file)]
        uncompressed_bytes = sum(path.stat().st_size for path in files)
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in files:
                archive.write(path, path.relative_to(root).as_posix())
    print(f"Worker ZIP uncompressed payload: {uncompressed_bytes:,} bytes")
    return uncompressed_bytes


if __name__ == "__main__":
    # Lambda uses Linux wheels; requiring binary artifacts keeps local builds
    # reproducible and prevents accidentally packaging Windows-native wheels.
    build_worker()
    print(f"Created {OUTPUT.resolve()}")
