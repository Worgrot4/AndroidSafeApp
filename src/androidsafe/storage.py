"""Private, content-addressed APK intake with serialized storage operations."""

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from androidsafe.apk_validation import InvalidApk
from androidsafe.config import AnalysisLimits
from androidsafe.permissions import restrict_permissions
from androidsafe.process_limits import worker_environment

AREAS = ("incoming", "quarantine", "tmp", "results", "logs")


class StorageError(RuntimeError):
    """Private storage is unsafe, unavailable, or currently in use."""


def check_path(path: Path) -> None:
    """Reject symlinks and Windows reparse points, including ancestor junctions.

    The storage account and its parents must be trusted: this is not a defense
    against a same-account attacker racing filesystem operations.
    """
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise StorageError("Links and reparse points are forbidden in storage paths")


@dataclass(frozen=True)
class IntakeResult:
    sha256: str
    size_bytes: int
    path: Path


class PrivateStorage:
    """Use the Git-ignored .private/androidsafe layout under a trusted workspace."""

    def __init__(
        self, workspace: Path, limits: AnalysisLimits | None = None, *,
        address_space_limit: bool = True,
    ) -> None:
        self.limits = limits or AnalysisLimits()
        # Lambda's cgroup already caps the whole invocation. RLIMIT_AS is a
        # virtual-address-space limit and can reject valid native Python/ZIP
        # workloads well below the Lambda RSS limit.
        self.address_space_limit = address_space_limit
        self.root = Path(os.path.abspath(workspace)) / ".private" / "androidsafe"
        check_path(self.root)
        for directory in (self.root.parent, self.root, *(self.root / area for area in AREAS)):
            check_path(directory)
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            restrict_permissions(directory, directory=True)

    def _check_layout(self) -> None:
        check_path(self.root)
        for area in AREAS:
            directory = self.root / area
            check_path(directory)
            if not directory.is_dir():
                raise StorageError("Private storage layout is missing a directory")

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Fail closed on concurrent intake/cleanup; crashes leave a recovery lock."""
        self._check_layout()
        lock = self.root / ".lock"
        try:
            descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            raise StorageError("Storage is busy or has a stale recovery lock") from None
        try:
            os.close(descriptor)
            yield
        finally:
            check_path(lock)
            lock.unlink()

    def _publish(self, temporary: Path, area: str, digest: str) -> Path:
        target = self.root / area / f"{digest}.apk"
        check_path(target)
        if target.exists() and (not target.is_file() or target.stat().st_nlink != 1):
            raise StorageError("Unsafe existing storage object")
        restrict_permissions(temporary, directory=False)
        # Refresh retention on successful re-intake, even for an existing digest.
        os.utime(temporary, None)
        os.replace(temporary, target)
        if os.name == "posix":
            descriptor = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return target

    def intake(self, source: Path, *, require_dex: bool = False) -> IntakeResult:
        """Snapshot, hash, and validate an APK without extracting or executing it.

        Invalid, fully received archives are quarantined by hash. Oversized or
        interrupted uploads are discarded. Original filenames are never stored.
        """
        source = Path(os.path.abspath(source))
        if source.suffix.lower() != self.limits.allowed_extension:
            raise InvalidApk("Only .apk input files are accepted")
        check_path(source)
        if not stat.S_ISREG(source.stat().st_mode):
            raise InvalidApk("APK input must be a regular file")
        with self.locked():
            descriptor, filename = tempfile.mkstemp(suffix=".part", dir=self.root / "tmp")
            temporary = Path(filename)
            try:
                digest = hashlib.sha256()
                size = 0
                deadline = time.monotonic() + self.limits.timeout_seconds
                with os.fdopen(descriptor, "wb") as destination, source.open("rb") as incoming:
                    if not 0 < os.fstat(incoming.fileno()).st_size <= self.limits.max_apk_bytes:
                        raise InvalidApk("APK size exceeds intake policy")
                    while chunk := incoming.read(64 * 1024):
                        if time.monotonic() >= deadline:
                            raise InvalidApk("APK intake timed out")
                        size += len(chunk)
                        if size > self.limits.max_apk_bytes:
                            raise InvalidApk("APK size exceeds intake policy")
                        digest.update(chunk)
                        destination.write(chunk)
                    destination.flush()
                    os.fsync(destination.fileno())
                identifier = digest.hexdigest()
                try:
                    # Clock arithmetic can round a zero-elapsed interval above
                    # the configured budget on coarse Windows monotonic clocks.
                    remaining = min(self.limits.timeout_seconds, deadline - time.monotonic())
                    if remaining <= 0:
                        raise InvalidApk("APK intake timed out")
                    application_root = str(Path(__file__).resolve().parent.parent)
                    completed = subprocess.run(
                        [sys.executable, "-I", "-c",
                         "import sys; sys.path.insert(0, sys.argv[1]); "
                         "sys.argv = [sys.argv[0], *sys.argv[2:]]; "
                         "from androidsafe._intake_worker import main; raise SystemExit(main())",
                         application_root, str(temporary), json.dumps(asdict(self.limits)),
                         "1" if require_dex else "0",
                         "1" if self.address_space_limit else "0"],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, timeout=remaining, check=False,
                        # Run from the trusted application root so the isolated
                        # subprocess can import the packaged androidsafe module
                        # in Lambda. The APK itself remains an explicit argument
                        # and is never imported or executed as code.
                        cwd=Path(__file__).resolve().parent.parent,
                        env=worker_environment(self.root / "tmp"),
                    )
                    if completed.returncode:
                        reason = (completed.stderr or b"").decode("utf-8", "replace").strip()
                        print(
                            f"APK intake subprocess rejected input: {reason or 'unknown'}",
                            flush=True,
                        )
                        raise InvalidApk("APK validation failed; input quarantined")
                except subprocess.TimeoutExpired:
                    self._publish(temporary, "quarantine", identifier)
                    raise InvalidApk("APK intake timed out; input quarantined") from None
                except InvalidApk:
                    self._publish(temporary, "quarantine", identifier)
                    raise
                target = self._publish(temporary, "incoming", identifier)
                return IntakeResult(identifier, size, target)
            finally:
                temporary.unlink(missing_ok=True)

    def cleanup(self, *, now: float | None = None, dry_run: bool = True) -> list[Path]:
        """Remove expired regular files only; never recurse or follow links.

        Unknown subdirectories and links fail the entire preflight before any
        deletion. Analyzer scratch trees use separate temporary directories, not
        these flat retention areas. Operators must stop analyzers before retention cleanup.
        """
        cutoff = (time.time() if now is None else now) - self.limits.retention_days * 86_400
        with self.locked():
            expired = []
            for area in AREAS:
                for path in (self.root / area).iterdir():
                    check_path(path)
                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise StorageError("Cleanup refuses links, directories, and special files")
                    if info.st_mtime < cutoff:
                        expired.append(path)
            if not dry_run:
                for path in expired:
                    check_path(path)
                    path.unlink()
            return expired
