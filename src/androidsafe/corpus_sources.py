"""Bounded AndroZoo metadata selection and authenticated, resumable APK acquisition."""

import csv
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from androidsafe.apk_validation import valid_digest
from androidsafe.config import AnalysisLimits
from androidsafe.permissions import restrict_permissions
from androidsafe.storage import check_path

INDEX_URL = "https://androzoo.uni.lu/static/lists/latest.csv.gz"
DOWNLOAD_URL = "https://androzoo.uni.lu/api/download"


class CorpusError(ValueError):
    """Fixed diagnostic code; never include authenticated URLs or provider text."""


def private_path(path: Path) -> Path:
    path = Path(os.path.abspath(path))
    if ".private" not in path.parts:
        raise CorpusError("private_path_required")
    check_path(path)
    return path


def write_private(path: Path, document: dict, *, exclusive: bool = False) -> None:
    path = private_path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    restrict_permissions(path.parent, directory=True)
    if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
        raise CorpusError("unsafe_output")
    descriptor, name = tempfile.mkstemp(dir=path.parent, suffix=".part")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            restrict_permissions(temporary, directory=False)
            json.dump(document, stream, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            # Hard-link publication is exclusive: an existing lock is never replaced.
            os.link(temporary, path)
        else:
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def read_private(path: Path, maximum: int = 64 * 1024**2) -> dict:
    path = private_path(path)
    if path.stat().st_size > maximum:
        raise CorpusError("input_size_limit")
    document = json.loads(path.read_bytes())
    if not isinstance(document, dict):
        raise CorpusError("input_format")
    return document


@contextmanager
def corpus_operation(root: Path):
    lock = private_path(root / ".operation.lock")
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        raise CorpusError("corpus_busy_or_stale_lock") from None
    os.close(descriptor)
    try:
        yield
    finally:
        check_path(lock)
        lock.unlink()


def label_for_metadata(row: dict) -> str | None:
    value = row.get("vt_detection", "")
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        return None
    count = int(value)
    if count == 0:
        return "benign"
    if count >= 10:
        return "malicious"
    return None


def family_annotations(path: Path, source_url: str) -> tuple[dict, dict]:
    if not source_url.startswith("https://"):
        raise CorpusError("family_source_required")
    if path.stat().st_size > 8 * 1024**2:
        raise CorpusError("family_input_size")
    raw = path.read_bytes()
    labels, conflicts = {}, set()
    ignored_hashes = 0
    for line in raw.decode("utf-8").splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40})", fields[0]):
            ignored_hashes += 1
            continue
        if len(fields) != 2 or not valid_digest(fields[0].lower()):
            raise CorpusError("family_annotation_format")
        digest, label = fields[0].lower(), fields[1].casefold()
        if not label or len(label) > 100 or not label.isascii():
            raise CorpusError("family_annotation_format")
        if digest in labels and labels[digest] != label:
            conflicts.add(digest)
        labels[digest] = label
    for digest in conflicts:
        labels.pop(digest, None)
    return labels, {"url": source_url, "sha256": hashlib.sha256(raw).hexdigest(),
                    "annotations": len(labels), "conflicting_hashes_excluded": len(conflicts),
                    "non_sha256_rows_ignored": ignored_hashes}


class _ReadLimit(io.RawIOBase):
    def __init__(self, response, maximum: int) -> None:
        self.response, self.maximum, self.count = response, maximum, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        if self.count >= self.maximum:
            raise CorpusError("metadata_compressed_limit")
        data = self.response.read(min(len(buffer), self.maximum - self.count))
        buffer[:len(data)] = data
        self.count += len(data)
        return len(data)


def select_candidates(
    *, target: int, max_apk_bytes: int, families: dict, family_source: dict,
    max_compressed_bytes: int = 256 * 1024**2, max_expanded_bytes: int = 2 * 1024**3,
) -> dict:
    """Stream a bounded index prefix. Size-biased convenience sampling is explicit."""
    if target < 20 or target % 2 or not 16 * 1024 <= max_apk_bytes <= 100 * 1024**2:
        raise CorpusError("selection_parameters")
    quota = (target // 2) * 6 // 5  # 20% replacement candidates for rejected/unavailable inputs.
    selected, seen = [], set()
    counts, family_counts, excluded = Counter(), Counter(), Counter()
    rows = expanded = 0
    reason = "metadata_eof"
    deadline = time.monotonic() + 900
    with urlopen(Request(INDEX_URL, headers={"Accept-Encoding": "identity"}), timeout=30) as source:
        snapshot = {"url": INDEX_URL, "retrieved_at": datetime.now(UTC).isoformat(),
                    "etag": source.headers.get("ETag"),
                    "last_modified": source.headers.get("Last-Modified")}
        limited = _ReadLimit(source, max_compressed_bytes)
        text = io.TextIOWrapper(gzip.GzipFile(fileobj=io.BufferedReader(limited)), encoding="utf-8")
        try:
            header = next(csv.reader([text.readline(8193)]))
            required = {"sha256", "apk_size", "dex_size", "pkg_name",
                        "vt_detection", "vt_scan_date"}
            if not required <= set(header):
                raise CorpusError("metadata_header")
            while True:
                if time.monotonic() >= deadline:
                    reason = "metadata_deadline"
                    break
                line = text.readline(8193)
                if not line:
                    break
                expanded += len(line.encode("utf-8"))
                if expanded > max_expanded_bytes:
                    reason = "metadata_expanded_limit"
                    break
                if len(line) >= 8193:
                    raise CorpusError("metadata_line_limit")
                fields = next(csv.reader([line]))
                rows += 1
                if len(fields) != len(header):
                    excluded["malformed_row"] += 1
                    continue
                row = dict(zip(header, fields, strict=True))
                if rows % 100000 == 0:
                    print(json.dumps({"metadata_rows_read": rows,
                                      "candidate_counts": dict(counts)}), flush=True)
                digest = row["sha256"].lower()
                label = label_for_metadata(row)
                if not valid_digest(digest) or label is None or not row["pkg_name"].strip():
                    excluded["missing_or_ambiguous"] += 1
                    continue
                try:
                    size, dex_size = int(row["apk_size"]), int(row["dex_size"])
                    scan = datetime.fromisoformat(row["vt_scan_date"])
                except ValueError:
                    excluded["invalid_metadata"] += 1
                    continue
                if scan.date() > datetime.now(UTC).date():
                    excluded["future_scan"] += 1
                    continue
                family = families.get(digest)
                if family and label != "malicious":
                    excluded["family_binary_label_conflict"] += 1
                    continue
                if not 16 * 1024 <= size <= max_apk_bytes or dex_size <= 0:
                    excluded["size_or_no_dex"] += 1
                    continue
                if digest in seen:
                    excluded["duplicate_metadata_hash"] += 1
                    continue
                if counts[label] >= quota and not (family and family_counts[family] < 3):
                    continue
                seen.add(digest)
                selected.append({"sha256": digest, "label": label, "label_kind": "weak_vt_proxy",
                                 "source_record": row, "family": family})
                counts[label] += 1
                if family:
                    family_counts[family] += 1
                if (min(counts.values(), default=0) >= quota and len(counts) == 2
                    and len(family_counts) >= 4):
                    reason = "candidate_targets_met"
                    break
        except CorpusError as error:
            if str(error) != "metadata_compressed_limit":
                raise
            reason = str(error)
        finally:
            text.close()
    # Family-annotated malicious inputs go first to establish traceable coverage.
    selected.sort(key=lambda row: (not bool(row["family"]),
                                   int(row["source_record"]["apk_size"]), row["sha256"]))
    return {"format_version": 1, "target": target, "max_apk_bytes": max_apk_bytes,
            "label_policy": {"kind": "weak_vt_proxy", "benign": "vt_detection == 0",
                             "malicious": "vt_detection >= 10", "exclude": "1..9 or missing"},
            "selection_bias": "SHA-sorted prefix; family annotations then smaller APKs prioritized",
            "source": snapshot, "family_source": family_source,
            "metadata_rows_read": rows, "metadata_compressed_bytes": limited.count,
            "metadata_expanded_bytes": expanded, "stop_reason": reason,
            "excluded_metadata": dict(excluded), "candidate_counts": dict(counts),
            "candidate_family_counts": dict(family_counts), "records": selected}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def inspect_sample(path: Path, *, signing: bool = False) -> dict:
    limits = AnalysisLimits(timeout_seconds=30)
    environment = {key: value for key, value in os.environ.items()
                   if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR"}}
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-m", "androidsafe._corpus_worker", str(path),
             json.dumps(asdict(limits)), *(["signing"] if signing else [])],
            env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=limits.timeout_seconds, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        raise CorpusError("archive_worker_unavailable") from None
    if result.returncode or len(result.stdout) > 4096:
        raise CorpusError("archive_worker_failed")
    document = json.loads(result.stdout)
    if document.get("status") != "verified":
        reason = document.get("reason")
        if reason not in {"archive_rejected", "dex_header", "manifest_rejected",
                           "signing_identity_unavailable"}:
            reason = "archive_worker_failed"
        raise CorpusError(reason)
    if (type(document.get("primary_dex_sha256")) is not str
        or not valid_digest(document["primary_dex_sha256"])):
        raise CorpusError("archive_worker_failed")
    return document


def fetch_sample(record: dict, directory: Path, key: str, max_bytes: int) -> dict:
    digest = record.get("sha256")
    if type(digest) is not str or not valid_digest(digest):
        raise CorpusError("sample_digest")
    target = private_path(directory / f"{digest}.apk")
    expected = int(record["source_record"]["apk_size"])
    if not 0 < expected <= max_bytes:
        raise CorpusError("sample_size")
    for attempt in range(3):
        temporary = None
        try:
            if target.exists():
                if not target.is_file() or target.stat().st_nlink != 1:
                    raise CorpusError("unsafe_sample")
                with target.open("rb") as stream:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                if target.stat().st_size != expected or actual != digest:
                    raise CorpusError("existing_sample_corrupt")
            else:
                descriptor, name = tempfile.mkstemp(dir=directory, suffix=".part")
                temporary = Path(name)
                query = urlencode({"apikey": key, "sha256": digest})
                opener = build_opener(_NoRedirect())
                with os.fdopen(descriptor, "wb") as destination:
                    restrict_permissions(temporary, directory=False)
                    with opener.open(DOWNLOAD_URL + "?" + query, timeout=30) as source:
                        size, hashed = 0, hashlib.sha256()
                        deadline = time.monotonic() + 60
                        while chunk := source.read(64 * 1024):
                            size += len(chunk)
                            if size > expected or time.monotonic() > deadline:
                                raise CorpusError("download_size_or_deadline")
                            hashed.update(chunk)
                            destination.write(chunk)
                    if size != expected or hashed.hexdigest() != digest:
                        raise CorpusError("download_integrity")
                    destination.flush()
                    os.fsync(destination.fileno())
                # Inspection happens before publication; rejected downloads are discarded.
                inspection = inspect_sample(temporary)
                if inspection["package_name"] != record["source_record"]["pkg_name"]:
                    raise CorpusError("package_mismatch")
                os.replace(temporary, target)
                return {**record, **inspection, "apk_path": str(target), "size_bytes": expected,
                        "retrieved_at": datetime.now(UTC).isoformat()}
            inspection = inspect_sample(target)
            if inspection["package_name"] != record["source_record"]["pkg_name"]:
                raise CorpusError("package_mismatch")
            return {**record, **inspection, "apk_path": str(target), "size_bytes": expected}
        except HTTPError as error:
            if error.code in {401, 403}:
                raise CorpusError("authentication_failed") from None
            if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise CorpusError("download_http_failed") from None
        except (URLError, TimeoutError):
            if attempt == 2:
                raise CorpusError("download_network_failed") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        time.sleep(2**attempt)
    raise CorpusError("download_failed")


def acquire(
    plan_path: Path, *, key: str, workers: int = 8, reserve_bytes: int = 512 * 1024**2,
    fill_class_shortfall: bool = False,
) -> dict:
    root = private_path(plan_path).parent
    with corpus_operation(root):
        if (root / "manifest.json").exists() or (root / "lock.json").exists():
            raise CorpusError("corpus_frozen")
        fingerprint = hashlib.sha256(plan_path.read_bytes()).hexdigest()
        state = root / "acquisition-state.json"
        if state.exists():
            if read_private(state).get("selection_sha256") != fingerprint:
                raise CorpusError("selection_changed")
        else:
            write_private(state, {"selection_sha256": fingerprint}, exclusive=True)
        return _acquire(plan_path, key=key, workers=workers, reserve_bytes=reserve_bytes,
                        fill_class_shortfall=fill_class_shortfall)


def _acquire(
    plan_path: Path, *, key: str, workers: int, reserve_bytes: int,
    fill_class_shortfall: bool,
) -> dict:
    """Bound concurrency; journal completed records; never print provider exceptions."""
    if not key or not 1 <= workers <= 16 or reserve_bytes < 64 * 1024**2:
        raise CorpusError("acquisition_parameters")
    plan = read_private(plan_path)
    root = private_path(plan_path).parent
    directory = root / "samples"
    directory.mkdir(mode=0o700, exist_ok=True)
    restrict_permissions(directory, directory=True)
    journal = root / "acquisition.jsonl"
    check_path(journal)
    if journal.exists() and (not journal.is_file() or journal.stat().st_nlink != 1):
        raise CorpusError("unsafe_journal")
    accepted, failures, rejected = {}, Counter(), {}
    if journal.exists():
        for line in journal.read_text().splitlines():
            item = json.loads(line)
            if item["status"] == "verified":
                accepted[item["sha256"]] = item
                rejected.pop(item["sha256"], None)
            else:
                rejected[item["sha256"]] = item.get("reason")
    # Revalidate cached entries: a journal alone is not evidence of current bytes.
    for digest, record in accepted.items():
        source = private_path(Path(record["apk_path"]))
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise CorpusError("cached_sample_corrupt")
    counts = Counter(record["label"] for record in accepted.values())
    quota = plan["target"] // 2
    pending_counts = Counter()
    unique = {}
    for record in plan["records"]:
        digest = record["sha256"]
        if digest in unique and record["label"] != unique[digest]["label"]:
            raise CorpusError("conflicting_hash_labels")
        unique[digest] = record
    for digest, record in accepted.items():
        if digest not in unique or record["label"] != unique[digest]["label"]:
            raise CorpusError("journal_identity_mismatch")
    permanent = {"archive_rejected", "manifest_rejected", "dex_header", "package_mismatch",
                 "download_integrity", "sample_size", "unsafe_sample", "existing_sample_corrupt"}
    skipped = {digest for digest, reason in rejected.items() if reason in permanent}
    queues = {label: deque(row for row in unique.values() if row["label"] == label
                            and row["sha256"] not in accepted and row["sha256"] not in skipped)
              for label in ("benign", "malicious")}
    pending = {}
    stop = None
    completed_count = 0
    last_report = time.monotonic()
    with (
        journal.open("a", encoding="utf-8") as log,
        ThreadPoolExecutor(max_workers=workers) as executor,
    ):
        restrict_permissions(journal, directory=False)
        exhausted = False
        while pending or not exhausted:
            while not exhausted and not stop and len(pending) < workers:
                if len(accepted) + len(pending) >= plan["target"]:
                    exhausted = not pending
                    break
                if shutil.disk_usage(root).free < reserve_bytes + workers * plan["max_apk_bytes"]:
                    stop = "disk_reserve"
                    break
                labels = [label for label in queues
                          if queues[label] and counts[label] + pending_counts[label] < quota]
                if (not labels and fill_class_shortfall
                    and any(not queues[label] and counts[label] + pending_counts[label] < quota
                            for label in queues)
                    and len(accepted) + len(pending) < plan["target"]):
                    labels = [label for label in queues if queues[label]]
                if not labels:
                    exhausted = not pending
                    break
                label = min(labels, key=lambda value: counts[value] + pending_counts[value])
                record = queues[label].popleft()
                future = executor.submit(
                    fetch_sample, record, directory, key, plan["max_apk_bytes"],
                )
                pending[future] = record
                pending_counts[label] += 1
            if not pending:
                break
            completed, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                record = pending.pop(future)
                pending_counts[record["label"]] -= 1
                try:
                    item = {**future.result(), "status": "verified"}
                    accepted[item["sha256"]] = item
                    counts[item["label"]] += 1
                except CorpusError as error:
                    code = str(error)
                    failures[code] += 1
                    item = {"sha256": record["sha256"], "status": "rejected", "reason": code}
                    if code == "authentication_failed":
                        stop = code
                except Exception:
                    failures["acquisition_failed"] += 1
                    item = {"sha256": record["sha256"], "status": "rejected",
                            "reason": "acquisition_failed"}
                log.write(json.dumps(item, sort_keys=True) + "\n")
                log.flush()
                completed_count += 1
                if completed_count % 100 == 0 or time.monotonic() - last_report >= 15:
                    os.fsync(log.fileno())
                    print(json.dumps({"verified": len(accepted), "labels": dict(counts),
                                      "rejections": sum(failures.values())}), flush=True)
                    last_report = time.monotonic()
            if stop:
                exhausted = True
        os.fsync(log.fileno())
    summary = {"verified": len(accepted), "labels": dict(counts),
               "failures_this_run": dict(failures),
               "cached_permanent_rejections_skipped": len(skipped),
               "balanced_class_targets_met": all(counts[label] >= quota for label in queues),
               "fill_class_shortfall": fill_class_shortfall,
               "stop_reason": stop or ("target_met" if len(accepted) >= plan["target"]
                                        else "candidate_pool_exhausted")}
    write_private(root / "acquisition-summary.json", summary)
    return summary
