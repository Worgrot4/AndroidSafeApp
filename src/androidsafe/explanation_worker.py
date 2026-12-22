"""T25 bounded local provider execution; ML scans are processed independently."""

import argparse
import multiprocessing
import os
import signal
import subprocess
import tempfile
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from androidsafe.config import load_settings
from androidsafe.database.connection import check_connection
from androidsafe.explanation_jobs import ExplanationQueue, failure_result, utcnow
from androidsafe.explanations import MAX_RESPONSE_BYTES, canonical, explain, prepare_request
from androidsafe.feature_schema import ExtractedVector
from androidsafe.scan_store import ScanStore


def _invoke_provider(provider, request, output):
    # Dedicated process/session: no scan-store lock, persistence handles or APK access is needed.
    if os.name == 'posix':
        os.setsid()
    with open(os.devnull, 'w') as silent:
        os.dup2(silent.fileno(), 1)
        os.dup2(silent.fileno(), 2)
        try:
            payload = provider.generate(request)
            if (type(payload) is not str or not 0 < len(payload) <= MAX_RESPONSE_BYTES
                or len(payload.encode('utf-8')) > MAX_RESPONSE_BYTES):
                message = b'I'
            else:
                message = b'O' + payload.encode('utf-8')
        except UnicodeError:
            message = b'I'
        except TimeoutError:
            message = b'T'
        except Exception:
            message = b'U'
        Path(output).write_bytes(message)


def stop_provider(process):
    if process.pid is None:
        return
    if os.name == 'posix':
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            if process.is_alive():
                process.kill()
    elif process.is_alive():
        subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'], check=False,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=3)
        if process.is_alive():
            process.kill()
    process.join(timeout=2)
    if process.is_alive():
        raise RuntimeError('Provider process cleanup failed')
    process.close()


def bounded_provider_call(provider, request, timeout_seconds):
    """One fresh process and private transient result file per attempt; no shared queue/pipe."""
    if provider is None:
        return None, 'provider_unavailable'
    context = multiprocessing.get_context('spawn')
    with tempfile.TemporaryDirectory(prefix='androidsafe-explanation-') as temporary:
        from androidsafe.permissions import restrict_permissions
        from androidsafe.storage import check_path

        # Canonicalize only this freshly created trusted temp directory (macOS /var is a link).
        directory = Path(temporary).resolve()
        restrict_permissions(directory, directory=True)
        descriptor, name = tempfile.mkstemp(dir=directory)
        os.close(descriptor)
        output = Path(name)
        restrict_permissions(output, directory=False)
        process = context.Process(target=_invoke_provider, args=(provider, request, str(output)))
        started = time.monotonic()
        try:
            process.start()
            remaining = max(0., timeout_seconds - (time.monotonic() - started))
            process.join(timeout=remaining)
            if process.is_alive() or time.monotonic() - started > timeout_seconds:
                return None, 'timeout'
            if process.exitcode != 0:
                return None, 'provider_unavailable'
            check_path(output)
            if output.stat().st_nlink != 1 or output.stat().st_size > MAX_RESPONSE_BYTES + 1:
                return None, 'invalid_response'
            with output.open('rb') as stream:
                message = stream.read(MAX_RESPONSE_BYTES + 2)
            if message.startswith(b'O'):
                return message[1:].decode('utf-8'), None
            error = {b'T': 'timeout', b'I': 'invalid_response'}.get(message, 'provider_unavailable')
            return None, error
        except (OSError, EOFError, ValueError, TypeError, AttributeError):
            return None, 'provider_unavailable'
        finally:
            stop_provider(process)


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def generate(self, request):
        return self.payload


def process_explanation_once(store, provider=None):
    queue = ExplanationQueue(store)
    claimed = queue.claim()
    if claimed is None:
        return None
    job, classification = claimed['job'], claimed['classification']
    vector = ExtractedVector.from_json(canonical(job['vector']))
    remaining = (datetime.fromisoformat(job['expires_at']) - utcnow()).total_seconds()
    if remaining <= 0:
        result = failure_result(vector, classification, 'budget_exceeded')
    else:
        request, _, _ = prepare_request(vector, classification)
        timeout = min(job['timeout_seconds'], remaining)
        request = replace(request, timeout_seconds=timeout, idempotency_key=job['job_id'])
        try:
            payload, error = bounded_provider_call(provider, request, timeout)
        except Exception:
            payload, error = None, 'internal_error'
        result = (failure_result(vector, classification, error) if error
                  else explain(vector, classification, _Response(payload)))
    retryable = provider is not None and result['status'] == 'failed'
    return queue.finish(claimed, result, retryable=retryable)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=Path.cwd())
    parser.add_argument('--local-files', action='store_true')
    actions = parser.add_subparsers(dest='action', required=True)
    actions.add_parser('once')
    recovery = actions.add_parser('fail-interrupted')
    recovery.add_argument('scan_id')
    args = parser.parse_args()
    try:
        database_url = None
        if not args.local_files:
            database_url = load_settings().database_url
            check_connection(database_url)
        store = ScanStore(args.workspace, database_url=database_url)
        result = (process_explanation_once(store) if args.action == 'once'
                  else ExplanationQueue(store).fail_interrupted(args.scan_id))
        print('No ready explanation' if result is None else
              f"scan_id={result['scan_id']} explanation={result['explanation']['status']}")
        return 0
    except Exception:
        print('Explanation worker unavailable; review storage and worker recovery state')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
