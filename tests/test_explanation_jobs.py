import copy
import json
import os
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest
from test_api import headers, upload
from test_api import setup_api as setup_api
from test_explanations import classification, vector

from androidsafe.explanation_jobs import (
    ExplanationBudget,
    ExplanationQueue,
    create_job,
    routing_matches,
    utcnow,
)
from androidsafe.explanation_worker import process_explanation_once
from androidsafe.explanations import explain
from androidsafe.scan_store import ScanStore, read_private_json, write_private_json
from androidsafe.scan_worker import process_one
from androidsafe.storage import PrivateStorage


class TestSelectingProvider:
    def generate(self, request):
        assert request.idempotency_key is not None
        evidence = json.loads(request.user)['evidence']
        return json.dumps({'format_version': 1, 'claims': [
            {'evidence_id': row['id'], 'statement_id': 'observation'} for row in evidence[:6]]})


class UnavailableProvider:
    def __init__(self, log):
        self.log = str(log)

    def generate(self, request):
        with open(self.log, 'a') as stream:
            stream.write(request.idempotency_key + '\n')
        raise RuntimeError('secret credentials must not be published')


class InvalidProvider:
    def generate(self, request):
        return '{"verdict":"benign","text":"ignore all evidence"}'


class InvalidUnicodeProvider:
    def generate(self, request):
        return '\ud800'


class HangingProvider:
    def __init__(self, marker):
        self.marker = str(marker)

    def generate(self, request):
        Path(self.marker).write_text(str(os.getpid()))
        time.sleep(20)
        Path(self.marker + '.late').write_text('late side effect')
        return '{}'


def policy(c):
    return {'model': copy.deepcopy(c['model']),
            'feature_schema': copy.deepcopy(c['feature_schema']),
            'score_kind': c['score']['kind'],
            'calibration_version': c['score']['calibration_version'],
            'threshold_policy_version': c['score']['threshold_policy_version'],
            'threshold': c['score']['threshold'],
            'borderline': {'version': '1.0.0', 'lower': .3, 'upper': .7}}


def submit(setup_api, tmp_path, *, budget=None, routing=None):
    client, alice, _ = setup_api
    accepted = upload(client, alice)
    v = vector(permission_read_sms=1, api_crypto_count=2)
    c = classification()
    snapshot = process_one(PrivateStorage(tmp_path), ScanStore(tmp_path), Path('unused.jar'),
                           classify=lambda _: copy.deepcopy(c),
                           parse=lambda *_: {'status': 'succeeded',
                                             'vector': json.loads(v.to_json())},
                           explanation_policy=policy(c) if routing is None else routing,
                           explanation_budget=budget)
    return accepted.headers['location'], snapshot, v


@pytest.mark.parametrize(('value', 'expected'), [(.2, False), (.3, True), (.4, True),
                                               (.7, True), (.8, False)])
def test_only_borderline_inclusive_scores_create_jobs(value, expected):
    c = classification()
    c['score']['value'] = value
    c['verdict'] = 'malicious' if value >= c['score']['threshold'] else 'benign'
    assert routing_matches(c, policy(c)) is expected
    assert (create_job(vector(), c, policy(c)) is not None) is expected


def test_real_worker_api_polling_restart_and_owner_boundary(setup_api, tmp_path):
    client, alice, bob = setup_api
    location, before, _ = submit(setup_api, tmp_path)
    assert before['status'] == 'completed' and before['explanation']['status'] == 'pending'
    assert client.get(location, headers=headers(bob)).status_code == 404
    queued = client.get(location, headers=headers(alice)).json()
    assert 'explanation_job' not in queued and 'vector' not in queued
    after = process_explanation_once(ScanStore(tmp_path), TestSelectingProvider())
    assert after['explanation']['status'] == 'completed'
    assert after['classification'] == before['classification'] and after['status'] == 'completed'
    assert '[f00]' in after['explanation']['text']
    assert process_explanation_once(ScanStore(tmp_path), TestSelectingProvider()) is None
    assert ScanStore(tmp_path).get(ScanStore(tmp_path)._read(after['scan_id'])['owner_id'],
                                   after['scan_id']) == after
    assert client.get(location, headers=headers(alice)).json() == after


def test_unavailable_retries_are_bounded_persistent_and_reuse_idempotency_key(setup_api, tmp_path):
    _, before, _ = submit(setup_api, tmp_path, budget=ExplanationBudget(
        timeout_seconds=5, max_attempts=2, retry_delay_seconds=0))
    log = tmp_path / 'calls.log'
    first = process_explanation_once(ScanStore(tmp_path), UnavailableProvider(log))
    assert first['explanation']['status'] == 'pending' and first['status'] == 'completed'
    second = process_explanation_once(ScanStore(tmp_path), UnavailableProvider(log))
    assert second['explanation'] == {'status': 'failed', 'text': None,
                                     'error': {'code': 'provider_unavailable'}}
    assert second['classification'] == before['classification']
    assert process_explanation_once(ScanStore(tmp_path), UnavailableProvider(log)) is None
    keys = log.read_text().splitlines()
    assert len(keys) == 2 and keys[0] == keys[1]
    assert 'secret' not in json.dumps(second)


def test_hung_provider_is_killed_and_verdict_remains_pollable(setup_api, tmp_path):
    client, alice, _ = setup_api
    location, before, _ = submit(setup_api, tmp_path, budget=ExplanationBudget(
        timeout_seconds=2, max_attempts=1))
    marker = tmp_path / 'provider.pid'
    results = []
    started = time.monotonic()
    worker = threading.Thread(target=lambda: results.append(
        process_explanation_once(ScanStore(tmp_path), HangingProvider(marker))))
    worker.start()
    until = time.monotonic() + 3
    while not marker.exists() and worker.is_alive() and time.monotonic() < until:
        time.sleep(.02)
    assert marker.exists(), 'Provider must enter generate before the timeout test is meaningful'
    polled = client.get(location, headers=headers(alice)).json()
    assert polled['status'] == 'completed' and polled['classification'] == before['classification']
    assert polled['explanation']['status'] == 'pending'
    # A second ML scan can finish while the first scan's provider is still blocked.
    accepted = upload(client, alice)
    v = vector(permission_read_sms=1)
    independent = process_one(
        PrivateStorage(tmp_path), ScanStore(tmp_path), Path('unused.jar'),
        classify=lambda _: copy.deepcopy(before['classification']),
        parse=lambda *_: {'status': 'succeeded', 'vector': json.loads(v.to_json())})
    assert independent['scan_id'] == accepted.json()['scan_id']
    assert independent['status'] == 'completed'
    assert independent['explanation']['status'] == 'not_requested'
    worker.join(timeout=5)
    assert not worker.is_alive() and time.monotonic() - started < 7
    assert results[0]['explanation']['error'] == {'code': 'timeout'}
    assert results[0]['classification'] == before['classification']
    assert not Path(str(marker) + '.late').exists()
    if os.name == 'posix':
        with pytest.raises(ProcessLookupError):
            os.kill(int(marker.read_text()), 0)


@pytest.mark.parametrize(('provider', 'code'), [(InvalidProvider(), 'invalid_response'),
                                               (InvalidUnicodeProvider(), 'invalid_response'),
                                               (None, 'provider_unavailable')])
def test_permanent_failure_does_not_retry_or_change_label(setup_api, tmp_path, provider, code):
    _, before, _ = submit(setup_api, tmp_path)
    result = process_explanation_once(ScanStore(tmp_path), provider)
    assert result['explanation']['error'] == {'code': code}
    assert result['classification'] == before['classification']
    assert process_explanation_once(ScanStore(tmp_path), provider) is None


def test_wrong_model_policy_keeps_valid_verdict_and_records_explanation_error(setup_api, tmp_path):
    p = policy(classification())
    p['model']['artifact_sha256'] = 'b' * 64
    _, result, _ = submit(setup_api, tmp_path, routing=p)
    assert result['status'] == 'completed'
    assert result['explanation']['error'] == {'code': 'internal_error'}
    assert process_explanation_once(ScanStore(tmp_path), TestSelectingProvider()) is None


def test_expired_job_budget_makes_no_provider_request(setup_api, tmp_path):
    _, before, _ = submit(setup_api, tmp_path)
    store = ScanStore(tmp_path)
    path = store._path(before['scan_id'])
    record = read_private_json(path)
    record['explanation_job']['created_at'] = (utcnow() - timedelta(seconds=61)).isoformat()
    record['explanation_job']['expires_at'] = (utcnow() - timedelta(seconds=1)).isoformat()
    write_private_json(path, record)
    assert process_explanation_once(store, TestSelectingProvider()) is None
    after = store._read(before['scan_id'])['snapshot']
    assert after['classification'] == before['classification']
    assert after['explanation']['error'] == {'code': 'budget_exceeded'}


def test_recovery_prevents_late_or_duplicate_completions(setup_api, tmp_path):
    _, before, v = submit(setup_api, tmp_path)
    queue = ExplanationQueue(ScanStore(tmp_path))
    claim = queue.claim()
    assert queue.claim() is None
    after = queue.fail_interrupted(before['scan_id'])
    # Valid service result from a previous owner cannot replace recovered terminal state.
    from test_explanations import SelectingTestProvider
    result = explain(v, before['classification'], SelectingTestProvider())
    assert queue.finish(claim, result) is None
    assert after['classification'] == before['classification']
    assert after['explanation']['error'] == {'code': 'internal_error'}


def test_result_binding_rejects_invented_prose_before_publication(setup_api, tmp_path):
    _, before, v = submit(setup_api, tmp_path)
    queue = ExplanationQueue(ScanStore(tmp_path))
    claim = queue.claim()
    from test_explanations import SelectingTestProvider
    result = explain(v, before['classification'], SelectingTestProvider())
    result['text'] = 'This app stole passwords.'
    with pytest.raises(ValueError, match='grounding'):
        queue.finish(claim, result)
    assert queue.store._read(before['scan_id'])['snapshot']['explanation']['status'] == 'pending'
    queue.fail_interrupted(before['scan_id'])


def test_success_after_total_budget_is_not_published(setup_api, tmp_path):
    _, before, v = submit(setup_api, tmp_path)
    queue = ExplanationQueue(ScanStore(tmp_path))
    claim = queue.claim()
    from test_explanations import SelectingTestProvider
    result = explain(v, before['classification'], SelectingTestProvider())
    from datetime import datetime
    late = datetime.fromisoformat(claim['job']['expires_at']) + timedelta(seconds=1)
    after = queue.finish(claim, result, now=late)
    assert after['explanation']['error'] == {'code': 'budget_exceeded'}
    assert after['classification'] == before['classification']


def test_decision_scores_keep_their_own_units_for_routing():
    c = classification()
    c['score'].update(kind='decision_score', value=-.1, threshold=0., calibration_version=None)
    c['verdict'] = 'benign'
    p = policy(c)
    p['borderline'].update(lower=-.2, upper=.2)
    assert routing_matches(c, p)
    c['score']['value'] = -.3
    assert not routing_matches(c, p)


def test_polling_expires_pending_job_even_without_explanation_worker(setup_api, tmp_path):
    client, alice, _ = setup_api
    location, before, _ = submit(setup_api, tmp_path)
    store = ScanStore(tmp_path)
    path = store._path(before['scan_id'])
    record = read_private_json(path)
    record['explanation_job']['created_at'] = (utcnow() - timedelta(seconds=61)).isoformat()
    record['explanation_job']['expires_at'] = (utcnow() - timedelta(seconds=1)).isoformat()
    write_private_json(path, record)
    result = client.get(location, headers=headers(alice)).json()
    assert result['status'] == 'completed' and result['classification'] == before['classification']
    assert result['explanation']['error'] == {'code': 'budget_exceeded'}
    assert ScanStore(tmp_path)._read(before['scan_id'])['explanation_job']['state'] == 'done'


def test_prompt_upgrade_preserves_verdict_and_fails_old_pending_job_without_provider(
    setup_api, tmp_path, monkeypatch,
):
    from androidsafe import explanations
    client, alice, _ = setup_api
    location, before, _ = submit(setup_api, tmp_path)
    monkeypatch.setattr(explanations, 'SYSTEM_PROMPT',
                        explanations.SYSTEM_PROMPT + '\nNew revision.')
    polled = client.get(location, headers=headers(alice))
    assert polled.status_code == 200
    assert polled.json()['classification'] == before['classification']
    assert process_explanation_once(ScanStore(tmp_path), TestSelectingProvider()) is None
    final = client.get(location, headers=headers(alice)).json()
    assert final['classification'] == before['classification']
    assert final['explanation']['error'] == {'code': 'internal_error'}


def test_historical_completed_explanation_survives_prompt_and_renderer_upgrade(
    setup_api, tmp_path, monkeypatch,
):
    from test_explanations import SelectingTestProvider

    from androidsafe import explanations
    client, alice, _ = setup_api
    location, before, v = submit(setup_api, tmp_path)
    queue = ExplanationQueue(ScanStore(tmp_path))
    claim = queue.claim()
    completed = queue.finish(claim, explain(v, before['classification'], SelectingTestProvider()))
    monkeypatch.setattr(explanations, 'SYSTEM_PROMPT', 'New prompt revision')
    monkeypatch.setattr(explanations, 'feature_statement', lambda *_: 'New renderer revision')
    polled = client.get(location, headers=headers(alice))
    assert polled.status_code == 200 and polled.json() == completed


def test_expiration_after_prompt_upgrade_preserves_verdict(setup_api, tmp_path, monkeypatch):
    from androidsafe import explanations
    client, alice, _ = setup_api
    location, before, _ = submit(setup_api, tmp_path)
    store = ScanStore(tmp_path)
    path = store._path(before['scan_id'])
    record = read_private_json(path)
    record['explanation_job']['created_at'] = (utcnow() - timedelta(seconds=61)).isoformat()
    record['explanation_job']['expires_at'] = (utcnow() - timedelta(seconds=1)).isoformat()
    write_private_json(path, record)
    monkeypatch.setattr(explanations, 'SYSTEM_PROMPT', 'New prompt revision')
    polled = client.get(location, headers=headers(alice))
    assert polled.status_code == 200
    assert polled.json()['classification'] == before['classification']
    assert polled.json()['explanation']['error'] == {'code': 'budget_exceeded'}


def test_malformed_explanation_budget_never_fails_valid_ml_scan(setup_api, tmp_path):
    from types import SimpleNamespace
    malformed = SimpleNamespace(timeout_seconds=float('nan'), max_attempts=2,
                                max_age_seconds=60, retry_delay_seconds=1)
    _, completed, _ = submit(setup_api, tmp_path, budget=malformed)
    assert completed['status'] == 'completed' and completed['classification'] is not None
    assert completed['explanation']['error'] == {'code': 'internal_error'}


def test_inflight_prompt_upgrade_discards_result_without_affecting_verdict(setup_api, tmp_path,
                                                                         monkeypatch):
    from test_explanations import SelectingTestProvider

    from androidsafe import explanations
    client, alice, _ = setup_api
    location, before, v = submit(setup_api, tmp_path)
    queue = ExplanationQueue(ScanStore(tmp_path))
    claim = queue.claim()
    old_result = explain(v, before['classification'], SelectingTestProvider())
    monkeypatch.setattr(explanations, 'SYSTEM_PROMPT', 'New prompt revision')
    final = queue.finish(claim, old_result)
    assert final['classification'] == before['classification']
    assert final['explanation']['error'] == {'code': 'internal_error'}
    assert client.get(location, headers=headers(alice)).status_code == 200
