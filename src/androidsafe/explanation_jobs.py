"""T25 durable local explanation intents, sharing the scan's atomic publication."""

import copy
import json
import math
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from androidsafe.apk_validation import valid_digest
from androidsafe.explanations import (
    canonical,
    digest,
    explain,
    prepare_request,
    render_explanation,
    validate_classification,
    validate_response,
)
from androidsafe.feature_schema import CONTRACT, ExtractedVector
from androidsafe.scan_store import ScanNotFound, StorageError, valid_scan_id

ERRORS = {'provider_unavailable', 'timeout', 'budget_exceeded',
          'invalid_response', 'internal_error'}


def utcnow():
    return datetime.now(UTC)


@dataclass(frozen=True)
class ExplanationBudget:
    timeout_seconds: float = 15.0
    max_attempts: int = 2
    max_age_seconds: float = 60.0
    retry_delay_seconds: float = 1.0

    def __post_init__(self):
        for value in (self.timeout_seconds, self.max_age_seconds, self.retry_delay_seconds):
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError('invalid_explanation_budget')
        if (not .05 <= self.timeout_seconds <= 120 or not .05 <= self.max_age_seconds <= 300
            or not 0 <= self.retry_delay_seconds <= 30 or type(self.max_attempts) is not int
            or not 1 <= self.max_attempts <= 3):
            raise ValueError('invalid_explanation_budget')


def routing_matches(classification, policy):
    validate_classification(classification)
    if type(policy) is not dict or set(policy) != {
        'model', 'feature_schema', 'score_kind', 'calibration_version',
        'threshold_policy_version', 'threshold', 'borderline',
    }:
        raise ValueError('invalid_routing_policy')
    score = classification['score']
    for key in ('model', 'feature_schema'):
        if policy[key] != classification[key]:
            raise ValueError('routing_model_mismatch')
    for key, score_key in [('score_kind', 'kind'), ('calibration_version', 'calibration_version'),
                           ('threshold_policy_version', 'threshold_policy_version'),
                           ('threshold', 'threshold')]:
        if policy[key] != score[score_key]:
            raise ValueError('routing_score_mismatch')
    band = policy['borderline']
    if (type(band) is not dict or set(band) != {'version', 'lower', 'upper'}
        or band['version'] != policy['threshold_policy_version']):
        raise ValueError('invalid_routing_band')
    low, high = band['lower'], band['upper']
    if (any(type(v) not in (int, float) or not math.isfinite(v) for v in (low, high))
        or not low <= score['threshold'] <= high):
        raise ValueError('invalid_routing_bounds')
    if score['kind'] == 'calibrated_probability' and not 0 <= low <= high <= 1:
        raise ValueError('invalid_probability_band')
    return low <= score['value'] <= high


def create_job(vector, classification, policy, *, budget=None, now=None):
    budget = budget or ExplanationBudget()
    budget = ExplanationBudget(budget.timeout_seconds, budget.max_attempts,
                               budget.max_age_seconds, budget.retry_delay_seconds)
    if not routing_matches(classification, policy):
        return None
    now = now or utcnow()
    _, _, identity = prepare_request(vector, classification)
    job = {'version': '1.0.0', 'job_id': str(uuid4()), 'state': 'queued',
            'vector': json.loads(vector.to_json()), 'identity': identity,
            'policy': copy.deepcopy(policy), 'timeout_seconds': budget.timeout_seconds,
            'max_attempts': budget.max_attempts, 'retry_delay_seconds': budget.retry_delay_seconds,
            'attempts': 0, 'created_at': now.isoformat(),
            'expires_at': (now + timedelta(seconds=budget.max_age_seconds)).isoformat(),
            'next_attempt_at': now.isoformat(), 'worker_token': None, 'last_error': None,
            'result': None}
    validate_job(job, classification)
    return job


def failure_result(vector, classification, code, *, identity=None):
    if code not in ERRORS:
        raise ValueError('unknown_explanation_error')
    result = (explain(vector, classification, None) if identity is None else
              {**identity, 'status': 'failed', 'text': None, 'claims': []})
    result['error'] = {'code': code}
    return result


def validate_result_binding(result, job, classification, *, check_rendering=True):
    for key, value in job['identity'].items():
        if result.get(key) != value:
            raise ValueError('explanation_result_identity_mismatch')
    if result['status'] == 'completed':
        if not check_rendering:
            # Historical text was checked at publication, using its own prompt/template revision.
            # Core snapshot reads must not re-render it using the current service implementation.
            if (type(result['claims']) is not list or len(result['claims']) > 6
                or result['error'] is not None):
                raise ValueError('invalid_historical_explanation')
            seen = set()
            for claim in result['claims']:
                if (type(claim) is not dict or set(claim) != {
                    'evidence_id', 'feature', 'value', 'statement_id', 'text',
                } or type(claim['evidence_id']) is not str
                    or not re.fullmatch(r'f[0-2][0-9]', claim['evidence_id'])):
                    raise ValueError('invalid_historical_claim')
                index = int(claim['evidence_id'][1:])
                value = job['vector']['values'][index]
                if (index in seen or not value or claim['feature'] != CONTRACT.names[index]
                    or type(claim['value']) is not int or claim['value'] != value
                    or claim['statement_id'] != 'observation'
                    or type(claim['text']) is not str or not 0 < len(claim['text']) <= 8000):
                    raise ValueError('historical_claim_binding_mismatch')
                seen.add(index)
            return
        vector = ExtractedVector.from_json(canonical(job['vector']))
        _, evidence, _ = prepare_request(vector, classification)
        # Rebuild every claim from evidence; no arbitrary worker prose is trusted here.
        selections = [{'evidence_id': row['evidence_id'], 'statement_id': row['statement_id']}
                      for row in result['claims']]
        checked = validate_response(canonical({'format_version': 1, 'claims': selections}),
                                    evidence)
        if (result['claims'] != checked or result['error'] is not None
            or result['text'] != render_explanation(classification, checked, len(evidence))):
            raise ValueError('explanation_result_grounding_mismatch')
    elif (result['status'] != 'failed' or result['text'] is not None or result['claims'] != []
          or result['error'] not in [{'code': code} for code in ERRORS]):
        raise ValueError('invalid_explanation_result')


def validate_job(job, classification):
    keys = {'version', 'job_id', 'state', 'vector', 'identity', 'policy', 'timeout_seconds',
            'max_attempts', 'retry_delay_seconds', 'attempts', 'created_at', 'expires_at',
            'next_attempt_at', 'worker_token', 'last_error', 'result'}
    if type(job) is not dict or set(job) != keys or job['version'] != '1.0.0':
        raise ValueError('invalid_explanation_job')
    vector = ExtractedVector.from_json(canonical(job['vector']))
    identity = job['identity']
    identity_keys = {'prompt_version', 'response_version', 'request_sha256',
                     'feature_vector_sha256', 'classification_sha256'}
    if (type(identity) is not dict or set(identity) != identity_keys
        or any(not isinstance(identity[k], str) or not re.fullmatch(
            r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', identity[k])
            for k in ('prompt_version', 'response_version'))
        or any(not isinstance(identity[k], str) or not valid_digest(identity[k])
               for k in identity_keys - {'prompt_version', 'response_version'})
        or identity['feature_vector_sha256'] != digest(json.loads(vector.to_json()))
        or identity['classification_sha256'] != digest(classification)):
        raise ValueError('explanation_identity_binding_mismatch')
    if (not routing_matches(classification, job['policy'])
        or not valid_scan_id(job['job_id']) or job['state'] not in {'queued', 'running', 'done'}
        or type(job['attempts']) is not int or not 0 <= job['attempts'] <= job['max_attempts']
        or job['last_error'] not in {None, *ERRORS}):
        raise ValueError('explanation_job_binding_mismatch')
    if (job['state'] == 'queued' and job['attempts'] >= job['max_attempts']) or (
        job['state'] == 'running' and job['attempts'] < 1
    ):
        raise ValueError('invalid_explanation_attempt_count')
    times = [datetime.fromisoformat(job[k])
             for k in ('created_at', 'expires_at', 'next_attempt_at')]
    if any(t.tzinfo is None for t in times) or not times[0] < times[1]:
        raise ValueError('invalid_job_timestamps')
    ExplanationBudget(job['timeout_seconds'], job['max_attempts'],
                      (times[1] - times[0]).total_seconds(), job['retry_delay_seconds'])
    if (job['state'] == 'running') != (job['worker_token'] is not None):
        raise ValueError('invalid_explanation_claim')
    if job['worker_token'] is not None and not valid_scan_id(job['worker_token']):
        raise ValueError('invalid_worker_token')
    if job['state'] == 'done':
        validate_result_binding(job['result'], job, classification, check_rendering=False)
    elif job['result'] is not None:
        raise ValueError('nonterminal_job_has_result')


class ExplanationQueue:
    """One local worker; deadlines terminate jobs, never reassign a running claim."""

    def __init__(self, store):
        self.store = store

    def claim(self, *, now=None):
        now = now or utcnow()
        with self.store.locked():
            records = list(self.store._records())
            for path, record in records:
                job = record.get('explanation_job')
                if (job and job['state'] != 'done'
                    and now >= datetime.fromisoformat(job['expires_at'])):
                    self._terminal(path, record, failure_result(
                        ExtractedVector.from_json(canonical(job['vector'])),
                        record['snapshot']['classification'], 'budget_exceeded',
                        identity=job['identity']))
            if any(r.get('explanation_job', {}).get('state') == 'running' for _, r in records):
                return None
            for path, record in sorted(records, key=lambda pair: pair[1]['snapshot']['created_at']):
                job = record.get('explanation_job')
                snapshot = record['snapshot']
                if (not job or job['state'] != 'queued'
                    or self.store._expired(snapshot, now)):
                    continue
                if now >= datetime.fromisoformat(job['expires_at']):
                    self._terminal(path, record, failure_result(
                        ExtractedVector.from_json(canonical(job['vector'])),
                        snapshot['classification'], 'budget_exceeded', identity=job['identity']))
                    continue
                if now < datetime.fromisoformat(job['next_attempt_at']):
                    continue
                vector = ExtractedVector.from_json(canonical(job['vector']))
                if prepare_request(vector, snapshot['classification'])[2] != job['identity']:
                    self._terminal(path, record, failure_result(
                        vector, snapshot['classification'], 'internal_error',
                        identity=job['identity']))
                    continue  # Never send an old job using a different prompt/schema revision.
                job.update(state='running', worker_token=str(uuid4()), attempts=job['attempts'] + 1)
                self.store._update(path, record)
                return {'scan_id': snapshot['scan_id'], 'job': copy.deepcopy(job),
                        'classification': copy.deepcopy(snapshot['classification'])}
        return None

    def expire(self, scan_id, *, now=None):
        now = now or utcnow()
        with self.store.locked():
            record = self.store._read(scan_id)
            job = record.get('explanation_job')
            if job and job['state'] != 'done' and now >= datetime.fromisoformat(job['expires_at']):
                return self._terminal(self.store._path(scan_id), record, failure_result(
                    ExtractedVector.from_json(canonical(job['vector'])),
                    record['snapshot']['classification'], 'budget_exceeded',
                    identity=job['identity']))
            return copy.deepcopy(record['snapshot'])

    def _terminal(self, path, record, result):
        job = record['explanation_job']
        validate_result_binding(result, job, record['snapshot']['classification'])
        job.update(state='done', worker_token=None, result=copy.deepcopy(result))
        return self.store._update(path, record, explanation={
            'status': result['status'], 'text': result['text'], 'error': result['error']})

    def finish(self, claimed, result, *, retryable=False, now=None):
        now = now or utcnow()
        with self.store.locked():
            try:
                record = self.store._read(claimed['scan_id'])
            except ScanNotFound:
                return None  # Retention cleanup must never resurrect a scan.
            job = record.get('explanation_job')
            if (not job or job['state'] != 'running'
                or job['worker_token'] != claimed['job']['worker_token']):
                return None  # Duplicate/late completion cannot overwrite terminal state.
            classification = record['snapshot']['classification']
            vector = ExtractedVector.from_json(canonical(job['vector']))
            if prepare_request(vector, classification)[2] != job['identity']:
                result = failure_result(vector, classification, 'internal_error',
                                        identity=job['identity'])
                retryable = False
            validate_result_binding(result, job, classification)
            if now >= datetime.fromisoformat(job['expires_at']):
                result = failure_result(ExtractedVector.from_json(canonical(job['vector'])),
                                        classification, 'budget_exceeded', identity=job['identity'])
                retryable = False
            next_time = now + timedelta(seconds=job['retry_delay_seconds'])
            if (result['status'] == 'failed' and retryable
                and result['error']['code'] in {'timeout', 'provider_unavailable'}
                and job['attempts'] < job['max_attempts']
                and next_time < datetime.fromisoformat(job['expires_at'])):
                job.update(state='queued', worker_token=None, next_attempt_at=next_time.isoformat(),
                           last_error=result['error']['code'])
                return self.store._update(self.store._path(claimed['scan_id']), record)
            return self._terminal(self.store._path(claimed['scan_id']), record, result)

    def fail_interrupted(self, scan_id):
        with self.store.locked():
            record = self.store._read(scan_id)
            job = record.get('explanation_job')
            if not job or job['state'] != 'running':
                raise StorageError('No interrupted explanation claim')
            result = failure_result(ExtractedVector.from_json(canonical(job['vector'])),
                                    record['snapshot']['classification'], 'internal_error',
                                    identity=job['identity'])
            return self._terminal(self.store._path(scan_id), record, result)
