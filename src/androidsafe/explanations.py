"""T24 provider-pluggable evidence selection with closed, grounded claim rendering."""

import hashlib
import json
import math
from dataclasses import dataclass
from importlib.resources import files
from typing import Protocol

from jsonschema import Draft202012Validator

from androidsafe.feature_schema import CONTRACT, ExtractedVector
from androidsafe.scan_store import CONTRACT as API_CONTRACT

VERSION = "1.0.0"
MAX_RESPONSE_BYTES = 16 * 1024
MAX_EXPLANATION_CHARS = 8000
SYSTEM_PROMPT = files('androidsafe').joinpath('prompts/explanation-1.0.0.txt').read_text()
RESPONSE_SCHEMA = json.loads(files('androidsafe').joinpath(
    'contracts/explanation-response-1.0.0.json').read_text())
API_CLASSIFICATION = Draft202012Validator({
    '$ref': '#/components/schemas/Classification', 'components': API_CONTRACT['components']})
RESPONSE_VALIDATOR = Draft202012Validator(RESPONSE_SCHEMA)


@dataclass(frozen=True)
class ExplanationRequest:
    system: str
    user: str
    response_schema: str
    max_output_tokens: int = 512
    timeout_seconds: float = 15.0
    idempotency_key: str | None = None


class ExplanationProvider(Protocol):
    """Adapters own transport and credential handling; honor request budgets.

    Implementations are trusted local code. Returned content is always untrusted.
    This interface performs no provider selection or implicit network request.
    """

    def generate(self, request: ExplanationRequest) -> str: ...


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def validate_classification(classification):
    API_CLASSIFICATION.validate(classification)
    if classification['feature_schema'] != {
        'schema_version': CONTRACT.schema_version, 'schema_fingerprint': CONTRACT.fingerprint,
    }:
        raise ValueError('explanation_schema_mismatch')
    score = classification['score']
    if not all(math.isfinite(score[key]) for key in ('value', 'threshold')):
        raise ValueError('explanation_nonfinite_score')
    if (classification['verdict'] == 'malicious') != (score['value'] >= score['threshold']):
        raise ValueError('explanation_verdict_mismatch')


def feature_statement(name, value):
    if name.startswith('permission_'):
        permission = name.removeprefix('permission_').upper()
        return f'The manifest requests android.permission.{permission}.'
    if name.startswith('manifest_'):
        component = name.removeprefix('manifest_').removesuffix('_count')
        return f'The manifest declares {value} {component} component(s).'
    descriptions = {
        'api_reflection_count': 'reflection API invocation sites',
        'api_dynamic_loading_count': 'dynamic-loading API invocation sites',
        'api_crypto_count': 'cryptographic API invocation sites',
        'api_native_call_count': 'native-library loading API invocation sites',
    }
    if name in descriptions:
        return f'The static parser counted {value} matching {descriptions[name]}.'
    if name == 'obfuscated_string_count':
        return (f'The scoped DEX string pools contain {value} distinct strings matching '
                'the long hexadecimal-string rule; this does not establish obfuscation.')
    if name == 'has_native_library':
        return 'An ELF header was found in a scoped native-library entry.'
    raise ValueError('unsupported_explanation_feature')


def prepare_request(vector: ExtractedVector, classification: dict):
    values = vector.validate()
    validate_classification(classification)
    evidence = [{
        'id': f'f{index:02d}', 'feature': feature.name, 'value': value,
        'category': feature.category, 'observation': feature_statement(feature.name, value),
    } for index, (feature, value) in enumerate(zip(CONTRACT.features, values, strict=True))
        if value]
    score = classification['score']
    # No APK text, source paths, owner fields or free-form model names cross this projection.
    context = {
        'format_version': 1, 'prompt_version': VERSION,
        'classification': {'verdict': classification['verdict'], 'score_kind': score['kind'],
                           'score_value': score['value'], 'threshold': score['threshold']},
        'feature_schema': classification['feature_schema'], 'evidence': evidence,
    }
    request = ExplanationRequest(SYSTEM_PROMPT, canonical(context), canonical(RESPONSE_SCHEMA))
    identity = {'prompt_version': VERSION, 'response_version': VERSION,
                'request_sha256': digest({'system': request.system, 'user': request.user,
                                          'response_schema': request.response_schema}),
                'feature_vector_sha256': digest(json.loads(vector.to_json())),
                'classification_sha256': digest(classification)}
    return request, evidence, identity


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate_provider_key')
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError('nonfinite_provider_number')


def validate_response(payload, evidence):
    if (not isinstance(payload, str) or not 0 < len(payload) <= MAX_RESPONSE_BYTES
        or len(payload.encode('utf-8')) > MAX_RESPONSE_BYTES):
        raise ValueError('provider_response_size_or_type')
    document = json.loads(payload, object_pairs_hook=strict_object, parse_constant=reject_constant)
    RESPONSE_VALIDATOR.validate(document)
    by_id = {row['id']: row for row in evidence}
    selected, seen = [], set()
    for claim in document['claims']:
        key = claim['evidence_id']
        if key in seen or key not in by_id:
            raise ValueError('unknown_or_duplicate_evidence')
        seen.add(key)
        row = by_id[key]
        selected.append({'evidence_id': key, 'feature': row['feature'], 'value': row['value'],
                         'statement_id': 'observation', 'text': row['observation']})
    if evidence and not selected:
        raise ValueError('empty_provider_selection')
    return selected


def render_explanation(classification, claims, available):
    verdict = classification['verdict']
    text = f'The ML classifier returned a {verdict} verdict. '
    text += 'Selected observations do not identify which features caused that decision.\n'
    if not available:
        text += 'No tracked feature has a nonzero value; this does not establish safety.\n'
    for row in claims:
        text += f"\n- {row['text']} [{row['evidence_id']}]"
    if claims:
        text += f'\n\nShowing {len(claims)} of {available} nonzero tracked observations.'
    text += ('\nStatic analysis does not establish runtime behavior or malicious intent. '
             'Scores are model estimates, not certainty of safety or malware. '
             'This explanation does not change the verdict.')
    if len(text) > MAX_EXPLANATION_CHARS:
        raise ValueError('rendered_explanation_limit')
    return text


def explain(vector: ExtractedVector, classification: dict,
            provider: ExplanationProvider | None) -> dict:
    """Stateless synchronous service; T25 owns scheduling and wall-clock isolation.

    Invalid local inputs raise before contacting any provider. Provider failures
    return fixed API-compatible errors with no raw response/exception text.
    """
    classification = json.loads(canonical(classification))
    request, evidence, identity = prepare_request(vector, classification)
    if provider is None:
        return {**identity, 'status': 'failed', 'text': None, 'claims': [],
                'error': {'code': 'provider_unavailable'}}
    try:
        payload = provider.generate(request)
    except TimeoutError:
        return {**identity, 'status': 'failed', 'text': None, 'claims': [],
                'error': {'code': 'timeout'}}
    except Exception:
        return {**identity, 'status': 'failed', 'text': None, 'claims': [],
                'error': {'code': 'provider_unavailable'}}
    try:
        claims = validate_response(payload, evidence)
        text = render_explanation(classification, claims, len(evidence))
    except Exception:
        return {**identity, 'status': 'failed', 'text': None, 'claims': [],
                'error': {'code': 'invalid_response'}}
    return {**identity, 'status': 'completed', 'text': text, 'error': None, 'claims': claims,
            'grounding': {'method': 'validated_evidence_selection_and_closed_templates',
                          'all_claims_reference_supplied_evidence': True,
                          'free_form_provider_prose_published': False}}
