# T24 grounded explanation service

The provider-independent service accepts a validated 30-feature vector and an
existing ML classification. A provider selects and orders up to six observed
features; the server validates those selections and renders cited natural-language
observations with versioned, closed templates. The classification remains separate.
No provider, model, credential or network request is implicitly configured.

This implements the detachable explanation boundary in the
[project proposal](https://drive.google.com/open?id=1gCEmeFPB9LBRqFWBUsUOWO8GzARbW1Yx).
The first version deliberately uses constrained evidence selection rather than
publishing free-form model prose. Evidence citations alone do not establish the
truth of an arbitrary generated assertion. A later richer prose format would
require its own claim semantics, validation and versioned evaluation.

## Inputs and evidence

`explanations.explain(vector, classification, provider)` validates the vector's
exact schema version, fingerprint and values. The classification must satisfy the
existing API schema, have finite scores, and agree with its threshold. Invalid
local inputs raise before contacting a provider. Callers must supply a vector from
a successful trusted parser run for the same scan; structural validation alone
does not establish APK provenance.

Each nonzero feature receives a stable `f00` through `f29` evidence ID, its fixed
contract name/category, numeric value and checked observation text. Permission
requests, invocation-site counts, component declarations, long hexadecimal-string
matches and native ELF presence retain their extraction meanings. In particular,
long hexadecimal strings do not prove obfuscation and static invocation references
do not prove reachable or executed behavior. Zero-valued observations cannot be
selected to imply safety.

The provider sees only a small projection: verdict, score kind/value, decision
threshold, feature identity and numeric evidence. APK names, filenames, paths,
manifest XML, code strings, comments, owner IDs, secrets and raw parser output are
excluded from this interface. Thus APK-derived text has no instruction channel.
The system prompt additionally treats observations as untrusted data and prohibits
classification, external retrieval, actions and invented claims.

Inputs are snapshotted before provider execution. Requests bind the prompt text,
response schema and numeric context by hash. Results also bind the full vector
and classification by hash. Those identities support T25 job matching without
persisting arbitrary provider text.

## Provider contract and response validation

An adapter implements `ExplanationProvider.generate(ExplanationRequest) -> str`.
The frozen request contains system/user strings, a JSON response schema, a
512-output-token budget and a 15-second timeout request. The adapter owns transport,
authentication, bounded response reads and honoring provider-side limits. The
local adapter implementation is trusted code; its returned content is untrusted.

Response version 1 requires exactly:

```json
{"format_version":1,"claims":[{"evidence_id":"f00","statement_id":"observation"}]}
```

The response is at most 16 KiB of UTF-8 JSON, with at most six unique selections.
Duplicate JSON keys, nonfinite values, wrappers/markdown, unknown or zero-valued
evidence IDs, altered values, new verdict fields, arbitrary prose and unsupported
statement types are rejected. A nonempty evidence set requires at least one
selection; an empty set permits an empty selection and renders a safety caveat.

The renderer uses the original validated evidence, never a provider-supplied fact.
Every selected observation cites its evidence ID. The text identifies itself as
selected static observations, not causal model attribution, and retains the ML
verdict. It never establishes that an app performed an action or is safe. The
rendered output fits the API's 8,000-character explanation limit.

## Failures and integration boundaries

A missing/failing provider produces `provider_unavailable`; a provider-raised
`TimeoutError` produces `timeout`; malformed or unsupported responses produce
`invalid_response`. Failures have null text and no claims. Raw provider responses,
exception messages and parser text are not returned or logged by the service.
The service does not mutate caller classification objects or persist scan state.

This T24 service is synchronous. Passing a timeout value to an adapter does not
itself interrupt a stalled adapter. T25 must enforce wall-clock isolation, queue
ownership/idempotency, retries/budgets, borderline-only routing and immutable
classification persistence. T24 does not add an HTTP endpoint, change the API
schema, route all scans, or deploy a live LLM.

## Verification and provider onboarding

Deterministic providers live only in tests. They validate the protocol without
establishing live LLM grounding quality, selection usefulness, latency, privacy
terms or cost. Tests cover correct evidence binding, all 30 observation types,
empty vectors, request projection, invalid classifications, invented behavior,
wrong values, unknown/duplicate citations, response limits, prompt-injection-like
fields, provider exceptions and immutable verdict inputs.

```sh
.venv/bin/python -m pytest tests/test_explanations.py -q
```

The provider-independent checkpoint requires no new APKs or API credentials.
Choosing a provider later requires a separate adapter, transport/deadline tests,
explicit data-handling configuration and live evaluation with approved inputs.
Do not commit keys or send raw APK text as part of that onboarding. New corpus
content cannot strengthen evidence claims beyond the available static features.

The [T25 local adapter](borderline-routing.md) now supplies separate execution,
wall-clock limits, durable routing and fallback. `ExplanationRequest` also accepts
an optional execution-only idempotency key. The service's response format and
closed grounding semantics remain version 1.0.0. Live-provider validation is pending.
