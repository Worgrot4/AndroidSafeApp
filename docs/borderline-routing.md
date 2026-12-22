# T25 borderline routing and ML-only fallback

The local pipeline persists an ML verdict and an eligible explanation intent in
one atomic scan-record update. Provider work runs in a separate worker process.
A confident scan remains `not_requested`; a borderline scan can transition through
`pending` to `completed` or `failed` explanation while its scan stays `completed`.
Provider availability never changes the verdict, score or model identity.

This implements the proposal's detachable LLM boundary using the current local
scan-store adapter. It does not implement the missing T19 distributed scheduler,
PostgreSQL queue, production supervision or a live provider adapter.

## Explicit model and routing selection

`inference.CalibratedClassifier(root, model_name)` verifies the entire sealed T23
manifest and artifacts before loading trusted local weights. It validates each
input vector against the exact 30-feature contract and returns the existing API
classification shape, using the stored probability threshold. The model artifact
identity is the calibration report hash, binding weights, policy and protocol.

There is no automatic deployment-model choice. RF in the commands below is an
operator-selected example, not a declaration that its candidate F1-optimal
threshold meets deployment false-positive requirements. All T23 tradeoffs apply.

```sh
.venv/bin/python -m androidsafe.scan_worker --model random_forest --calibration-root .private/models/calibration/v1 once
.venv/bin/python -m androidsafe.scan_worker --model random_forest --calibration-root .private/models/calibration/v1 --explanations once
```

The first command produces a verdict without requesting explanations. The second
also enables routing. `--explanations` requires an explicit `--model`. The legacy
command without a model still records `model_unavailable` without parsing an APK.
Model bundles require a trusted producer; hashes do not authenticate arbitrary
pickle files obtained elsewhere.

Routing requires an exact match between classification and policy for model
identity, feature schema, score kind, calibration version, threshold-policy
version and threshold value. Inclusive lower/upper bounds are compared using
stored precision. Decision-score policies retain their own units; margins are
never converted into probability percentages. Invalid routing configuration
records an explanation `internal_error` alongside the valid ML verdict.

## Atomic durable intents and ownership

An eligible completed scan has a private nested `explanation_job`, published in
the same JSON transaction as its classification and public `pending` state. The
job contains a validated vector, full policy identity, T24 request/evidence/
classification hashes, stable UUID, deadlines and attempt counters. The public
API returns only the existing snapshot; owner checks and cross-owner 404 behavior
remain intact. The frontend already continues polling while explanation is pending.

A short metadata lock atomically claims one ready job, increments its persisted
attempt counter and assigns a fresh worker token. The lock is released before
provider execution. This local adapter supports one explanation worker at a time;
classification and polling remain independent. Duplicate/late completions require
the current token, and terminal results cannot be overwritten or scans resurrected
after retention cleanup. Restarting a worker preserves completed attempts and
ready retry intent.

Expired queued or running jobs become terminal `budget_exceeded`; they are never
automatically reassigned. Both worker claims and owner polling enforce expiration.
If a short metadata/recovery lock prevents expiration publication, polling still
returns the available verdict; an operator must resolve a stale lock. Explicit
recovery before the deadline requires stopping/reviewing the original worker:

```sh
.venv/bin/python -m androidsafe.explanation_worker fail-interrupted SCAN_UUID
```

Recovery marks only the explanation failed and invalidates late completions.
T19 supervision remains required for worker crashes, stale metadata locks and
orphaned processes; this is not a distributed lease protocol.

## Execution and failure budgets

Defaults are a 15-second provider-attempt deadline, two attempts total, a one-second
retry delay and a 60-second total job lifetime. Configuration validates finite,
bounded values and caps attempts at three. Actual call time is the smaller of the
attempt limit and remaining job lifetime. A result arriving after the total job
deadline is discarded, including otherwise successful responses.

Only `timeout` and `provider_unavailable` are retryable, within attempt and age
limits. An absent provider fails immediately without retry. Invalid responses,
budget exhaustion and internal failures are terminal. API explanation errors have
null text; ML classification remains readable and unchanged. No fabricated
provider rationale is substituted as an outage fallback.

Each provider call runs in a fresh `spawn` process. The parent waits with a
monotonic deadline and terminates/reaps the owned process on timeout or completion;
normal POSIX process-group descendants are cleaned up, with Windows task-tree
cleanup used for active processes. Cleanup has its own bounded overhead. The
provider process receives request data/configuration, never scan-store locks or
persistence handles. This is process-lifetime control, not OS privilege isolation.
Adapters are trusted local code and must not spawn detached helper processes.

A private temporary file transports at most 16 KiB of raw response bytes plus one
status byte. It is read only after process exit, checked for unsafe paths/links,
and removed with the temporary directory. No shared multiprocessing queue or pipe
is reused after termination. This avoids the IPC corruption hazards described in
[Python's multiprocessing documentation](https://docs.python.org/3.12/library/multiprocessing.html).

The parent runs T24 validation/rendering, then the store independently regenerates
claims and text from bound evidence before publication. Raw provider responses
and exceptions do not enter scan records or public errors. Request hashes bind
prompt content; job budgets and the stable idempotency key are execution metadata.
The same key is supplied across retries. A future adapter should forward it where
the provider supports idempotency; remote deduplication/cancellation is not guaranteed.

The T24 request asks for at most 512 output tokens. Local controls cap attempts,
time and response bytes. Provider token limits/billing require the later adapter's
transport controls; these controls do not establish a dollar-cost guarantee.

## Provider configuration boundary

Live-provider selection remains undecided. Configure a trusted, pickleable adapter
and invoke `process_explanation_once(store, configured_provider)` from a separate
worker entry point. Store configuration rather than a live network client; build
HTTP clients inside `generate` after spawning. Honor the request's transport
timeout, token budget and idempotency key; bound response reads before returning.
No API keys are committed or inferred from dataset metadata.

```sh
.venv/bin/python -m androidsafe.explanation_worker once
```

The CLI currently has no configured provider and deliberately exercises the
`provider_unavailable` ML-only fallback. It does not call a hidden default provider.
Test providers are confined to tests/private checkpoints, not the application flow.

## Verification scope

Tests exercise borderline endpoints, confident routing exclusion, raw decision
scores, owner isolation, polling during a genuinely blocked provider call, process
termination, persistent bounded retries, stable idempotency keys, invalid-response
fallback, total-budget expiry, polling without a worker, explicit recovery,
late/duplicate results, grounded publication and all four model adapters.
A local checkpoint additionally uses unchanged training APKs, the real static
parser, frozen T16 vectors and an explicitly selected T23 RF bundle. Its provider
is deterministic; it is an integration check, not live-LLM or detection-quality
measurement. Validation and test feature files stay closed in that checkpoint.

T23, T24 and this local T25 implementation share one review checkpoint. Live provider
tests, T19 distributed scheduling and production isolation/deployment remain separate
integration work. No additional APK data is needed to verify these boundaries.

## Verified local checkpoint

Local suite: **482 tests passed, 3 platform-specific tests skipped** with real
APKTool integration enabled; one existing dependency deprecation warning. The
updated nonblocking test also passed independently: an additional ML scan completed
while the first provider was genuinely blocked. Ruff, whitespace and private-artifact
guards passed. The three real-parser/trained-bundle checkpoint cases produced
`completed`, `not_requested` and `failed/provider_unavailable` explanations as
expected, preserving classifications in every case. No live-provider calls or new
accuracy measurements were performed. See [`t25.json`](../verification/t25.json).

## Precommit review corrections

The T23–T25 requirements review found and corrected two verdict-independence
issues. Persistent job reads now validate immutable vector/classification and
stored claim bindings without regenerating historical explanations against a
newer prompt or renderer. Historical completed scans remain readable after service
revisions; incompatible pending or in-flight requests fail only their explanation.
Expiry and explicit recovery use the original stored request identity.

Job construction now validates the complete budget and job inside the guarded
routing stage, before scan publication. Invalid explanation-only configuration
therefore preserves the valid ML verdict and records explanation `internal_error`.
Regressions cover pending, completed, expired and in-flight jobs across prompt
upgrades, plus malformed budget input. Strict current rendering validation remains
required when publishing a new completed explanation.

Final post-review verification: **487 tests passed, 3 skipped**. The sequential real-parser and trained-bundle checkpoint passed all three integration cases after the review corrections.
