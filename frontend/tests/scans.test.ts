import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { ApiUnauthorizedError, isPrivacySnapshot, isSnapshot, getPrivacyScan, getScan, uploadPrivacyScan, uploadScan } from '../src/lib/api.ts'
import { advanceDemo, advancePrivacyDemo, createDemo, createPrivacyDemo, fileError, MAX_BYTES, needsPolling, needsPrivacyPolling, scoreLabel } from '../src/lib/scans.ts'
const fixtures = JSON.parse(readFileSync(new URL('../../tests/fixtures/scan_api/examples-1.0.0.json', import.meta.url), 'utf8')).examples

test('accepts all versioned backend fixtures, including asynchronous explanation states', () => {
  for (const [name, fixture] of Object.entries(fixtures)) assert.equal(isSnapshot(fixture), true, name)
})
test('rejects malformed, mismatched and impossible classifier results', () => {
  const source = fixtures.completed_without_explanation
  for (const mutate of [
    (s: any) => { s.api_version = '2.0.0' },
    (s: any) => { s.classification.verdict = 'benign' },
    (s: any) => { s.classification.score.value = Infinity },
    (s: any) => { s.classification.score.kind = 'calibrated_probability'; s.classification.score.value = 1.2 },
    (s: any) => { s.status = 'failed' },
    (s: any) => { s.explanation.status = 'completed'; s.explanation.text = null },
    (s: any) => { s.sample.sha256 = '<script>' },
  ]) { const copy = structuredClone(source); mutate(copy); assert.equal(isSnapshot(copy), false) }
  assert.equal(isSnapshot(null), false)
})
test('validates APK type, empty files and the exact 100 MiB boundary', () => {
  assert.equal(fileError({ name: 'sample.APK', size: MAX_BYTES }), null)
  assert.ok(fileError({ name: 'sample.apk', size: MAX_BYTES + 1 }))
  assert.ok(fileError({ name: 'sample.apk', size: 0 }))
  assert.ok(fileError({ name: 'AMD_malware_dataset.zip', size: 20 }))
})
test('borderline demo returns the verdict before its explanation and keeps it unchanged', () => {
  const start = createDemo('fixture.apk', 'borderline')
  assert.equal(start.snapshot.status, 'queued')
  assert.equal(advanceDemo(start, 2000).snapshot.status, 'analyzing')
  const pending = advanceDemo(start, 4500)
  const complete = advanceDemo(pending, 8500)
  assert.equal(pending.snapshot.status, 'completed')
  assert.equal(pending.snapshot.explanation.status, 'pending')
  assert.equal(needsPolling(pending.snapshot), true)
  assert.equal(complete.snapshot.explanation.status, 'completed')
  assert.equal(needsPolling(complete.snapshot), false)
  assert.deepEqual(pending.snapshot.classification, complete.snapshot.classification)
  assert.equal(isSnapshot(complete.snapshot), true)
})
test('provider failure preserves the verdict; scan failure never produces a verdict', () => {
  const unavailable = advanceDemo(createDemo('fixture.apk', 'unavailable'), 9000)
  assert.equal(unavailable.snapshot.explanation.status, 'failed')
  assert.ok(unavailable.snapshot.classification)
  const failed = advanceDemo(createDemo('fixture.apk', 'failed'), 9000)
  assert.equal(failed.snapshot.status, 'failed')
  assert.equal(failed.snapshot.classification, null)
  assert.equal(isSnapshot(failed.snapshot), true)
})
test('decision scores are never presented as percentages', () => {
  assert.equal(scoreLabel(fixtures.completed_without_explanation.classification.score), '0.200 decision score')
  assert.equal(scoreLabel(fixtures.calibrated_benign.classification.score), '10.0% malicious probability')
})
test('API submits one authenticated multipart APK and polls its own fixed endpoint', async t => {
  const requests: { url: string; options: RequestInit }[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
    requests.push({ url, options })
    return new Response(JSON.stringify(options.method === 'POST' ? fixtures.queued : fixtures.explanation_pending), { status: options.method === 'POST' ? 202 : 200 })
  })
  const file = new File(['synthetic test content'], 'test.apk')
  const snapshot = await uploadScan(file, 'test-credential', new AbortController().signal)
  assert.equal(requests[0].url, '/api/v1/scans')
  assert.deepEqual(requests[0].options.headers, { Authorization: 'Bearer test-credential' })
  assert.ok(requests[0].options.body instanceof FormData)
  assert.deepEqual([...requests[0].options.body.keys()], ['apk'])
  assert.equal(requests[0].options.cache, 'no-store')
  assert.equal(requests[0].options.redirect, 'error')
  const result = await getScan(snapshot.scan_id, 'test-credential', new AbortController().signal)
  assert.equal(requests[1].url, `/api/v1/scans/${snapshot.scan_id}`)
  assert.equal(result.explanation.status, 'pending')
})
test('API errors hide server internals and reject invalid success payloads', async t => {
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => new Response('private server details', { status: 401 }))
  await assert.rejects(getScan('test', 'token', new AbortController().signal), ApiUnauthorizedError)
  fetchMock.mock.mockImplementation(async () => new Response(JSON.stringify({ status: 'completed' }), { status: 200 }))
  await assert.rejects(getScan('test', 'token', new AbortController().signal), /unsupported scan response/)
})

test('privacy demo advances independently and never creates an ML verdict', () => {
  const start = createPrivacyDemo('privacy.apk')
  assert.equal(start.snapshot.status, 'queued')
  assert.equal(needsPrivacyPolling(start.snapshot), true)
  const analyzing = advancePrivacyDemo(start, 2000)
  assert.equal(analyzing.snapshot.status, 'analyzing')
  const completed = advancePrivacyDemo(analyzing, 5000)
  assert.equal(completed.snapshot.status, 'completed')
  assert.equal(needsPrivacyPolling(completed.snapshot), false)
  assert.equal(completed.snapshot.privacy?.location.requested, true)
  assert.equal(completed.snapshot.privacy?.camera.requested, true)
  assert.equal(completed.snapshot.privacy?.microphone.requested, true)
  assert.equal('classification' in completed.snapshot, false)
  assert.equal(isPrivacySnapshot(completed.snapshot), true)
})

test('privacy API uses its own endpoint and validates the separate response', async t => {
  const privacy = {
    api_version: '1.0.0',
    scan_id: crypto.randomUUID(),
    sample: { sha256: 'c'.repeat(64), size_bytes: 123 },
    created_at: '2026-12-13T20:00:00Z',
    updated_at: '2026-12-13T20:00:00Z',
    status: 'completed',
    privacy: {
      schema: { schema_version: '1.1.0', schema_fingerprint: 'd'.repeat(64) },
      location: { requested: false, permissions: [] },
      camera: { requested: true, permissions: ['android.permission.CAMERA'] },
      microphone: { requested: true, permissions: ['android.permission.RECORD_AUDIO'] },
    },
    error: null,
  }
  const requests: { url: string; options: RequestInit }[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
    requests.push({ url, options })
    return new Response(JSON.stringify(privacy), { status: options.method === 'POST' ? 202 : 200 })
  })
  const file = new File(['synthetic test content'], 'privacy.apk')
  const accepted = await uploadPrivacyScan(file, 'test-credential', new AbortController().signal)
  assert.equal(requests[0].url, '/api/v1/privacy-scans')
  assert.deepEqual([...((requests[0].options.body as FormData).keys())], ['apk'])
  assert.deepEqual(requests[0].options.headers, { Authorization: 'Bearer test-credential' })
  const result = await getPrivacyScan(accepted.scan_id, 'test-credential', new AbortController().signal)
  assert.equal(requests[1].url, `/api/v1/privacy-scans/${accepted.scan_id}`)
  assert.equal(result.privacy?.camera.requested, true)
  assert.equal(isPrivacySnapshot({ ...privacy, privacy: { ...privacy.privacy, camera: { requested: true, permissions: ['android.permission.INTERNET'] } } }), false)
})
