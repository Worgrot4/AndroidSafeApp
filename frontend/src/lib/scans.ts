export type ScanStatus = 'queued' | 'analyzing' | 'completed' | 'failed'
export type Scenario = 'malicious' | 'benign' | 'borderline' | 'unavailable' | 'failed'
export interface Snapshot {
  api_version: string
  scan_id: string
  sample: { sha256: string; size_bytes: number }
  created_at: string
  updated_at: string
  status: ScanStatus
  classification: null | {
    verdict: 'malicious' | 'benign'
    score: { kind: 'decision_score' | 'calibrated_probability'; value: number; positive_label: 'malicious'; threshold: number; threshold_policy_version: string; calibration_version: string | null }
    model: { name: string; version: string; artifact_sha256: string }
    feature_schema: { schema_version: string; schema_fingerprint: string }
  }
  error: { code: string } | null
  explanation: { status: 'not_requested' | 'pending' | 'completed' | 'failed'; text: string | null; error: { code: string } | null }
}
export interface ScanRecord { name: string; mode: 'demo' | 'live'; snapshot: Snapshot; scenario?: Scenario; started?: number }
export type PrivacyStatus = 'queued' | 'analyzing' | 'completed' | 'failed'
export interface PrivacyFinding {
  schema: { schema_version: string; schema_fingerprint: string }
  location: { requested: boolean; permissions: string[] }
  camera: { requested: boolean; permissions: string[] }
  microphone: { requested: boolean; permissions: string[] }
}
export interface PrivacySnapshot {
  api_version: string
  scan_id: string
  sample: { sha256: string; size_bytes: number }
  created_at: string
  updated_at: string
  status: PrivacyStatus
  privacy: PrivacyFinding | null
  error: { code: string } | null
}
export interface PrivacyScanRecord {
  name: string
  mode: 'demo' | 'live'
  snapshot: PrivacySnapshot
  started?: number
}
export const MAX_BYTES = 100 * 1024 * 1024
export function fileError(file: { name: string; size: number }): string | null {
  if (!file.name.toLowerCase().endsWith('.apk')) return 'Choose an Android APK file (.apk). Dataset ZIP files are not accepted here.'
  if (file.size === 0) return 'This file is empty. Choose a valid APK.'
  if (file.size > MAX_BYTES) return 'This APK exceeds the 100 MiB upload limit.'
  return null
}
export const errorMessages: Record<string, string> = {
  model_unavailable: 'The inference model is not available yet. No verdict was produced.',
  parse_failed: 'The static analyzer could not parse this APK. No verdict was produced.',
  runtime_failed: 'Analysis could not finish. No verdict was produced.',
  provider_unavailable: 'The explanation provider is unavailable. The classifier verdict is still available.',
  timeout: 'The explanation timed out. The classifier verdict is still available.',
  unauthorized: 'Your sign-in was rejected or expired. Sign in again to continue.',
  not_found: 'This scan is unavailable, expired, or belongs to another account.',
  rate_limited: 'The API is busy. Wait a moment before trying again.',
}
export function messageFor(code: string) { return errorMessages[code] || `The service reported ${code.replaceAll('_', ' ')}.` }
export function scoreLabel(score: NonNullable<Snapshot['classification']>['score']): string {
  return score.kind === 'calibrated_probability' ? `${(score.value * 100).toFixed(1)}% malicious probability` : `${score.value.toFixed(3)} decision score`
}
export function needsPolling(snapshot: Snapshot) { return snapshot.status === 'queued' || snapshot.status === 'analyzing' || snapshot.explanation.status === 'pending' }
export function needsPrivacyPolling(snapshot: PrivacySnapshot) {
  return snapshot.status === 'queued' || snapshot.status === 'analyzing'
}
const fingerprint = '592292c7a1585eca393b66e46b6c4ebd8a2a5ca9a46722865891e7adff0e396f'
export function createDemo(name: string, scenario: Scenario, size = 2487912): ScanRecord {
  const now = new Date().toISOString()
  return { name, mode: 'demo', scenario, started: Date.now(), snapshot: {
    api_version: '1.0.0', scan_id: crypto.randomUUID(), sample: { sha256: 'a'.repeat(64), size_bytes: size },
    created_at: now, updated_at: now, status: 'queued', classification: null, error: null,
    explanation: { status: 'not_requested', text: null, error: null },
  } }
}
export function advanceDemo(record: ScanRecord, elapsed: number): ScanRecord {
  const s = { ...record.snapshot, updated_at: new Date().toISOString() }
  if (elapsed < 1300) return record
  if (elapsed < 4200) return { ...record, snapshot: { ...s, status: 'analyzing' } }
  if (record.scenario === 'failed') return { ...record, snapshot: { ...s, status: 'failed', error: { code: 'parse_failed' } } }
  s.status = 'completed'
  s.classification = {
    verdict: record.scenario === 'benign' ? 'benign' : 'malicious',
    score: { kind: 'decision_score', value: record.scenario === 'benign' ? -1.32 : record.scenario === 'borderline' || record.scenario === 'unavailable' ? 0.12 : 1.48, positive_label: 'malicious', threshold: 0, threshold_policy_version: '1.0.0', calibration_version: null },
    model: { name: 'rbf_svm', version: '1.0.0', artifact_sha256: 'b'.repeat(64) },
    feature_schema: { schema_version: '1.0.0', schema_fingerprint: fingerprint },
  }
  if (record.scenario === 'borderline' || record.scenario === 'unavailable') {
    s.explanation = elapsed < 8000 ? { status: 'pending', text: null, error: null } : record.scenario === 'unavailable'
      ? { status: 'failed', text: null, error: { code: 'provider_unavailable' } }
      : { status: 'completed', text: 'Illustrative rationale: this synthetic example combines SMS access [f07], background services [f12], and dynamic code loading [f19]. These signals provide context for a borderline classifier score; individual permissions alone do not establish malicious behavior. This text is a demo fixture, not an analysis of an uploaded APK.', error: null }
  }
  return { ...record, snapshot: s }
}
export function initialScans(): ScanRecord[] {
  const entries: [string, Scenario, number][] = [['flashlight_plus.apk', 'malicious', 16000], ['notes_offline.apk', 'benign', 65000], ['system_update.apk', 'borderline', 140000], ['weather_daily.apk', 'benign', 3600000], ['sample_invalid.apk', 'failed', 7200000], ['background_sync.apk', 'unavailable', 10800000]]
  return entries.map(([name, scenario, age], i) => {
    const record = advanceDemo(createDemo(name, scenario, (i + 2) * 1234567), 10000)
    const date = new Date(Date.now() - age).toISOString()
    return { ...record, started: undefined, snapshot: { ...record.snapshot, created_at: date, updated_at: date } }
  })
}

const privacyFingerprint = '0'.repeat(64)
export function createPrivacyDemo(name: string, size = 2487912): PrivacyScanRecord {
  const now = new Date().toISOString()
  return {
    name,
    mode: 'demo',
    started: Date.now(),
    snapshot: {
      api_version: '1.0.0',
      scan_id: crypto.randomUUID(),
      sample: { sha256: 'c'.repeat(64), size_bytes: size },
      created_at: now,
      updated_at: now,
      status: 'queued',
      privacy: null,
      error: null,
    },
  }
}

export function advancePrivacyDemo(record: PrivacyScanRecord, elapsed: number): PrivacyScanRecord {
  const snapshot = { ...record.snapshot, updated_at: new Date().toISOString() }
  if (elapsed < 1300) return record
  if (elapsed < 4200) return { ...record, snapshot: { ...snapshot, status: 'analyzing' } }
  return {
    ...record,
    snapshot: {
      ...snapshot,
      status: 'completed',
      privacy: {
        schema: { schema_version: '1.1.0', schema_fingerprint: privacyFingerprint },
        location: {
          requested: true,
          permissions: [
            'android.permission.ACCESS_FINE_LOCATION',
            'android.permission.ACCESS_COARSE_LOCATION',
          ],
        },
        camera: { requested: true, permissions: ['android.permission.CAMERA'] },
        microphone: { requested: true, permissions: ['android.permission.RECORD_AUDIO'] },
      },
    },
  }
}

export function initialPrivacyScans(): PrivacyScanRecord[] {
  const record = advancePrivacyDemo(createPrivacyDemo('privacy_sample.apk', 4180000), 10000)
  const date = new Date(Date.now() - 180000).toISOString()
  return [{
    ...record,
    started: undefined,
    snapshot: { ...record.snapshot, created_at: date, updated_at: date },
  }]
}
