import { messageFor } from './scans.ts'
import type { PrivacySnapshot, Snapshot } from './scans.ts'
import { getApiToken } from './cognito.ts'

const object = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
export class ApiUnauthorizedError extends Error {
  constructor() {
    super('Your sign-in is no longer accepted. Sign in again to continue.')
    this.name = 'ApiUnauthorizedError'
  }
}
const hash = (v: unknown) => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v)
const version = (v: unknown) => typeof v === 'string' && /^\d+\.\d+\.\d+$/.test(v)
const failure = (v: unknown) => object(v) && typeof v.code === 'string'
async function bearerToken(token: string): Promise<string> {
  try { return await getApiToken(token) }
  catch { throw new ApiUnauthorizedError() }
}
export function isSnapshot(v: unknown): v is Snapshot {
  if (!object(v) || v.api_version !== '1.0.0' || typeof v.scan_id !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v.scan_id)) return false
  if (!object(v.sample) || !hash(v.sample.sha256) || !Number.isSafeInteger(v.sample.size_bytes) || Number(v.sample.size_bytes) <= 0) return false
  if (typeof v.created_at !== 'string' || typeof v.updated_at !== 'string' || !Number.isFinite(Date.parse(v.created_at)) || !Number.isFinite(Date.parse(v.updated_at)) || Date.parse(v.updated_at) < Date.parse(v.created_at)) return false
  if (!['queued', 'analyzing', 'completed', 'failed'].includes(String(v.status))) return false
  const c = v.classification
  if (v.status === 'completed') {
    if (!object(c) || !['benign', 'malicious'].includes(String(c.verdict)) || v.error !== null) return false
    const s = c.score
    if (!object(s) || s.positive_label !== 'malicious' || typeof s.value !== 'number' || !Number.isFinite(s.value) || typeof s.threshold !== 'number' || !Number.isFinite(s.threshold) || !version(s.threshold_policy_version)) return false
    if ((s.value >= s.threshold ? 'malicious' : 'benign') !== c.verdict) return false
    if (s.kind === 'calibrated_probability') {
      if (s.value < 0 || s.value > 1 || s.threshold < 0 || s.threshold > 1 || !version(s.calibration_version)) return false
    } else if (s.kind !== 'decision_score' || s.calibration_version !== null) return false
    if (!object(c.model) || !['random_forest', 'rbf_svm', 'gaussian_nb', 'logistic_regression'].includes(String(c.model.name)) || !version(c.model.version) || !hash(c.model.artifact_sha256)) return false
    if (!object(c.feature_schema) || !version(c.feature_schema.schema_version) || !hash(c.feature_schema.schema_fingerprint)) return false
  } else if (c !== null || (v.status === 'failed' ? !failure(v.error) : v.error !== null)) return false
  const e = v.explanation
  if (!object(e) || !['not_requested', 'pending', 'completed', 'failed'].includes(String(e.status))) return false
  if (v.status !== 'completed' && e.status !== 'not_requested') return false
  if (e.status === 'completed') return typeof e.text === 'string' && e.text.length > 0 && e.text.length <= 8000 && e.error === null
  return e.text === null && (e.status === 'failed' ? failure(e.error) : e.error === null)
}

const isPrivacyFinding = (v: unknown): boolean => {
  if (!object(v) || !object(v.schema) || v.schema.schema_version !== '1.1.0' || !hash(v.schema.schema_fingerprint)) return false
  for (const key of ['location', 'camera', 'microphone']) {
    const finding = v[key]
    if (!object(finding) || typeof finding.requested !== 'boolean' || !Array.isArray(finding.permissions)) return false
    if (!finding.permissions.every(permission => typeof permission === 'string')) return false
    if (new Set(finding.permissions).size !== finding.permissions.length) return false
  }
  const location = v.location as Record<string, unknown>
  const camera = v.camera as Record<string, unknown>
  const microphone = v.microphone as Record<string, unknown>
  const locationPermissions = location.permissions as string[]
  const cameraPermissions = camera.permissions as string[]
  const microphonePermissions = microphone.permissions as string[]
  if (!locationPermissions.every(permission => [
    'android.permission.ACCESS_FINE_LOCATION',
    'android.permission.ACCESS_COARSE_LOCATION',
    'android.permission.ACCESS_BACKGROUND_LOCATION',
  ].includes(permission))) return false
  if (!cameraPermissions.every(permission => permission === 'android.permission.CAMERA')) return false
  if (!microphonePermissions.every(permission => permission === 'android.permission.RECORD_AUDIO')) return false
  return location.requested === (locationPermissions.length > 0)
    && camera.requested === (cameraPermissions.length > 0)
    && microphone.requested === (microphonePermissions.length > 0)
}

export function isPrivacySnapshot(v: unknown): v is PrivacySnapshot {
  if (!object(v) || v.api_version !== '1.0.0' || typeof v.scan_id !== 'string' || !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v.scan_id)) return false
  if (!object(v.sample) || !hash(v.sample.sha256) || !Number.isSafeInteger(v.sample.size_bytes) || Number(v.sample.size_bytes) <= 0) return false
  if (typeof v.created_at !== 'string' || typeof v.updated_at !== 'string' || !Number.isFinite(Date.parse(v.created_at)) || !Number.isFinite(Date.parse(v.updated_at)) || Date.parse(v.updated_at) < Date.parse(v.created_at)) return false
  if (!['queued', 'analyzing', 'completed', 'failed'].includes(String(v.status))) return false
  if (v.status === 'completed') return isPrivacyFinding(v.privacy) && v.error === null
  return v.privacy === null && (v.status === 'failed' ? failure(v.error) : v.error === null)
}

async function request<T>(
  path: string,
  token: string,
  signal: AbortSignal,
  validate: (value: unknown) => value is T,
  file?: File,
): Promise<T> {
  const body = file ? new FormData() : undefined
  if (body && file) body.append('apk', file)
  const freshToken = await bearerToken(token)
  let response: Response
  try {
    response = await fetch(apiUrl(path), { method: file ? 'POST' : 'GET', body, headers: { Authorization: `Bearer ${freshToken}` }, signal, cache: 'no-store', redirect: 'error' })
  } catch (error) {
    if (signal.aborted) throw error
    throw new Error('The API could not be reached. Check that the local backend is running, then retry.')
  }
  if (!response.ok) {
    if (response.status === 401) throw new ApiUnauthorizedError()
    if (response.status === 403) throw new Error('Your account is not authorized for this API action. Contact the AndroidSafe administrator.')
    if (response.status === 404) throw new Error(messageFor('not_found'))
    if (response.status === 429) throw new Error(messageFor('rate_limited'))
    if (response.status === 413) throw new Error('The server rejected the upload size. Choose a smaller APK.')
    if (response.status === 400 || response.status === 422) throw new Error('The API rejected this APK. Check that it is a valid Android package.')
    throw new Error('The API could not complete the request. Try again shortly.')
  }
  const value: unknown = await response.json()
  if (!validate(value)) throw new Error('The API returned an unsupported scan response. Expected contract 1.0.0.')
  if (file && response.status !== 202) throw new Error('The API did not confirm durable scan acceptance.')
  return value
}

type UploadGrant = { scan_id: string; upload: { url: string; method: 'PUT'; key: string; expires_in: number; headers: Record<string, string> } }
const isUploadGrant = (value: unknown): value is UploadGrant => {
  if (!object(value) || typeof value.scan_id !== 'string' || !object(value.upload)) return false
  const u = value.upload
  return u.method === 'PUT' && typeof u.url === 'string' && typeof u.key === 'string' && typeof u.expires_in === 'number' && object(u.headers)
}
async function sha256(file: File): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
  return [...new Uint8Array(digest)].map(value => value.toString(16).padStart(2, '0')).join('')
}
const environment = (import.meta as ImportMeta & { env?: Record<string, string> }).env
const apiBase = environment?.VITE_API_BASE_URL?.replace(/\/+$/, '') ?? ''
const apiUrl = (path: string) => `${apiBase}${path}`
export async function getReadiness(signal: AbortSignal): Promise<boolean> {
  try {
    const response = await fetch(apiUrl('/health/ready'), { signal, cache: 'no-store', redirect: 'error' })
    return response.ok
  } catch { return false }
}
async function presignedUpload(file: File, token: string, signal: AbortSignal): Promise<Snapshot> {
  const digest = await sha256(file)
  const uploadToken = await bearerToken(token)
  let response: Response
  try {
    response = await fetch(apiUrl('/api/v1/scans/upload-url'), {
      method: 'POST', headers: { Authorization: `Bearer ${uploadToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ sha256: digest, size_bytes: file.size }), signal, cache: 'no-store', redirect: 'error',
    })
  } catch (error) {
    if (signal.aborted) throw error
    throw new Error('Could not reach the scan API while requesting an upload URL. Check the API endpoint and browser CORS settings.')
  }
  if (response.status === 401) throw new ApiUnauthorizedError()
  if (response.status === 403) throw new Error('Your account is not authorized to create scans. Contact the AndroidSafe administrator.')
  if (!response.ok) throw new Error('The API could not create an upload URL. Try again shortly.')
  const grant: unknown = await response.json()
  if (!isUploadGrant(grant)) throw new Error('The API returned an unsupported upload response.')
  let put: Response
  try {
    put = await fetch(grant.upload.url, { method: 'PUT', headers: grant.upload.headers, body: file, signal })
  } catch (error) {
    if (signal.aborted) throw error
    throw new Error('The private S3 upload was blocked by the browser. Check artifact-bucket CORS and the presigned URL.')
  }
  if (!put.ok) throw new Error('The private upload could not be completed. Try again shortly.')
  const completionToken = await bearerToken(token)
  let completed: Response
  try {
    completed = await fetch(apiUrl(`/api/v1/scans/${encodeURIComponent(grant.scan_id)}/complete`), {
      method: 'POST', headers: { Authorization: `Bearer ${completionToken}` }, signal, cache: 'no-store', redirect: 'error',
    })
  } catch (error) {
    if (signal.aborted) throw error
    throw new Error('The APK reached private S3, but the API could not confirm it. Retry the scan or check API CORS.')
  }
  if (completed.status === 401) throw new ApiUnauthorizedError()
  if (completed.status === 403) throw new Error('Your account is not authorized to submit scans. Contact the AndroidSafe administrator.')
  if (!completed.ok) throw new Error('The API could not confirm the private upload. Try again shortly.')
  const value: unknown = await completed.json()
  if (!isSnapshot(value) || completed.status !== 202) throw new Error('The API returned an unsupported scan response.')
  return value
}
const uploadMode = environment?.VITE_API_UPLOAD_MODE
export const uploadScan = (file: File, token: string, signal: AbortSignal) => uploadMode === 'presigned' ? presignedUpload(file, token, signal) : request('/api/v1/scans', token, signal, isSnapshot, file)
export const getScan = (id: string, token: string, signal: AbortSignal) => request(`/api/v1/scans/${encodeURIComponent(id)}`, token, signal, isSnapshot)
export const listScans = async (token: string, signal: AbortSignal): Promise<Snapshot[]> => {
  const value = await request<{ scans: Snapshot[] }>('/api/v1/scans', token, signal, (candidate): candidate is { scans: Snapshot[] } =>
    object(candidate) && Array.isArray(candidate.scans) && candidate.scans.every(isSnapshot))
  return value.scans
}
export const uploadPrivacyScan = (file: File, token: string, signal: AbortSignal) => request('/api/v1/privacy-scans', token, signal, isPrivacySnapshot, file)
export const getPrivacyScan = (id: string, token: string, signal: AbortSignal) => request(`/api/v1/privacy-scans/${encodeURIComponent(id)}`, token, signal, isPrivacySnapshot)
