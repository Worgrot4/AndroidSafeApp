import { useCallback, useEffect, useRef, useState } from 'react'
import type { ChangeEvent, DragEvent, FormEvent } from 'react'
import { Icon } from '../components/Icon'
import type { IconName } from '../components/Icon'
import { Modal } from '../components/Modal'
import { ApiUnauthorizedError, getPrivacyScan, getReadiness, getScan, listScans, uploadPrivacyScan, uploadScan } from '../lib/api'
import { cognitoConfigured, confirmSignUp, currentSession, signIn, signOut, signUp } from '../lib/cognito'
import { advanceDemo, advancePrivacyDemo, createDemo, createPrivacyDemo, fileError, initialPrivacyScans, initialScans, messageFor, needsPolling, needsPrivacyPolling, scoreLabel } from '../lib/scans'
import type { PrivacyScanRecord, PrivacySnapshot, ScanRecord, Scenario, Snapshot } from '../lib/scans'
import './styles.css'

type Page = 'Overview' | 'Scan history' | 'Privacy scans'
const navigation: { label: Page; icon: IconName }[] = [{ label: 'Overview', icon: 'grid' }, { label: 'Scan history', icon: 'history' }, { label: 'Privacy scans', icon: 'shield' }]
const models: Record<string, string> = { rbf_svm: 'RBF Support Vector Machine', random_forest: 'Random Forest', gaussian_nb: 'Gaussian Naive Bayes', logistic_regression: 'Logistic Regression' }
const scenarios: { value: Scenario; label: string }[] = [{ value: 'malicious', label: 'Malicious verdict' }, { value: 'benign', label: 'Benign verdict' }, { value: 'borderline', label: 'Borderline · explanation follows' }, { value: 'unavailable', label: 'Explanation provider unavailable' }, { value: 'failed', label: 'Analysis failure' }]
const prettyBytes = (n: number) => `${(n / 1024 / 1024).toFixed(2)} MiB`
const prettyDate = (s: string) => new Date(s).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
const statusOf = (s: Snapshot) => s.classification?.verdict || s.status
const privacyStatusOf = (s: PrivacySnapshot) => s.status
function Badge({ value }: { value: string }) { return <span className={`badge ${value.replaceAll(' ', '-')}`}><span className="badge-dot" />{value.replaceAll('_', ' ')}</span> }
function download(record: ScanRecord) {
  const url = URL.createObjectURL(new Blob([JSON.stringify({ source: record.mode === 'demo' ? 'Synthetic demonstration; not a real APK analysis' : 'Scan API 1.0.0', filename: record.name, ...record.snapshot }, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = `androidsafe-${record.snapshot.scan_id}.json`; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
}
function downloadPrivacy(record: PrivacyScanRecord) {
  const url = URL.createObjectURL(new Blob([JSON.stringify({ source: record.mode === 'demo' ? 'Synthetic demonstration; not a real APK analysis' : 'Privacy API 1.0.0', filename: record.name, ...record.snapshot }, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = `androidsafe-privacy-${record.snapshot.scan_id}.json`; anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function AuthScreen({ onSignIn }: { onSignIn: (token: string, email: string) => void }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [signUpMode, setSignUpMode] = useState(false)
  const [confirmMode, setConfirmMode] = useState(false)
  const passwordChecks = [{ label: '12+ characters', valid: password.length >= 12 }, { label: 'Uppercase letter', valid: /[A-Z]/.test(password) }, { label: 'Lowercase letter', valid: /[a-z]/.test(password) }, { label: 'Number', valid: /[0-9]/.test(password) }, { label: 'Symbol', valid: /[^A-Za-z0-9]/.test(password) }]
  async function submit(event: FormEvent) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      if (confirmMode) { await confirmSignUp(username.trim(), code.trim()); setConfirmMode(false); setSignUpMode(false); setCode(''); setNotice('Email confirmed. Sign in with your new account.'); return }
      if (signUpMode) {
        if (password.length < 12 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) throw new Error('Use at least 12 characters with an uppercase letter, lowercase letter, number, and symbol.')
        await signUp(username.trim(), password); setConfirmMode(true); setNotice('Check your email for a verification code to finish creating your account.'); return
      }
      onSignIn(await signIn(username.trim(), password), username.trim())
    } catch (e) { setError(e instanceof Error ? e.message : signUpMode ? 'Sign-up failed.' : 'Sign-in failed.') } finally { setBusy(false) }
  }
  return <div className="auth-shell"><div className="auth-layout"><section className="auth-pitch"><div className="auth-eyebrow"><Icon name="spark" size={15} /> Android application analysis</div><h1>Know what is inside an APK.</h1><p>AndroidSafe brings static analysis, machine-learning signals, and clear evidence into one focused workspace.</p><div className="auth-features"><span><Icon name="shield" size={17} /> Private analysis</span><span><Icon name="layers" size={17} /> 30-feature inspection</span><span><Icon name="spark" size={17} /> Explainable results</span></div></section><section className="auth-card"><div className="auth-brand"><span className="brand-mark"><Icon name="shield" size={28} /></span><strong>Android<span>Safe</span></strong></div><div className="auth-heading"><h2>{confirmMode ? 'Confirm your email' : signUpMode ? 'Create your account' : 'Welcome back'}</h2><p>{confirmMode ? 'Enter the verification code we sent to your email.' : signUpMode ? 'Create an account to securely analyze Android applications.' : 'Sign in to securely analyze Android applications.'}</p></div><form onSubmit={submit}>{!confirmMode && <><label className="field">Email<input required type="email" value={username} autoComplete="email" onChange={e => setUsername(e.target.value)} /></label><label className="field">Password<div className="password-field"><input required type={showPassword ? 'text' : 'password'} value={password} autoComplete={signUpMode ? 'new-password' : 'current-password'} onChange={e => setPassword(e.target.value)} /><button type="button" className="password-toggle" onClick={() => setShowPassword(value => !value)}>{showPassword ? 'Hide' : 'Show'}</button></div>{signUpMode && <div className="password-requirements" aria-label="Password requirements">{passwordChecks.map(check => <span className={check.valid ? 'met' : 'unmet'} key={check.label}><i aria-hidden="true">{check.valid ? '✓' : '○'}</i>{check.label}</span>)}</div>}</label></>}{confirmMode && <label className="field">Verification code<input required inputMode="numeric" value={code} onChange={e => setCode(e.target.value)} /></label>}{error && <p className="error-box" role="alert">{error}</p>}{notice && <p className="auth-notice" role="status">{notice}</p>}<button className="button primary auth-submit" disabled={busy}>{busy ? 'Please wait…' : confirmMode ? 'Confirm email' : signUpMode ? 'Create account' : 'Sign in'}</button></form>{!confirmMode && <button className="auth-switch" type="button" onClick={() => { setSignUpMode(value => !value); setError(''); setNotice('') }}>{signUpMode ? 'Already have an account? Sign in' : 'Need an account? Sign up'}</button>}{confirmMode && <button className="auth-switch" type="button" onClick={() => { setConfirmMode(false); setError(''); setNotice('') }}>Back to sign in</button>}<p className="auth-note">Credentials remain in your browser session.</p></section></div></div>
}

export function App() {
  const [page, setPage] = useState<Page>('Overview')
  const [mode, setMode] = useState<'demo' | 'live'>('demo')
  const [demoRecords, setDemoRecords] = useState(initialScans)
  const [liveRecords, setLiveRecords] = useState<ScanRecord[]>([])
  const [demoPrivacyRecords, setDemoPrivacyRecords] = useState(initialPrivacyScans)
  const [livePrivacyRecords, setLivePrivacyRecords] = useState<PrivacyScanRecord[]>([])
  const [token, setToken] = useState('')
  const [authLabel, setAuthLabel] = useState('')
  const [authRequired, setAuthRequired] = useState(cognitoConfigured)
  const [settings, setSettings] = useState(false)
  const [upload, setUpload] = useState(false)
  const [privacyUpload, setPrivacyUpload] = useState(false)
  const [compareOpen, setCompareOpen] = useState(false)
  const [apiReady, setApiReady] = useState(false)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [selectedPrivacyId, setSelectedPrivacyId] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('all')
  const [pollError, setPollError] = useState('')
  const [retry, setRetry] = useState(0)
  const records = mode === 'demo' ? demoRecords : liveRecords
  const privacyRecords = mode === 'demo' ? demoPrivacyRecords : livePrivacyRecords
  const selected = records.find(r => r.snapshot.scan_id === selectedId)
  const selectedPrivacy = privacyRecords.find(r => r.snapshot.scan_id === selectedPrivacyId)
  const pendingIds = liveRecords.filter(r => needsPolling(r.snapshot)).map(r => r.snapshot.scan_id).join(',')
  const pendingPrivacyIds = livePrivacyRecords.filter(r => needsPrivacyPolling(r.snapshot)).map(r => r.snapshot.scan_id).join(',')
  const expireSession = useCallback(() => {
    signOut()
    setToken('')
    setAuthLabel('')
    setLiveRecords([])
    setLivePrivacyRecords([])
    setUpload(false)
    setPrivacyUpload(false)
    setSelectedId(null)
    setSelectedPrivacyId(null)
    setPollError('')
    setAuthRequired(true)
  }, [])
  useEffect(() => {
    if (mode !== 'live' || !token) return
    const controller = new AbortController()
    void listScans(token, AbortSignal.any([controller.signal, AbortSignal.timeout(20000)])).then(snapshots => {
      if (!controller.signal.aborted) setLiveRecords(snapshots.map(snapshot => ({ name: snapshot.sample.sha256.slice(0, 12), mode: 'live', snapshot })))
    }).catch(error => { if (!controller.signal.aborted && error instanceof ApiUnauthorizedError) expireSession() })
    return () => controller.abort()
  }, [mode, token, retry, expireSession])
  useEffect(() => {
    if (mode !== 'demo' || !demoRecords.some(r => r.started && needsPolling(r.snapshot))) return
    const timer = setInterval(() => setDemoRecords(current => current.map(record => record.started && needsPolling(record.snapshot) ? advanceDemo(record, Date.now() - record.started) : record)), 500)
    return () => clearInterval(timer)
  }, [mode, demoRecords])
  useEffect(() => {
    if (mode !== 'demo' || !demoPrivacyRecords.some(r => r.started && needsPrivacyPolling(r.snapshot))) return
    const timer = setInterval(() => setDemoPrivacyRecords(current => current.map(record => record.started && needsPrivacyPolling(record.snapshot) ? advancePrivacyDemo(record, Date.now() - record.started) : record)), 500)
    return () => clearInterval(timer)
  }, [mode, demoPrivacyRecords])
  useEffect(() => {
    if (mode !== 'live' || !token || !pendingIds) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    let failures = 0
    const poll = async () => {
      try {
        for (const id of pendingIds.split(',')) {
          const snapshot = await getScan(id, token, AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]))
          if (snapshot.scan_id !== id) throw new Error('The API returned a different scan ID. Polling stopped.')
          if (controller.signal.aborted) return
          setLiveRecords(current => current.map(r => r.snapshot.scan_id === id ? { ...r, snapshot } : r))
        }
        failures = 0; setPollError('')
      } catch (error) {
        if (controller.signal.aborted) return
        if (error instanceof ApiUnauthorizedError) { expireSession(); return }
        failures++
        setPollError(error instanceof Error ? error.message : 'Could not refresh scan status.')
      }
      if (!controller.signal.aborted) timer = setTimeout(poll, Math.min(30000, 2500 * 2 ** Math.max(0, failures - 1)))
    }
    void poll()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [mode, token, pendingIds, retry, expireSession])
  useEffect(() => {
    if (mode !== 'live' || !token || !pendingPrivacyIds) return
    const controller = new AbortController()
    let timer: ReturnType<typeof setTimeout>
    let failures = 0
    const poll = async () => {
      try {
        for (const id of pendingPrivacyIds.split(',')) {
          const snapshot = await getPrivacyScan(id, token, AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]))
          if (snapshot.scan_id !== id) throw new Error('The API returned a different privacy scan ID. Polling stopped.')
          if (controller.signal.aborted) return
          setLivePrivacyRecords(current => current.map(r => r.snapshot.scan_id === id ? { ...r, snapshot } : r))
        }
        failures = 0; setPollError('')
      } catch (error) {
        if (controller.signal.aborted) return
        if (error instanceof ApiUnauthorizedError) { expireSession(); return }
        failures++
        setPollError(error instanceof Error ? error.message : 'Could not refresh privacy scan status.')
      }
      if (!controller.signal.aborted) timer = setTimeout(poll, Math.min(30000, 2500 * 2 ** Math.max(0, failures - 1)))
    }
    void poll()
    return () => { controller.abort(); clearTimeout(timer) }
  }, [mode, token, pendingPrivacyIds, retry, expireSession])

  function changeMode(next: 'demo' | 'live') { setMode(next); setSelectedId(null); setSelectedPrivacyId(null); setPollError(''); setQuery(''); setFilter('all') }
  function addDemo(name: string, scenario: Scenario, size?: number) { const record = createDemo(name, scenario, size); setDemoRecords(current => [record, ...current]); setSelectedId(record.snapshot.scan_id); setUpload(false) }
  function addPrivacyDemo(name: string, size?: number) { const record = createPrivacyDemo(name, size); setDemoPrivacyRecords(current => [record, ...current]); setSelectedPrivacyId(record.snapshot.scan_id); setPrivacyUpload(false) }
  const visible = records.filter(r => (filter === 'all' || statusOf(r.snapshot) === filter) && `${r.name} ${r.snapshot.sample.sha256} ${r.snapshot.scan_id}`.toLowerCase().includes(query.toLowerCase()))
  const counts = { all: records.length, malicious: records.filter(r => r.snapshot.classification?.verdict === 'malicious').length, benign: records.filter(r => r.snapshot.classification?.verdict === 'benign').length, active: records.filter(r => r.snapshot.status === 'analyzing' || r.snapshot.status === 'queued').length }
  useEffect(() => { void currentSession().then(sessionToken => { if (sessionToken) { setToken(sessionToken); setAuthLabel('Cognito session') } }) }, [])
  useEffect(() => { if (mode !== 'live' || !token) return undefined; const controller = new AbortController(); void getReadiness(controller.signal).then(setApiReady); return () => controller.abort() }, [mode, token, retry])

  if (authRequired) return <AuthScreen onSignIn={(sessionToken, email) => { setToken(sessionToken); setAuthLabel(email); setMode('live'); setAuthRequired(false) }} />

  return <div className="app-shell">
    <a href="#main" className="skip-link">Skip to content</a>
    <aside className="sidebar">
      <a className="brand" href="#overview" onClick={() => setPage('Overview')}><span className="brand-mark"><Icon name="shield" size={25} /></span>Android<span>Safe</span></a>
      <nav aria-label="Main navigation">{navigation.map(item => <button key={item.label} className={`nav-item ${page === item.label ? 'active' : ''}`} aria-current={page === item.label ? 'page' : undefined} onClick={() => { setPage(item.label); setQuery(''); setFilter('all'); setSelectedId(null); setSelectedPrivacyId(null) }}><Icon name={item.icon} />{item.label}{item.label === 'Scan history' && <span className="nav-count">{counts.all}</span>}{item.label === 'Privacy scans' && <span className="nav-count">{privacyRecords.length}</span>}</button>)}</nav>
      <div className="sidebar-bottom">
        <button className="nav-item" onClick={() => setSettings(true)}><Icon name="settings" />Settings</button>
      </div>
    </aside>
    <div className="main-shell">
      <header className="topbar"><span className="topbar-title">{page}</span><div className="top-actions">{mode === 'demo' ? <><span className="sample-label">Sample data</span>{token && <button className="button secondary" onClick={() => changeMode('live')}>Return to live</button>}</> : token && <button className="button secondary" onClick={() => changeMode('demo')}><Icon name="spark" size={16} />Sample data</button>}{token ? <><span className="sample-label">{authLabel || 'Signed in'}</span><button className="button secondary" onClick={() => { signOut(); setToken(''); setAuthLabel(''); setAuthRequired(true) }}>Sign out</button></> : <><button className="button secondary" onClick={() => setSettings(true)}>Sign in</button><button className="button secondary" onClick={() => setSettings(true)}><Icon name="settings" size={16} />Connect API</button></>}</div></header>
      <main id="main">
        {page === 'Overview' && mode === 'live' && records.length === 0 && <section className="workspace-empty"><div className="workspace-empty-icon"><Icon name="shield" size={28} /></div><div><span className="section-label">PRIVATE WORKSPACE</span><h2>Start your first analysis</h2><p>Upload an APK to receive a classifier verdict, evidence summary, and separate privacy assessment.</p><div className="workspace-empty-actions"><button className="button primary" onClick={() => setUpload(true)}>Analyze an APK</button><button className="button secondary" onClick={() => { setPage('Privacy scans'); setPrivacyUpload(true) }}>Inspect manifest permissions</button></div></div></section>}
        {records.length > 1 && <div className="workspace-tools"><button className="button secondary" onClick={() => setCompareOpen(true)}><Icon name="layers" size={16} />Compare recent scans</button></div>}
        {mode === 'live' && token && <section className="ops-strip" aria-label="Workspace status"><span><i className={apiReady ? 'status-online' : 'status-busy'} />{apiReady ? 'API ready' : 'API unavailable'}</span><span><i className="status-online" />Private history enabled</span><span><i className={counts.active > 0 ? 'status-busy' : 'status-online'} />{counts.active > 0 ? 'Worker processing a scan' : 'Worker ready for scans'}</span></section>}
        <p className="info-box" role="note">Academic research tool. A benign verdict does not guarantee safety.</p>
        <p className="fine-print" role="status">
          {mode === 'demo' ? 'Sample mode — synthetic results' : pollError
            ? 'API status refresh failed — retry below'
            : token && liveRecords.length ? 'API connected · scan accepted this session'
            : token ? 'API credential configured — connection verified when a request succeeds'
              : 'API credential required — choose New scan to connect'}
        </p>
        <div className="page-heading"><h1>{page === 'Overview' ? 'Scans' : page}</h1><button className="button primary" onClick={() => page === 'Privacy scans' ? setPrivacyUpload(true) : setUpload(true)}><Icon name="plus" size={18} />{page === 'Privacy scans' ? 'New privacy scan' : 'New scan'}</button></div>
        {pollError && <div className="error-box" role="alert">{pollError}<button className="text-button" onClick={() => { setPollError(''); setRetry(n => n + 1) }}>Retry status refresh</button></div>}
        {page === 'Overview' && <>
          <section className="stats-grid" aria-label="Scan summary">{([{ label: 'Total scans', count: counts.all, icon: 'layers', color: 'blue' }, { label: 'Flagged malicious', count: counts.malicious, icon: 'shield', color: 'red' }, { label: 'Classified benign', count: counts.benign, icon: 'check', color: 'green' }, { label: 'In progress', count: counts.active, icon: 'clock', color: 'blue' }] satisfies { label: string; count: number; icon: IconName; color: string }[]).map(stat => <article className="stat-card" key={stat.label}><div className="stat-top"><span>{stat.label}</span><span className={`stat-icon ${stat.color}`}><Icon name={stat.icon} size={18} /></span></div><strong>{String(stat.count).padStart(2, '0')}</strong></article>)}</section>
          <section className="upload-bar"><span className="upload-bar-icon"><Icon name="upload" size={23} /></span><div><h2>Upload APK</h2><p>.apk files · 100 MiB maximum</p></div><button className="button secondary" onClick={() => setUpload(true)}>Choose file<Icon name="arrow" size={16} /></button></section>
        </>}
        {page === 'Privacy scans' && <PrivacyPage records={privacyRecords} query={query} setQuery={setQuery} onNew={() => setPrivacyUpload(true)} onOpen={setSelectedPrivacyId} />}
        {(page === 'Overview' || page === 'Scan history') && <section className="panel history-panel"><div className="panel-heading"><div><h2>{page === 'Overview' ? 'Recent scans' : 'All scans'} <span className="count-pill">{records.length}</span></h2></div>{page === 'Overview' && <button className="text-button" onClick={() => setPage('Scan history')}>View all scans<Icon name="arrow" size={15} /></button>}</div><div className="table-toolbar"><div className="filter-tabs" aria-label="Filter scans">{['all', 'malicious', 'benign', 'failed'].map(value => <button key={value} className={filter === value ? 'selected' : ''} aria-pressed={filter === value} onClick={() => setFilter(value)}>{value === 'all' ? 'All scans' : value[0].toUpperCase() + value.slice(1)}</button>)}</div><label className="search"><Icon name="search" size={17} /><input aria-label="Search scans" placeholder="Search name, hash, or scan ID…" value={query} onChange={event => setQuery(event.target.value)} /></label></div><div className="table-scroll"><table><thead><tr><th>APPLICATION</th><th>VERDICT / STATUS</th><th>MODEL</th><th>EXPLANATION</th><th>SCANNED</th><th><span className="sr-only">Open result</span></th></tr></thead><tbody>{visible.slice(0, page === 'Overview' ? 5 : undefined).map(record => <tr key={record.snapshot.scan_id}><td><button className="app-cell" onClick={() => setSelectedId(record.snapshot.scan_id)}><span className="file-icon"><Icon name="file" size={20} /></span><span><strong>{record.name}</strong><small>{prettyBytes(record.snapshot.sample.size_bytes)}<span>·</span>{record.mode === 'demo' ? 'Synthetic sample' : record.snapshot.sample.sha256.slice(0, 12)}</small></span></button></td><td><Badge value={statusOf(record.snapshot)} /></td><td><span className="model-cell">{record.snapshot.classification ? record.snapshot.classification.model.name === 'rbf_svm' ? 'RBF SVM' : models[record.snapshot.classification.model.name] : '—'}</span>{record.snapshot.classification && <small className="model-version">{record.mode === 'demo' ? 'Sample' : `v${record.snapshot.classification.model.version}`}</small>}</td><td><span className={`explanation-state ${record.snapshot.explanation.status}`}><Icon name={record.snapshot.explanation.status === 'completed' ? 'spark' : record.snapshot.explanation.status === 'failed' ? 'alert' : 'clock'} size={14} />{record.snapshot.explanation.status === 'not_requested' ? 'Not requested' : record.snapshot.explanation.status === 'failed' ? 'Unavailable' : record.snapshot.explanation.status === 'completed' ? 'Available' : 'Pending'}</span></td><td className="date-cell">{prettyDate(record.snapshot.created_at)}</td><td><button className="icon-button" aria-label={`View ${record.name}`} onClick={() => setSelectedId(record.snapshot.scan_id)}><Icon name="chevron" size={17} /></button></td></tr>)}</tbody></table></div>{visible.length === 0 && <div className="empty-state"><Icon name={records.length ? 'search' : 'file'} size={28} /><h3>{records.length ? 'No matching scans' : 'No scans yet'}</h3><p>{records.length ? 'Try another search or reset the filters.' : 'Upload an APK to start a scan.'}</p><button className="button secondary" onClick={() => records.length ? (setQuery(''), setFilter('all')) : setUpload(true)}>{records.length ? 'Reset filters' : 'New scan'}</button></div>}<div className="table-footer"><span>Showing {Math.min(visible.length, page === 'Overview' ? 5 : visible.length)} of {visible.length} scans</span><span>{mode === 'demo' ? 'Sample data' : 'Current session'}</span></div></section>}

      </main>
    </div>
    {(settings || ((upload || privacyUpload) && mode === 'live' && !token)) && <ConnectionSettings
      mode={mode}
      onClose={() => { setSettings(false); setUpload(false); setPrivacyUpload(false) }}
      onSave={(next, credential, label) => {
        if (credential !== token) { setLiveRecords([]); setLivePrivacyRecords([]) }
        setToken(credential)
        setAuthLabel(label)
        changeMode(next)
        setSettings(false)
      }}
    />}
    {upload && (mode === 'demo' || token) && <UploadDialog mode={mode} token={token} onAuthExpired={expireSession} onClose={() => setUpload(false)} onDemo={addDemo} onLive={record => { setLiveRecords(current => [record, ...current]); setSelectedId(record.snapshot.scan_id); setUpload(false) }} />}
    {privacyUpload && (mode === 'demo' || token) && <PrivacyUploadDialog mode={mode} token={token} onAuthExpired={expireSession} onClose={() => setPrivacyUpload(false)} onDemo={addPrivacyDemo} onLive={record => { setLivePrivacyRecords(current => [record, ...current]); setSelectedPrivacyId(record.snapshot.scan_id); setPrivacyUpload(false) }} />}
    {selected && <ResultDialogV2 record={selected} onClose={() => setSelectedId(null)} onPrivacy={() => { setSelectedId(null); setPage('Privacy scans'); setPrivacyUpload(true) }} onRetry={() => { setSelectedId(null); setUpload(true) }} />}
    {selectedPrivacy && <PrivacyResultDialog record={selectedPrivacy} onClose={() => setSelectedPrivacyId(null)} />}
    {compareOpen && <CompareDialog records={records.slice(0, 2)} onClose={() => setCompareOpen(false)} />}
  </div>
}

function CompareDialog({ records, onClose }: { records: ScanRecord[]; onClose: () => void }) {
  const row = (label: string, value: (record: ScanRecord) => string) => <div className="compare-row"><span>{label}</span>{records.map(record => <strong key={record.snapshot.scan_id}>{value(record)}</strong>)}</div>
  return <Modal title="Compare scans" onClose={onClose} wide><p className="modal-intro">A side-by-side view of your two most recent analyses.</p><div className="compare-grid"><div className="compare-head"><span /><strong>{records[0]?.name}</strong><strong>{records[1]?.name}</strong></div>{row('Verdict', record => record.snapshot.classification?.verdict ? record.snapshot.classification.verdict[0].toUpperCase() + record.snapshot.classification.verdict.slice(1) : record.snapshot.status)}{row('Score', record => record.snapshot.classification ? scoreLabel(record.snapshot.classification.score) : 'Not available')}{row('Model', record => record.snapshot.classification ? `${models[record.snapshot.classification.model.name]} v${record.snapshot.classification.model.version}` : 'Not available')}{row('Explanation', record => record.snapshot.explanation.status.replace('_', ' '))}{row('SHA-256', record => record.snapshot.sample.sha256.slice(0, 16) + '…')}{row('Scanned', record => prettyDate(record.snapshot.created_at))}</div><div className="modal-actions"><button className="button primary" onClick={onClose}>Done</button></div></Modal>
}

function PrivacyPage({ records, query, setQuery, onNew, onOpen }: { records: PrivacyScanRecord[]; query: string; setQuery: (value: string) => void; onNew: () => void; onOpen: (id: string) => void }) {
  const visible = records.filter(record => `${record.name} ${record.snapshot.sample.sha256} ${record.snapshot.scan_id}`.toLowerCase().includes(query.toLowerCase()))
  const requested = records.filter(record => record.snapshot.privacy && [record.snapshot.privacy.location, record.snapshot.privacy.camera, record.snapshot.privacy.microphone].some(finding => finding.requested)).length
  return <>
    <section className="privacy-intro"><span className="privacy-intro-icon"><Icon name="shield" size={28} /></span><div><h2>Manifest privacy scan</h2><p>Inspect an APK for requested location, camera and microphone permissions. This scan does not use malware models or feature vectors.</p></div></section>
    <section className="stats-grid privacy-stats" aria-label="Privacy scan summary">{([{ label: 'Privacy scans', count: records.length, icon: 'layers', color: 'blue' }, { label: 'Sensitive access requested', count: requested, icon: 'shield', color: 'red' }, { label: 'In progress', count: records.filter(record => record.snapshot.status === 'queued' || record.snapshot.status === 'analyzing').length, icon: 'clock', color: 'blue' }] satisfies { label: string; count: number; icon: IconName; color: string }[]).map(stat => <article className="stat-card" key={stat.label}><div className="stat-top"><span>{stat.label}</span><span className={`stat-icon ${stat.color}`}><Icon name={stat.icon} size={18} /></span></div><strong>{String(stat.count).padStart(2, '0')}</strong></article>)}</section>
    <section className="panel history-panel"><div className="panel-heading"><div><h2>Privacy results <span className="count-pill">{records.length}</span></h2></div></div><div className="table-toolbar"><label className="search"><Icon name="search" size={17} /><input aria-label="Search privacy scans" placeholder="Search name, hash, or scan ID…" value={query} onChange={event => setQuery(event.target.value)} /></label></div><div className="table-scroll"><table><thead><tr><th>APPLICATION</th><th>STATUS</th><th>LOCATION</th><th>CAMERA</th><th>MICROPHONE</th><th>SCANNED</th><th><span className="sr-only">Open privacy result</span></th></tr></thead><tbody>{visible.map(record => {
      const privacy = record.snapshot.privacy
      return <tr key={record.snapshot.scan_id}><td><button className="app-cell" onClick={() => onOpen(record.snapshot.scan_id)}><span className="file-icon"><Icon name="file" size={20} /></span><span><strong>{record.name}</strong><small>{prettyBytes(record.snapshot.sample.size_bytes)}<span>·</span>{record.mode === 'demo' ? 'Synthetic sample' : record.snapshot.sample.sha256.slice(0, 12)}</small></span></button></td><td><Badge value={privacyStatusOf(record.snapshot)} /></td><td>{privacy ? <Badge value={privacy.location.requested ? 'requested' : 'not requested'} /> : '—'}</td><td>{privacy ? <Badge value={privacy.camera.requested ? 'requested' : 'not requested'} /> : '—'}</td><td>{privacy ? <Badge value={privacy.microphone.requested ? 'requested' : 'not requested'} /> : '—'}</td><td className="date-cell">{prettyDate(record.snapshot.created_at)}</td><td><button className="icon-button" aria-label={`View privacy result for ${record.name}`} onClick={() => onOpen(record.snapshot.scan_id)}><Icon name="chevron" size={17} /></button></td></tr>
    })}</tbody></table></div>{visible.length === 0 && <div className="empty-state"><Icon name={records.length ? 'search' : 'shield'} size={28} /><h3>{records.length ? 'No matching privacy scans' : 'No privacy scans yet'}</h3><p>{records.length ? 'Try another search.' : 'Upload an APK to inspect requested permissions.'}</p><button className="button secondary" onClick={() => records.length ? setQuery('') : onNew()}>{records.length ? 'Reset search' : 'New privacy scan'}</button></div>}<div className="table-footer"><span>Showing {visible.length} of {records.length} privacy scans</span><span>{records[0]?.mode === 'demo' ? 'Sample data' : 'Current session'}</span></div></section>
  </>
}

function PrivacyUploadDialog({ mode, token, onAuthExpired, onClose, onDemo, onLive }: { mode: 'demo' | 'live'; token: string; onAuthExpired: () => void; onClose: () => void; onDemo: (name: string, size?: number) => void; onLive: (record: PrivacyScanRecord) => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dragging, setDragging] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const controller = useRef<AbortController | null>(null)
  useEffect(() => () => controller.current?.abort(), [])
  function choose(files: FileList | null) { if (!files?.length) return; if (files.length !== 1) { setError('Choose one APK at a time.'); return } const next = files[0]; const problem = fileError(next); setError(problem || ''); setFile(problem ? null : next) }
  async function submit() {
    if (mode === 'demo') { onDemo(file?.name || 'privacy_sample.apk', file?.size); return }
    if (!file || !token.trim()) { setError('Choose an APK and add your bearer token in Connection settings.'); return }
    setBusy(true); setError(''); controller.current = new AbortController()
    try { const snapshot = await uploadPrivacyScan(file, token.trim(), AbortSignal.any([controller.current.signal, AbortSignal.timeout(120000)])); onLive({ name: file.name, mode: 'live', snapshot }) }
    catch (e) { if (!controller.current.signal.aborted) { if (e instanceof ApiUnauthorizedError) onAuthExpired(); else setError(e instanceof Error ? e.message : 'Privacy upload failed. Try again.') } }
    finally { setBusy(false) }
  }
  return <Modal title="Privacy feature scan" onClose={onClose}><p className="modal-intro">{mode === 'demo' ? 'Sample mode. No file contents are uploaded or analyzed.' : 'Inspect one APK for requested location, camera and microphone permissions.'}</p><div className={`dropzone ${dragging ? 'dragging' : ''}`} onDragOver={(e: DragEvent) => { e.preventDefault(); setDragging(true) }} onDragLeave={() => setDragging(false)} onDrop={e => { e.preventDefault(); setDragging(false); if (!busy) choose(e.dataTransfer.files) }}><span className="upload-symbol"><Icon name={file ? 'file' : 'shield'} size={28} /></span><h3>{file ? file.name : 'Drop your APK here'}</h3><p>{file ? prettyBytes(file.size) : 'One .apk file, up to 100 MiB'}</p><button disabled={busy} className="button secondary" onClick={() => input.current?.click()}>{file ? 'Choose another file' : 'Browse files'}</button><input ref={input} type="file" accept=".apk" hidden onChange={(e: ChangeEvent<HTMLInputElement>) => { choose(e.target.files); e.target.value = '' }} /></div>{error && <p className="error-box" role="alert">{error}</p>}<div className="modal-actions"><button className="button secondary" onClick={onClose}>{busy ? 'Close & stop upload' : 'Cancel'}</button><button className="button primary" disabled={busy || (mode === 'live' && (!file || !token.trim()))} onClick={() => void submit()}><Icon name={busy ? 'clock' : 'shield'} size={17} />{busy ? 'Uploading…' : mode === 'demo' ? 'Run sample privacy scan' : 'Upload & inspect'}</button></div><p className="fine-print">This scan checks manifest declarations only. It does not establish runtime grants or actual sensor use.</p></Modal>
}

function UploadDialog({ mode, token, onAuthExpired, onClose, onDemo, onLive }: { mode: 'demo' | 'live'; token: string; onAuthExpired: () => void; onClose: () => void; onDemo: (name: string, scenario: Scenario, size?: number) => void; onLive: (record: ScanRecord) => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [scenario, setScenario] = useState<Scenario>('borderline')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dragging, setDragging] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const controller = useRef<AbortController | null>(null)
  useEffect(() => () => controller.current?.abort(), [])
  function choose(files: FileList | null) { if (!files?.length) return; if (files.length !== 1) { setError('Choose one APK at a time.'); return } const next = files[0]; const problem = fileError(next); setError(problem || ''); setFile(problem ? null : next) }
  async function submit() {
    if (mode === 'demo') { onDemo(file?.name || 'example_borderline.apk', scenario, file?.size); return }
    if (!file || !token.trim()) { setError('Choose an APK and add your bearer token in Connection settings.'); return }
    setBusy(true); setError(''); controller.current = new AbortController()
    try { const snapshot = await uploadScan(file, token.trim(), AbortSignal.any([controller.current.signal, AbortSignal.timeout(120000)])); onLive({ name: file.name, mode: 'live', snapshot }) }
    catch (e) { if (!controller.current.signal.aborted) { if (e instanceof ApiUnauthorizedError) onAuthExpired(); else setError(e instanceof Error ? e.message : 'Upload failed. Try again.') } }
    finally { setBusy(false) }
  }
  return <Modal title="Analyze an APK" onClose={onClose}><p className="modal-intro">{mode === 'demo' ? 'Sample mode. No file contents are uploaded or analyzed.' : 'Select an APK to scan.'}</p><div className={`dropzone ${dragging ? 'dragging' : ''}`} onDragOver={(e: DragEvent) => { e.preventDefault(); setDragging(true) }} onDragLeave={() => setDragging(false)} onDrop={e => { e.preventDefault(); setDragging(false); if (!busy) choose(e.dataTransfer.files) }}><span className="upload-symbol"><Icon name={file ? 'file' : 'upload'} size={28} /></span><h3>{file ? file.name : 'Drop your APK here'}</h3><p>{file ? prettyBytes(file.size) : 'One .apk file, up to 100 MiB'}</p><button disabled={busy} className="button secondary" onClick={() => input.current?.click()}>{file ? 'Choose another file' : 'Browse files'}</button><input ref={input} type="file" accept=".apk" hidden onChange={(e: ChangeEvent<HTMLInputElement>) => { choose(e.target.files); e.target.value = '' }} /></div>{mode === 'demo' && <label className="field">Sample result<select value={scenario} onChange={e => setScenario(e.target.value as Scenario)}>{scenarios.map(s => <option value={s.value} key={s.value}>{s.label}</option>)}</select><small>A file is optional in sample mode.</small></label>}{error && <p className="error-box" role="alert">{error}</p>}<div className="modal-actions"><button className="button secondary" onClick={onClose}>{busy ? 'Close & stop upload' : 'Cancel'}</button><button className="button primary" disabled={busy || (mode === 'live' && (!file || !token.trim()))} onClick={() => void submit()}><Icon name={busy ? 'clock' : 'shield'} size={17} />{busy ? 'Uploading…' : mode === 'demo' ? 'Run sample scan' : 'Upload & scan'}</button></div><p className="fine-print">Closing during upload stops the browser request. A scan already accepted by the server may continue.</p></Modal>
}
function ConnectionSettings({ mode, onClose, onSave }: { mode: 'demo' | 'live'; onClose: () => void; onSave: (mode: 'demo' | 'live', token: string, label: string) => void }) {
  const [username, setUsername] = useState(''); const [password, setPassword] = useState(''); const [error, setError] = useState(''); const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent) { event.preventDefault(); setBusy(true); setError(''); try { onSave('live', await signIn(username.trim(), password), username.trim()) } catch (e) { setError(e instanceof Error ? e.message : 'Sign-in failed.') } finally { setBusy(false) } }
  return <Modal title="Account" onClose={onClose}><div className="account-status"><span className={`account-status-dot ${mode === 'live' ? 'connected' : ''}`} /><div><strong>{mode === 'live' ? 'Connected to AndroidSafe' : 'Ready to connect'}</strong><p>{mode === 'live' ? 'Your account can submit and review private APK scans.' : 'Sign in to submit and review private APK scans.'}</p></div></div><form onSubmit={submit}><label className="field">Username<input required value={username} autoComplete="username" onChange={e => setUsername(e.target.value)} /></label><label className="field">Password<input required type="password" value={password} autoComplete="current-password" onChange={e => setPassword(e.target.value)} /></label>{error && <p className="error-box" role="alert">{error}</p>}<div className="modal-actions"><button type="button" className="button secondary" onClick={onClose}>Close</button><button type="submit" className="button primary" disabled={busy || !username.trim() || !password}>{busy ? 'Signing in…' : 'Sign in'}</button></div></form></Modal>
}
function PrivacyResultDialog({ record, onClose }: { record: PrivacyScanRecord; onClose: () => void }) {
  const s = record.snapshot
  const privacy = s.privacy
  const finding = (title: string, value: { requested: boolean; permissions: string[] }, description: string) => <article className={`privacy-finding ${value.requested ? 'requested' : ''}`}><div><span className="section-label">{title}</span><h3>{value.requested ? 'Permission requested' : 'No request detected'}</h3><p>{description}</p></div><Badge value={value.requested ? 'requested' : 'not requested'} /></article>
  return <Modal title="Privacy scan details" onClose={onClose} wide><div className="result-title"><span className="file-icon"><Icon name="shield" size={24} /></span><div><h3>{record.name}</h3><p>{prettyBytes(s.sample.size_bytes)} · {prettyDate(s.created_at)}</p></div><Badge value={privacyStatusOf(s)} /></div>{record.mode === 'demo' && <div className="info-box demo-info"><Icon name="spark" size={18} /><span>Sample result. No APK analysis was performed.</span></div>}
    {(s.status === 'queued' || s.status === 'analyzing') && <section className="result-block" aria-live="polite"><div className="section-label">PRIVACY SCAN PROGRESS</div><h3>{s.status === 'queued' ? 'Your privacy scan is queued' : 'Inspecting the manifest…'}</h3><p>{record.mode === 'demo' ? 'Simulating a manifest-only privacy scan.' : 'Waiting for the privacy worker to return the next scan state.'}</p><div className="progress-track"><span className={s.status} /></div><div className="progress-labels"><span>Queued</span><span>Analyzing</span><span>Result</span></div></section>}
    {s.status === 'failed' && <div className="error-box" role="alert"><strong>Privacy scan failed</strong><p>{messageFor(s.error?.code || 'internal_error')}</p><code>{s.error?.code}</code></div>}
    {privacy && <section className="privacy-findings" aria-live="polite">{finding('LOCATION', privacy.location, 'Fine, coarse or background location permission declared in the manifest.')}{finding('CAMERA', privacy.camera, 'Camera permission declared in the manifest.')}{finding('MICROPHONE', privacy.microphone, 'Microphone permission declared in the manifest.')}</section>}
    {privacy && <section className="result-block"><div className="section-label">REQUESTED PERMISSIONS</div><div className="permission-list">{[...privacy.location.permissions, ...privacy.camera.permissions, ...privacy.microphone.permissions].map(permission => <code key={permission}>{permission}</code>)}</div>{[...privacy.location.permissions, ...privacy.camera.permissions, ...privacy.microphone.permissions].length === 0 && <p>No supported sensitive permissions were declared.</p>}</section>}
    <div className="info-box"><Icon name="shield" size={18} /><span>These findings describe manifest declarations, not runtime grants, actual sensor access or use of location/camera/microphone APIs.</span></div>
    <details className="technical-details"><summary>Technical details</summary><dl><dt>Scan ID</dt><dd>{s.scan_id}</dd><dt>SHA-256 {record.mode === 'demo' && '(synthetic)'}</dt><dd>{s.sample.sha256}</dd><dt>API version</dt><dd>{s.api_version}</dd>{privacy && <><dt>Privacy schema</dt><dd>{privacy.schema.schema_version}</dd><dt>Schema fingerprint</dt><dd>{privacy.schema.schema_fingerprint}</dd></>}<dt>Last updated</dt><dd>{prettyDate(s.updated_at)}</dd></dl></details><div className="modal-actions"><button className="button secondary" onClick={() => downloadPrivacy(record)}><Icon name="download" size={17} />Export JSON</button><button className="button primary" onClick={onClose}>Done</button></div></Modal>
}
const evidenceLabels: Record<string, string> = { f07: 'SMS-related API usage', f12: 'Background service declaration', f19: 'Dynamic code loading' }
function evidenceIds(text: string | null) { return text ? [...new Set((text.match(/\[f\d{2}\]/g) || []).map(value => value.slice(1, -1)))] : [] }
export function ResultDialog({ record, onClose }: { record: ScanRecord; onClose: () => void }) {
  const s = record.snapshot; const c = s.classification; const e = s.explanation; const evidence = evidenceIds(e.text)
  return <Modal title="Scan details" onClose={onClose} wide><div className="result-title"><span className="file-icon"><Icon name="file" size={24} /></span><div><h3>{record.name}</h3><p>{prettyBytes(s.sample.size_bytes)} · {prettyDate(s.created_at)}</p></div><Badge value={statusOf(s)} /></div>{record.mode === 'demo' && <div className="info-box demo-info"><Icon name="spark" size={18} /><span>Sample result. No APK analysis was performed.</span></div>}
    {(s.status === 'queued' || s.status === 'analyzing') && <section className="result-block" aria-live="polite"><div className="section-label">SCAN PROGRESS</div><h3>{s.status === 'queued' ? 'Your scan is queued' : 'Inspecting the package…'}</h3><p>{record.mode === 'demo' ? 'Simulating the scan pipeline. No APK content is being read.' : 'Waiting for the worker to return the next scan state.'}</p><div className="progress-track"><span className={s.status} /></div><div className="progress-labels"><span>Queued</span><span>Analyzing</span><span>Result</span></div></section>}
    {s.status === 'failed' && <div className="error-box" role="alert"><strong>Analysis failed</strong><p>{messageFor(s.error?.code || 'internal_error')}</p><code>{s.error?.code}</code></div>}
    {c && <><section className={`result-block verdict-block ${c.verdict}`} aria-live="polite"><div className="section-label">VERDICT</div><div className="verdict-line"><h3><Icon name={c.verdict === 'malicious' ? 'alert' : 'shield'} size={25} />{c.verdict === 'malicious' ? 'Classified as malicious' : 'Classified as benign'}</h3><strong>{scoreLabel(c.score)}</strong></div><p>{c.score.kind === 'decision_score' ? 'A decision score is not a confidence percentage.' : 'Probability refers to the malicious class, including for a benign verdict.'} Threshold: {c.score.threshold}. A benign label does not guarantee safety.</p><div className="result-metadata"><span>Model<strong>{models[c.model.name]}</strong></span><span>Model version<strong>{c.model.version}</strong></span><span>Feature schema<strong>{c.feature_schema.schema_version}</strong></span><span>Threshold policy<strong>{c.score.threshold_policy_version}</strong></span></div></section><section className="scan-timeline" aria-label="Analysis lifecycle"><span className="complete"><i>✓</i> Upload accepted</span><span className="complete"><i>✓</i> Static analysis</span><span className="complete"><i>✓</i> Verdict ready</span><span className={e.status === 'completed' ? 'complete' : e.status === 'failed' ? 'attention' : 'current'}><i>{e.status === 'completed' ? '✓' : e.status === 'failed' ? '!' : '…'}</i> Explanation {e.status === 'completed' ? 'available' : e.status === 'failed' ? 'unavailable' : 'pending'}</span></section></>}
    <section className="result-block explanation-block" aria-live="polite"><div className="explanation-heading"><span className="section-label"><Icon name="spark" size={16} />EXPLANATION</span><Badge value={e.status} /></div><h3>{e.status === 'completed' ? 'Context for the verdict' : e.status === 'pending' ? 'Explanation pending' : e.status === 'failed' ? 'Explanation unavailable' : 'No explanation requested'}</h3><p>{e.status === 'completed' ? e.text : e.status === 'pending' ? 'The classifier result is ready. The explanation will appear here when available.' : e.status === 'failed' ? messageFor(e.error?.code || 'provider_unavailable') : 'No explanation is available for this scan.'}</p>{evidence.length > 0 && <div className="evidence-panel"><span className="section-label">GROUNDED EVIDENCE</span><p>This explanation references validated feature evidence:</p><div className="evidence-chips">{evidence.map(id => <span className="evidence-chip" key={id}><code>{id}</code>{evidenceLabels[id] || 'Validated feature evidence'}</span>)}</div></div>}</section>
    <section className="limits-panel"><strong>Analysis boundaries</strong><span>Static analysis only</span><span>No application execution</span><span>A benign result does not guarantee safety</span></section>
    <details className="technical-details"><summary>Technical details</summary><dl><dt>Scan ID</dt><dd>{s.scan_id}</dd><dt>SHA-256 {record.mode === 'demo' && '(synthetic)'}</dt><dd>{s.sample.sha256}</dd><dt>API version</dt><dd>{s.api_version}</dd>{c && <><dt>Model artifact SHA-256</dt><dd>{c.model.artifact_sha256}</dd><dt>Schema fingerprint</dt><dd>{c.feature_schema.schema_fingerprint}</dd><dt>Calibration version</dt><dd>{c.score.calibration_version || 'Not calibrated'}</dd></>}<dt>Last updated</dt><dd>{prettyDate(s.updated_at)}</dd></dl></details><div className="modal-actions"><button className="button secondary" onClick={() => download(record)}><Icon name="download" size={17} />Export JSON</button><button className="button primary" onClick={onClose}>Done</button></div></Modal>
}

function ResultDialogV2({ record, onClose, onPrivacy, onRetry }: { record: ScanRecord; onClose: () => void; onPrivacy: () => void; onRetry: () => void }) {
  const s = record.snapshot
  const c = s.classification
  const e = s.explanation
  const elapsed = Math.max(0, new Date(s.updated_at).getTime() - new Date(s.created_at).getTime())
  const elapsedLabel = elapsed < 1000 ? '<1s' : `${(elapsed / 1000).toFixed(1)}s`
  const interpretation = c ? c.score.value >= c.score.threshold ? 'The score meets or exceeds the threshold, so the model classified this APK as malicious.' : 'The score is below the threshold, so the model classified this APK as benign.' : ''
  return <Modal title="Scan details" onClose={onClose} wide>
    <div className="result-title"><span className="file-icon"><Icon name="file" size={24} /></span><div><h3>{record.name}</h3><p>{prettyBytes(s.sample.size_bytes)} · {prettyDate(s.created_at)}</p></div><Badge value={statusOf(s)} /></div>
    {s.status === 'failed' && <div className="error-box" role="alert"><strong>Analysis failed</strong><p>{messageFor(s.error?.code || 'internal_error')}</p><code>{s.error?.code}</code></div>}
    {c && <section className={`result-block verdict-block ${c.verdict}`}><div className="section-label">VERDICT</div><div className="verdict-line"><h3><Icon name={c.verdict === 'malicious' ? 'alert' : 'shield'} size={25} />{c.verdict === 'malicious' ? 'Classified as malicious' : 'Classified as benign'}</h3><strong>{scoreLabel(c.score)}</strong></div><p>Threshold: {c.score.threshold}. A benign label does not guarantee safety.</p><div className="result-metadata"><span>Model<strong>{models[c.model.name]}</strong></span><span>Model version<strong>{c.model.version}</strong></span><span>Feature schema<strong>{c.feature_schema.schema_version}</strong></span><span>Threshold policy<strong>{c.score.threshold_policy_version}</strong></span></div></section>}
    {c && <details className="interpretation" open><summary>How to interpret this result</summary><p><strong>Decision score:</strong> {c.score.value.toFixed(3)} · <strong>Threshold:</strong> {c.score.threshold}</p><p>{interpretation} This is a classifier decision, not a probability of safety.</p></details>}
    <section className="timing-panel"><span><strong>Submitted</strong>{prettyDate(s.created_at)}</span><span><strong>Processing time</strong>{elapsedLabel}</span><span><strong>SHA-256</strong>{s.sample.sha256.slice(0, 16)}…</span></section>
    <section className="result-block explanation-block"><div className="explanation-heading"><span className="section-label"><Icon name="spark" size={16} />EXPLANATION</span><Badge value={e.status} /></div><h3>{e.status === 'completed' ? 'Context for the verdict' : e.status === 'pending' ? 'Explanation pending' : e.status === 'failed' ? 'Explanation unavailable' : 'No explanation requested'}</h3><p>{e.status === 'completed' ? e.text : e.status === 'pending' ? 'The classifier result is ready. The explanation will appear here when available.' : e.status === 'failed' ? messageFor(e.error?.code || 'provider_unavailable') : 'No explanation is available for this scan.'}</p></section>
    <section className="limits-panel"><strong>Analysis boundaries</strong><span>Static analysis only</span><span>No application execution</span><span>A benign result does not guarantee safety</span></section>
    <div className="modal-actions">{s.status === 'completed' && <button className="button secondary" onClick={onPrivacy}><Icon name="shield" size={16} />Run privacy scan</button>}{s.status === 'failed' && <button className="button secondary" onClick={onRetry}><Icon name="upload" size={16} />Re-upload to retry</button>}<button className="button secondary" onClick={() => download(record)}><Icon name="download" size={17} />Export JSON</button><button className="button primary" onClick={onClose}>Done</button></div>
  </Modal>
}
