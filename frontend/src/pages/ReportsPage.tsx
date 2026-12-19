import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, ApiError } from '../api'
import { formatDate, formatDateTime } from '../format'
import type { IngestionRun } from '../types'

function ItemStatusBadge({ status }: { status: string }) {
  const tone = status === 'imported' ? 'patch-available' : status === 'failed' ? 'band-critical' : 'neutral'
  return <span className={`badge ${tone}`}>{status.replace(/_/g, ' ')}</span>
}

function RunStatusBadge({ status }: { status: string }) {
  const tone = status === 'completed' ? 'patch-available' : status === 'failed' ? 'band-critical' : status === 'partial' ? 'band-high' : 'neutral'
  return <span className={`badge ${tone}`}>{status}</span>
}

export function ReportsPage() {
  const [runs, setRuns] = useState<IngestionRun[]>([])
  const [selected, setSelected] = useState<IngestionRun | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [mode, setMode] = useState<'existing_data' | 'nessus_api'>('existing_data')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [message, setMessage] = useState<string | null>(null)

  const loadRuns = useCallback(async () => {
    setLoading(true)
    try {
      const payload = await api<{ items: IngestionRun[] }>('/api/ingestions')
      setRuns(payload.items)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load ingestion runs')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void loadRuns() }, [loadRuns])

  const openRun = async (id: number) => {
    setActionError(null)
    try {
      const run = await api<IngestionRun>(`/api/ingestions/${id}`)
      setSelected(run)
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Unable to load run')
    }
  }

  const startIngestion = async (event: FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setActionError(null)
    setMessage(null)
    try {
      const payload: Record<string, string> = { mode }
      if (dateFrom) payload.date_from = dateFrom
      if (dateTo) payload.date_to = dateTo
      const run = await api<IngestionRun>('/api/ingestions', { method: 'POST', body: JSON.stringify(payload) })
      setSelected(run)
      setMessage(`Run #${run.id} finished with status ${run.status}.`)
      await loadRuns()
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Ingestion failed to start')
    } finally {
      setBusy(false)
    }
  }

  const retryRun = async (id: number) => {
    setBusy(true)
    setActionError(null)
    setMessage(null)
    try {
      const run = await api<IngestionRun>(`/api/ingestions/${id}/retry`, { method: 'POST' })
      setSelected(run)
      setMessage(`Retry run #${run.id} (of run #${id}) finished with status ${run.status}.`)
      await loadRuns()
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Retry failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Reports &amp; ingestion</h1>
          <p className="muted">Import Nessus reports from staged existing data or export completed scans through the Nessus API. Re-imports are deduplicated by SHA-256.</p>
        </div>
        <button type="button" className="btn secondary" onClick={() => { void loadRuns() }}>Refresh runs</button>
      </header>

      <div className="grid-2 align-start">
        <section className="card" aria-labelledby="new-run-heading">
          <h2 id="new-run-heading">Start an ingestion run</h2>
          <form className="stack" onSubmit={startIngestion}>
            <fieldset className="field radio-fieldset">
              <legend>Source mode</legend>
              <label className="radio-option">
                <input type="radio" name="mode" value="existing_data" checked={mode === 'existing_data'} onChange={() => setMode('existing_data')} />
                <span>
                  <strong>Existing data</strong>
                  <span className="small muted"> — ingest staged .nessus files from the configured existing-data directory</span>
                </span>
              </label>
              <label className="radio-option">
                <input type="radio" name="mode" value="nessus_api" checked={mode === 'nessus_api'} onChange={() => setMode('nessus_api')} />
                <span>
                  <strong>Nessus API</strong>
                  <span className="small muted"> — export completed scans in a date range using the configured API keys</span>
                </span>
              </label>
            </fieldset>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="run-from">Date from {mode === 'nessus_api' ? '(required)' : '(optional)'}</label>
                <input id="run-from" type="date" required={mode === 'nessus_api'} value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="run-to">Date to {mode === 'nessus_api' ? '(required)' : '(optional)'}</label>
                <input id="run-to" type="date" required={mode === 'nessus_api'} value={dateTo} onChange={(e) => setDateTo(e.target.value)} />
              </div>
            </div>
            <p className="small muted">
              Omitting dates with existing data ingests every staged report. With the Nessus API, both dates are required.
              Only assets present in a later completed report are evaluated for resolution; absent hosts are left untouched.
            </p>
            {actionError && <div className="alert error" role="alert">{actionError}</div>}
            {message && <div className="alert success" role="status">{message}</div>}
            <div>
              <button type="submit" className="btn primary" disabled={busy}>{busy ? 'Running ingestion…' : 'Run ingestion'}</button>
            </div>
          </form>
        </section>

        <section className="card" aria-labelledby="runs-heading">
          <h2 id="runs-heading">Ingestion history</h2>
          {loading && <p className="muted">Loading runs…</p>}
          {error && <div className="alert error" role="alert">{error}</div>}
          {!loading && runs.length === 0 && <p className="muted">No ingestion runs yet.</p>}
          <div className="table-wrap">
            {runs.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Run</th><th>Mode</th><th>Status</th><th>Dates</th><th className="num">Imported</th><th className="num">Failed</th><th>Started</th><th />
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => (
                    <tr key={run.id}>
                      <td>#{run.id}{run.retry_of_run_id && <div className="small muted">retry of #{run.retry_of_run_id}</div>}</td>
                      <td className="small">{run.mode === 'nessus_api' ? 'Nessus API' : 'Existing data'}</td>
                      <td><RunStatusBadge status={run.status} /></td>
                      <td className="small">{run.date_from || run.date_to ? `${formatDate(run.date_from)} – ${formatDate(run.date_to)}` : 'All'}</td>
                      <td className="num">{run.imported_scans}</td>
                      <td className="num">{run.failed_scans}</td>
                      <td className="small">{formatDateTime(run.started_at)}</td>
                      <td><button type="button" className="btn secondary small-btn" onClick={() => { void openRun(run.id) }}>Details</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>
      </div>

      {selected && (
        <section className="card stack" aria-labelledby="run-detail-heading">
          <header className="row-between wrap gap">
            <div>
              <h2 id="run-detail-heading">Run #{selected.id} <RunStatusBadge status={selected.status} /></h2>
              <p className="small muted">
                {selected.mode === 'nessus_api' ? 'Nessus API' : 'Existing data'} · requested by {selected.requested_by || 'unknown'}
                {' '}· started {formatDateTime(selected.started_at)} · finished {formatDateTime(selected.finished_at)}
              </p>
            </div>
            <div className="row gap wrap">
              {selected.failed_scans > 0 && (
                <button type="button" className="btn primary" disabled={busy} onClick={() => { void retryRun(selected.id) }}>Retry failed items</button>
              )}
              <button type="button" className="btn secondary" onClick={() => setSelected(null)}>Close</button>
            </div>
          </header>
          {selected.error_message && <div className="alert error" role="alert">{selected.error_message}</div>}
          {actionError && <div className="alert error" role="alert">{actionError}</div>}
          <div className="stat-strip">
            <div><span className="kpi-label">Items</span><strong>{selected.total_items}</strong></div>
            <div><span className="kpi-label">Imported</span><strong>{selected.imported_scans}</strong></div>
            <div><span className="kpi-label">Skipped</span><strong>{selected.skipped_scans}</strong></div>
            <div><span className="kpi-label">Failed</span><strong>{selected.failed_scans}</strong></div>
            <div><span className="kpi-label">Findings seen</span><strong>{selected.findings_seen}</strong></div>
            <div><span className="kpi-label">New findings</span><strong>{selected.new_findings}</strong></div>
            <div><span className="kpi-label">Resolved</span><strong>{selected.resolved_findings}</strong></div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Source</th><th>Report</th><th>Status</th><th>Scan</th><th>Checksum</th><th>Error</th></tr>
              </thead>
              <tbody>
                {(selected.items || []).length === 0 && (
                  <tr><td colSpan={6} className="muted">No discovered items (for example, discovery failed before reports were listed).</td></tr>
                )}
                {(selected.items || []).map((item) => (
                  <tr key={item.id}>
                    <td className="small mono">{item.source_ref}</td>
                    <td className="small">{item.display_name}</td>
                    <td><ItemStatusBadge status={item.status} /></td>
                    <td className="small">{item.scan_id ?? '—'}</td>
                    <td className="small mono" title={item.checksum || ''}>{item.checksum ? `${item.checksum.slice(0, 12)}…` : '—'}</td>
                    <td className="small error-text">{item.error_message || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  )
}
