import { useEffect, useState, type FormEvent } from 'react'
import { api, buildQuery } from '../api'
import { Pagination } from '../components/Pagination'
import { formatDateTime } from '../format'
import type { AuditEntry, Paged } from '../types'

export function AuditPage() {
  const [action, setAction] = useState('')
  const [appliedAction, setAppliedAction] = useState('')
  const [page, setPage] = useState(1)
  const [data, setData] = useState<Paged<AuditEntry> | null>(null)
  const [expanded, setExpanded] = useState<number | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    api<Paged<AuditEntry>>(`/api/audit${buildQuery({ action: appliedAction, page, page_size: 50 })}`)
      .then((payload) => { if (!cancelled) setData(payload) })
      .catch((err: Error) => { if (!cancelled) setError(err.message) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [appliedAction, page])

  const submit = (event: FormEvent) => {
    event.preventDefault()
    setPage(1)
    setAppliedAction(action.trim())
  }

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">Append-only record of authentication, ingestion, risk-acceptance, export and administrative events.</p>
        </div>
      </header>

      <form className="filter-bar card" onSubmit={submit} aria-label="Audit filters">
        <div className="filter-grid audit-filters">
          <div className="field">
            <label htmlFor="audit-action">Action prefix</label>
            <input id="audit-action" type="text" placeholder="e.g. finding., ingestion., auth." value={action} onChange={(e) => setAction(e.target.value)} />
          </div>
        </div>
        <div className="filter-actions">
          <span className="muted small">{data ? `${data.total} audit events` : ''}</span>
          <div className="row gap">
            <button type="button" className="btn secondary" onClick={() => { setAction(''); setAppliedAction(''); setPage(1) }}>Reset</button>
            <button type="submit" className="btn primary">Apply</button>
          </div>
        </div>
      </form>

      {error && <div className="alert error" role="alert">{error}</div>}

      <section className="card flush" aria-label="Audit events">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Entity</th>
                <th>IP address</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {loading && !data && <tr><td colSpan={6} className="muted">Loading audit events…</td></tr>}
              {data && data.items.length === 0 && (
                <tr><td colSpan={6} className="empty-cell muted">No audit events match this filter.</td></tr>
              )}
              {data?.items.map((entry) => (
                <tr key={entry.id}>
                  <td className="small">{formatDateTime(entry.created_at)}</td>
                  <td>{entry.actor_username || <span className="muted">system</span>}</td>
                  <td className="small mono">{entry.action}</td>
                  <td className="small">{entry.entity_type || '—'}{entry.entity_id ? ` #${entry.entity_id}` : ''}</td>
                  <td className="small mono">{entry.ip_address || '—'}</td>
                  <td>
                    {entry.details && Object.keys(entry.details).length > 0 ? (
                      <>
                        <button type="button" className="link-btn small" aria-expanded={expanded === entry.id} onClick={() => setExpanded(expanded === entry.id ? null : entry.id)}>
                          {expanded === entry.id ? 'Hide' : 'View'} details
                        </button>
                        {expanded === entry.id && (
                          <pre className="json-block" aria-label={`Details for ${entry.action}`}>{JSON.stringify(entry.details, null, 2)}</pre>
                        )}
                      </>
                    ) : <span className="muted small">—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data && <Pagination page={data.page} pages={data.pages} total={data.total} pageSize={data.page_size} onPage={setPage} />}
      </section>

      <p className="small muted">
        Redaction: sensitive keys such as passwords, session tokens, API keys and authorization headers are masked before storage.
        The log is append-only at the application layer; export events record the row count and filters used.
      </p>
    </div>
  )
}
