import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { api, ApiError, buildQuery, filtersToParams } from '../api'
import { useAuth } from '../auth'
import { useMeta, FALLBACK_DEPARTMENTS, FALLBACK_ENVIRONMENTS } from '../meta'
import { FilterBar } from '../components/FilterBar'
import { BandBadge, CvssBadge, KevBadge, PatchBadge, StatusBadge, ThreatBadge } from '../components/Badges'
import { Pagination } from '../components/Pagination'
import { useFilterParams } from '../filters'
import { formatDate, formatDateTime, formatScore, patchLabel, titleCase } from '../format'
import type { Finding, Paged } from '../types'

function defaultExpiry(): string {
  const date = new Date()
  date.setUTCDate(date.getUTCDate() + 90)
  return date.toISOString().slice(0, 10)
}

export function FindingsPage() {
  const meta = useMeta()
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [filters, setFilters] = useFilterParams()
  const [page, setPage] = useState(1)
  const [data, setData] = useState<Paged<Finding> | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Finding | null>(null)
  const [pageSize, setPageSize] = useState(25)
  const [actionError, setActionError] = useState<string | null>(null)
  const [actionBusy, setActionBusy] = useState(false)
  const [reason, setReason] = useState('')
  const [owner, setOwner] = useState('')
  const [expiresOn, setExpiresOn] = useState(defaultExpiry())

  const query = useMemo(
    () => buildQuery({ ...filtersToParams(filters), page, page_size: pageSize }),
    [filters, page, pageSize],
  )

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const payload = await api<Paged<Finding>>(`/api/findings${query}`)
      setData(payload)
      setSelected((current) => {
        if (!current) return null
        return payload.items.find((item) => item.id === current.id) ?? current
      })
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load findings')
    } finally {
      setLoading(false)
    }
  }, [query])

  useEffect(() => { void load() }, [load])

  useEffect(() => {
    setPage(1)
  }, [filters, pageSize])

  useEffect(() => {
    if (!selected) return
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') setSelected(null) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selected])

  const applyFilters = (next: typeof filters) => {
    setFilters(next)
    setPage(1)
  }

  const refreshSelected = async (id: number) => {
    try {
      const fresh = await api<Finding>(`/api/findings/${id}`)
      setSelected(fresh)
    } catch {
      setSelected(null)
    }
    await load()
  }

  const acceptRisk = async (event: FormEvent) => {
    event.preventDefault()
    if (!selected) return
    setActionBusy(true)
    setActionError(null)
    try {
      const updated = await api<Finding>(`/api/findings/${selected.id}/accept`, {
        method: 'POST',
        body: JSON.stringify({ reason: reason.trim(), owner: owner.trim(), expires_on: expiresOn }),
      })
      setSelected(updated)
      setReason('')
      setOwner('')
      await load()
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Unable to accept risk')
    } finally {
      setActionBusy(false)
    }
  }

  const revokeAcceptance = async () => {
    if (!selected) return
    setActionBusy(true)
    setActionError(null)
    try {
      const updated = await api<Finding>(`/api/findings/${selected.id}/acceptance/revoke`, { method: 'POST' })
      setSelected(updated)
      await load()
    } catch (err) {
      setActionError(err instanceof ApiError ? err.message : 'Unable to revoke acceptance')
    } finally {
      setActionBusy(false)
    }
  }

  const exportHref = `/api/findings/export.csv${buildQuery(filtersToParams(filters))}`

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">
            {data ? `${data.total} finding${data.total === 1 ? '' : 's'} in your scoped, filtered view` : 'Loading findings…'}
          </p>
        </div>
        <a className="btn secondary" href={exportHref} download>Export filtered CSV</a>
      </header>

      <FilterBar
        filters={filters}
        onApply={applyFilters}
        departments={meta?.departments ?? FALLBACK_DEPARTMENTS}
        environments={meta?.environments ?? FALLBACK_ENVIRONMENTS}
        vprBands={meta?.vpr_bands ?? ['Critical', 'High', 'Medium', 'Low', 'Unknown']}
        patchStatuses={meta?.patch_statuses ?? ['available', 'not_yet_available', 'unknown']}
        showStatus
      />

      {error && <div className="alert error" role="alert">{error}</div>}

      <section className="card flush" aria-label="Findings table">
        <div className="table-toolbar">
          <span className="muted small" aria-live="polite">{loading ? 'Refreshing…' : data ? `${data.total} results` : ''}</span>
          <label className="inline-field small">
            Rows per page
            <select value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))}>
              {[10, 25, 50, 100].map((size) => <option key={size} value={size}>{size}</option>)}
            </select>
          </label>
        </div>
        <div className="table-wrap">
          <table className="findings-table">
            <thead>
              <tr>
                <th scope="col">Status</th>
                <th scope="col">Host</th>
                <th scope="col">Vulnerability</th>
                <th scope="col">VPR</th>
                <th scope="col">CVSS</th>
                <th scope="col">Patch</th>
                <th scope="col">Signals</th>
                <th scope="col">First / last seen</th>
                <th scope="col"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {data && data.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="empty-cell">
                    <p><strong>No findings match this view.</strong></p>
                    <p className="muted small">
                      Check the filters, or confirm your account tags cover the assets you expect.
                      Untagged accounts intentionally see zero assets.
                    </p>
                  </td>
                </tr>
              )}
              {data?.items.map((finding) => (
                <tr key={finding.id} className={selected?.id === finding.id ? 'selected-row' : ''}>
                  <td><StatusBadge status={finding.status} /></td>
                  <td>
                    <div className="strong">{finding.asset.hostname}</div>
                    <div className="small muted">{finding.asset.ip_address || '—'}</div>
                    <div className="small muted">{finding.asset.department || 'Unclassified'} · {finding.asset.environment || 'Unclassified'}</div>
                  </td>
                  <td>
                    <div className="strong">{finding.vulnerability.cve || `Plugin ${finding.vulnerability.plugin_id}`}</div>
                    <div className="small clamp-2">{finding.vulnerability.name}</div>
                    <div className="small muted">{finding.vulnerability.family}</div>
                  </td>
                  <td><BandBadge band={finding.vulnerability.vpr_band} score={finding.vulnerability.vpr_score} /></td>
                  <td><CvssBadge score={finding.vulnerability.cvss_score} version={finding.vulnerability.cvss_version} /></td>
                  <td>
                    <PatchBadge status={finding.vulnerability.patch.status} />
                    {finding.vulnerability.patch.kb && <div className="small muted">KB {finding.vulnerability.patch.kb}</div>}
                  </td>
                  <td>
                    <div className="badge-row">
                      <ThreatBadge flag={finding.vulnerability.threat.flag} compact />
                      <KevBadge listed={finding.vulnerability.kev.listed} />
                    </div>
                  </td>
                  <td className="small">
                    <div>{formatDate(finding.first_seen_at)}</div>
                    <div className="muted">{formatDate(finding.last_seen_at)}</div>
                    {finding.status === 'resolved' && finding.resolved_at && (
                      <div className="muted">Resolved {formatDate(finding.resolved_at)}</div>
                    )}
                  </td>
                  <td>
                    <button type="button" className="btn secondary small-btn" onClick={() => { setSelected(finding); setActionError(null) }}>
                      Details
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data && (
          <Pagination page={data.page} pages={data.pages} total={data.total} pageSize={data.page_size} onPage={setPage} />
        )}
      </section>

      {selected && (
        <div className="drawer-overlay" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setSelected(null) }}>
          <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby="finding-drawer-title">
            <header className="drawer-head">
              <div>
                <p className="small muted">Finding #{selected.id}</p>
                <h2 id="finding-drawer-title">{selected.vulnerability.cve || `Plugin ${selected.vulnerability.plugin_id}`}</h2>
                <p className="muted small">{selected.vulnerability.name}</p>
              </div>
              <button type="button" className="btn secondary" onClick={() => setSelected(null)} aria-label="Close finding details">Close</button>
            </header>

            <div className="drawer-body stack">
              <div className="badge-row">
                <StatusBadge status={selected.status} />
                <BandBadge band={selected.vulnerability.vpr_band} score={selected.vulnerability.vpr_score} />
                <CvssBadge score={selected.vulnerability.cvss_score} version={selected.vulnerability.cvss_version} />
                <PatchBadge status={selected.vulnerability.patch.status} />
                <ThreatBadge flag={selected.vulnerability.threat.flag} />
                <KevBadge listed={selected.vulnerability.kev.listed} />
              </div>

              {selected.status === 'accepted' && selected.acceptance && (
                <section className="callout accepted-callout" aria-label="Active risk acceptance">
                  <h3>Active risk acceptance</h3>
                  <p className="small">Visible for transparency, removed from the open backlog, remediation metrics and MTTR while active.</p>
                  <dl className="kv">
                    <dt>Reason</dt><dd>{selected.acceptance.reason}</dd>
                    <dt>Owner</dt><dd>{selected.acceptance.owner}</dd>
                    <dt>Accepted by</dt><dd>{selected.acceptance.accepted_by} · {formatDateTime(selected.acceptance.accepted_at)}</dd>
                    <dt>Expires</dt><dd>{formatDateTime(selected.acceptance.expires_at)}</dd>
                  </dl>
                </section>
              )}

              {isAdmin && selected.status !== 'resolved' && (
                <section className="card subtle" aria-label="Risk acceptance actions">
                  <h3>{selected.status === 'accepted' ? 'Change risk acceptance' : 'Accept risk'}</h3>
                  {actionError && <div className="alert error" role="alert">{actionError}</div>}
                  <form className="stack" onSubmit={acceptRisk}>
                    <div className="field">
                      <label htmlFor="accept-reason">Reason</label>
                      <textarea
                        id="accept-reason" rows={2} required minLength={3} maxLength={1000}
                        placeholder="Compensating controls, why remediation is deferred…"
                        value={reason} onChange={(e) => setReason(e.target.value)}
                      />
                    </div>
                    <div className="form-grid">
                      <div className="field">
                        <label htmlFor="accept-owner">Risk owner</label>
                        <input id="accept-owner" required minLength={2} maxLength={160} value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Name or role accountable" />
                      </div>
                      <div className="field">
                        <label htmlFor="accept-expiry">Expires on</label>
                        <input id="accept-expiry" type="date" required value={expiresOn} onChange={(e) => setExpiresOn(e.target.value)} />
                      </div>
                    </div>
                    <div className="row gap wrap">
                      <button type="submit" className="btn primary" disabled={actionBusy}>
                        {actionBusy ? 'Saving…' : selected.status === 'accepted' ? 'Replace acceptance' : 'Accept risk'}
                      </button>
                      {selected.status === 'accepted' && (
                        <button type="button" className="btn danger" disabled={actionBusy} onClick={() => { void revokeAcceptance() }}>
                          Revoke acceptance
                        </button>
                      )}
                    </div>
                  </form>
                </section>
              )}

              {!isAdmin && selected.status !== 'resolved' && (
                <p className="small muted">Risk acceptance is performed by administrators. Findings you own can be accepted on request.</p>
              )}

              <section>
                <h3>Asset</h3>
                <dl className="kv">
                  <dt>Hostname</dt><dd>{selected.asset.hostname}</dd>
                  <dt>IP address</dt><dd>{selected.asset.ip_address || '—'}</dd>
                  <dt>Operating system</dt><dd>{selected.asset.os_name} {selected.asset.os_version}</dd>
                  <dt>Department</dt><dd>{selected.asset.department || 'Unclassified'}</dd>
                  <dt>Environment</dt><dd>{selected.asset.environment || 'Unclassified'}</dd>
                  <dt>Tags</dt><dd>{selected.asset.tags.length ? selected.asset.tags.join(', ') : 'None'}</dd>
                  <dt>Last seen</dt><dd>{formatDateTime(selected.asset.last_seen_at)}</dd>
                </dl>
              </section>

              <section>
                <h3>Vulnerability</h3>
                <dl className="kv">
                  <dt>Plugin</dt><dd>{selected.vulnerability.plugin_id ?? '—'} · {selected.vulnerability.family}</dd>
                  <dt>VPR</dt><dd>{formatScore(selected.vulnerability.vpr_score)} ({selected.vulnerability.vpr_band})</dd>
                  <dt>CVSS</dt><dd>{formatScore(selected.vulnerability.cvss_score)} {selected.vulnerability.cvss_version ? `(CVSS ${selected.vulnerability.cvss_version})` : ''}</dd>
                  {selected.vulnerability.cvss_vector && <><dt>Vector</dt><dd className="mono small">{selected.vulnerability.cvss_vector}</dd></>}
                  {selected.vulnerability.synopsis && <><dt>Synopsis</dt><dd>{selected.vulnerability.synopsis}</dd></>}
                  {selected.vulnerability.description && <><dt>Description</dt><dd>{selected.vulnerability.description}</dd></>}
                  {selected.vulnerability.solution && <><dt>Solution</dt><dd>{selected.vulnerability.solution}</dd></>}
                </dl>
              </section>

              <section>
                <h3>Vendor patch availability</h3>
                <dl className="kv">
                  <dt>Status</dt><dd><PatchBadge status={selected.vulnerability.patch.status} /> <span className="small muted">({patchLabel(selected.vulnerability.patch.status)})</span></dd>
                  <dt>KB / build</dt><dd>{selected.vulnerability.patch.kb || 'No concrete KB recorded'}</dd>
                  <dt>Source</dt><dd>{selected.vulnerability.patch.source || '—'}</dd>
                  <dt>Checked</dt><dd>{formatDateTime(selected.vulnerability.patch.checked_at)}</dd>
                  <dt>Advisory</dt><dd>{selected.vulnerability.patch.url ? <a href={selected.vulnerability.patch.url} target="_blank" rel="noreferrer noopener">Open vendor advisory ↗</a> : '—'}</dd>
                </dl>
                <p className="small muted">Unknown means no concrete update KB was found in the vendor advisory — it is never reported as “no patch”.</p>
              </section>

              <section>
                <h3>CISA KEV (exploitation signal)</h3>
                {selected.vulnerability.kev.listed ? (
                  <dl className="kv">
                    <dt>Listed</dt><dd>Yes</dd>
                    <dt>Date added</dt><dd>{formatDate(selected.vulnerability.kev.date_added)}</dd>
                    <dt>Ransomware use</dt><dd>{selected.vulnerability.kev.ransomware_use || 'Unknown'}</dd>
                    <dt>Synced</dt><dd>{formatDateTime(selected.vulnerability.kev.synced_at)}</dd>
                  </dl>
                ) : <p className="small muted">Not listed in the current CISA KEV catalog snapshot.</p>}
                <p className="small muted">KEV is tracked independently and never sets the mortgage-broker threat flag by itself.</p>
              </section>

              <section>
                <h3>Mortgage-broker watchlist matches</h3>
                {selected.vulnerability.threat.flag ? (
                  <>
                    <p className="small muted">As of {formatDate(selected.vulnerability.threat.as_of)}</p>
                    {selected.vulnerability.threat.matches.map((match, idx) => (
                      <div key={`${match.actor_key}-${idx}`} className="callout">
                        <strong>{match.actor_name}</strong> <span className="muted small">({titleCase(match.actor_type)}, {match.confidence} confidence)</span>
                        <p className="small">{match.mapping_title}</p>
                        <p className="small">
                          <a href={match.source_url} target="_blank" rel="noreferrer noopener">{match.source_name} ↗</a>
                          {' '}· retrieved {formatDate(match.retrieved_at)}
                        </p>
                        {match.targeting_evidence.map((ev, i) => (
                          <p key={i} className="small muted">
                            Targeting: {ev.title} — <a href={ev.source_url} target="_blank" rel="noreferrer noopener">{ev.source_name} ↗</a>
                          </p>
                        ))}
                      </div>
                    ))}
                  </>
                ) : (
                  <p className="small muted">
                    Not matched in the curated Anubis Mortgage Threat Watchlist as of {formatDate(selected.vulnerability.threat.as_of)}.
                    This is not a statement that the vulnerability is safe.
                  </p>
                )}
              </section>

              <section>
                <h3>Acceptance history</h3>
                {selected.acceptance_history.length === 0 ? (
                  <p className="small muted">No risk acceptance has been recorded for this finding.</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr><th>Accepted</th><th>Owner</th><th>Expires</th><th>Ended</th><th>Status</th></tr>
                      </thead>
                      <tbody>
                        {selected.acceptance_history.map((item) => (
                          <tr key={item.id}>
                            <td className="small">{formatDate(item.accepted_at)}<div className="muted">{item.accepted_by}</div></td>
                            <td className="small">{item.owner}</td>
                            <td className="small">{formatDate(item.expires_at)}</td>
                            <td className="small">{item.revoked_at ? formatDate(item.revoked_at) : '—'}</td>
                            <td><span className={`badge ${item.active ? 'status-accepted' : 'status-resolved'}`}>{item.active ? 'Active' : item.revoked_at ? 'Revoked' : 'Expired'}</span></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <p className="small muted">
                First seen {formatDateTime(selected.first_seen_at)} · last seen {formatDateTime(selected.last_seen_at)}
                {selected.resolved_at ? ` · resolved ${formatDateTime(selected.resolved_at)}` : ''}.
                MTTR credits only scan-confirmed resolution and excludes active risk-acceptance periods.
              </p>
            </div>
          </aside>
        </div>
      )}
    </div>
  )
}
