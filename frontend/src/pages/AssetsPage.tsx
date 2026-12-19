import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, buildQuery } from '../api'
import { useMeta, FALLBACK_DEPARTMENTS, FALLBACK_ENVIRONMENTS } from '../meta'
import { useAuth } from '../auth'
import { formatDateTime } from '../format'
import type { Asset } from '../types'

interface AssetsResponse {
  items: Asset[]
  total: number
  summary: { total: number; classified: number; unclassified: number }
  vocabulary: { departments: string[]; environments: string[] }
}

export function AssetsPage() {
  const meta = useMeta()
  const { user } = useAuth()
  const departments = meta?.departments ?? FALLBACK_DEPARTMENTS
  const environments = meta?.environments ?? FALLBACK_ENVIRONMENTS
  const [department, setDepartment] = useState('')
  const [environment, setEnvironment] = useState('')
  const [q, setQ] = useState('')
  const [data, setData] = useState<AssetsResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const query = useMemo(() => buildQuery({ department, environment, q }), [department, environment, q])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    api<AssetsResponse>(`/api/assets${query}`)
      .then((payload) => { if (!cancelled) setData(payload) })
      .catch((err: Error) => { if (!cancelled) setError(err.message) })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [query])

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Assets</h1>
          <p className="muted">
            {data ? `${data.summary.total} assets visible · ${data.summary.classified} classified · ${data.summary.unclassified} unclassified` : 'Loading assets…'}
            {user?.role !== 'admin' && ' · scoped by exact tag matches'}
          </p>
        </div>
      </header>

      <form className="filter-bar card" onSubmit={(e) => e.preventDefault()} aria-label="Asset filters">
        <div className="filter-grid asset-filters">
          <div className="field">
            <label htmlFor="asset-q">Search</label>
            <input id="asset-q" type="search" placeholder="Hostname, IP, OS version…" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="asset-dept">Department</label>
            <select id="asset-dept" value={department} onChange={(e) => setDepartment(e.target.value)}>
              <option value="">All departments</option>
              {departments.map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
          </div>
          <div className="field">
            <label htmlFor="asset-env">Environment</label>
            <select id="asset-env" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
              <option value="">All environments</option>
              {environments.map((env) => <option key={env} value={env}>{env}</option>)}
            </select>
          </div>
        </div>
      </form>

      {error && <div className="alert error" role="alert">{error}</div>}

      <section className="card flush" aria-label="Asset inventory table">
        <div className="table-toolbar">
          <span className="muted small">{loading ? 'Refreshing…' : data ? `${data.total} assets` : ''}</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Hostname</th>
                <th scope="col">IP address</th>
                <th scope="col">Operating system</th>
                <th scope="col">Department</th>
                <th scope="col">Environment</th>
                <th scope="col" className="num">Open</th>
                <th scope="col" className="num">Accepted</th>
                <th scope="col" className="num">Resolved</th>
                <th scope="col">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {data && data.items.length === 0 && (
                <tr>
                  <td colSpan={9} className="empty-cell">
                    <p><strong>No assets visible.</strong></p>
                    <p className="muted small">
                      {user?.role === 'admin'
                        ? 'No assets match these filters.'
                        : 'Assets appear only when they share at least one exact tag with your account. Untagged accounts always see zero assets.'}
                    </p>
                  </td>
                </tr>
              )}
              {data?.items.map((asset) => (
                <tr key={asset.id}>
                  <td>
                    <div className="strong">{asset.hostname}</div>
                    {!asset.classified && <span className="badge neutral">Unclassified</span>}
                  </td>
                  <td className="mono small">{asset.ip_address || '—'}</td>
                  <td>{asset.os_name} <span className="muted">{asset.os_version}</span></td>
                  <td>{asset.department || <span className="muted">—</span>}</td>
                  <td>{asset.environment || <span className="muted">—</span>}</td>
                  <td className="num">
                    <Link to={`/findings${buildQuery({ asset_id: String(asset.id), status: 'open' })}`}>{asset.counts?.open ?? 0}</Link>
                  </td>
                  <td className="num">
                    <Link to={`/findings${buildQuery({ asset_id: String(asset.id), status: 'accepted' })}`}>{asset.counts?.accepted ?? 0}</Link>
                  </td>
                  <td className="num">{asset.counts?.resolved ?? 0}</td>
                  <td className="small">{formatDateTime(asset.last_seen_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
