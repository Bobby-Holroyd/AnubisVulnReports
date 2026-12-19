import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, buildQuery, filtersToParams } from '../api'
import { useAuth } from '../auth'
import { useMeta, FALLBACK_DEPARTMENTS, FALLBACK_ENVIRONMENTS } from '../meta'
import { FilterBar } from '../components/FilterBar'
import { BandBadge, KevBadge, PatchBadge, ThreatBadge } from '../components/Badges'
import { useFilterParams } from '../filters'
import type { MetricsSummary } from '../types'

const BAND_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Unknown']

function BarRow({ label, value, max, href, tone }: { label: string; value: number; max: number; href?: string; tone?: string }) {
  const width = max > 0 ? Math.max(2, Math.round((value / max) * 100)) : 0
  const content = (
    <>
      <span className="bar-label">{label}</span>
      <span className="bar-track" aria-hidden="true">
        <span className={`bar-fill ${tone || ''}`} style={{ width: `${width}%` }} />
      </span>
      <span className="bar-value">{value}</span>
    </>
  )
  if (href) return <Link to={href} className="bar-row interactive">{content}</Link>
  return <div className="bar-row">{content}</div>
}

export function DashboardPage() {
  const meta = useMeta()
  const { user } = useAuth()
  const navigate = useNavigate()
  const [filters, setFilters] = useFilterParams()
  const [summary, setSummary] = useState<MetricsSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError(null)
    api<MetricsSummary>(`/api/metrics/summary${buildQuery(filtersToParams(filters))}`)
      .then((data) => { if (!cancelled) setSummary(data) })
      .catch((err: Error) => { if (!cancelled) { setError(err.message); setSummary(null) } })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [filters])

  const exportHref = useMemo(
    () => `/api/findings/export.csv${buildQuery(filtersToParams(filters))}`,
    [filters],
  )

  const bandMax = summary ? Math.max(1, ...Object.values(summary.open_by_band)) : 1
  const deptMax = summary ? Math.max(1, ...Object.values(summary.open_by_department)) : 1
  const envMax = summary ? Math.max(1, ...Object.values(summary.open_by_environment)) : 1
  const patchMax = summary ? Math.max(1, ...Object.values(summary.patch_status_open)) : 1

  const addFilter = (extra: Record<string, string>) => {
    const next = { ...filters, ...extra }
    setFilters(next)
  }

  return (
    <div className="page stack-lg">
      <header className="page-head">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">
            Scope: {user?.role === 'admin' ? 'all assets (administrator)' : user?.tags.length ? user.tags.map((t) => t.slug).join(' ∪ ') : 'no tags — 0 assets'}
            {summary?.generated_at ? ` · refreshed ${new Date(summary.generated_at).toLocaleTimeString()}` : ''}
          </p>
        </div>
        <div className="row gap wrap">
          <a className="btn secondary" href={exportHref} download>Export filtered CSV</a>
          <Link className="btn primary" to={`/findings${buildQuery(filtersToParams(filters))}`}>View findings</Link>
        </div>
      </header>

      <FilterBar
        filters={filters}
        onApply={setFilters}
        departments={meta?.departments ?? FALLBACK_DEPARTMENTS}
        environments={meta?.environments ?? FALLBACK_ENVIRONMENTS}
        vprBands={meta?.vpr_bands ?? BAND_ORDER}
        patchStatuses={meta?.patch_statuses ?? ['available', 'not_yet_available', 'unknown']}
        showStatus
      />

      {error && <div className="alert error" role="alert">Unable to load metrics: {error}</div>}
      {loading && !summary && <div className="loading" role="status">Loading metrics…</div>}

      {summary && (
        <>
          <section className="kpi-grid" aria-label="Key metrics">
            <button type="button" className="kpi card interactive" onClick={() => addFilter({ status: 'open' })}>
              <span className="kpi-label">Open findings</span>
              <span className="kpi-value">{summary.open_total}</span>
              <span className="kpi-sub">{summary.cvss_high_open} with CVSS ≥ 7.0</span>
            </button>
            <button type="button" className="kpi card interactive" onClick={() => addFilter({ status: 'accepted' })}>
              <span className="kpi-label">Accepted risk</span>
              <span className="kpi-value">{summary.accepted_total}</span>
              <span className="kpi-sub">Visible, excluded from backlog</span>
            </button>
            <button type="button" className="kpi card interactive" onClick={() => addFilter({ status: 'resolved' })}>
              <span className="kpi-label">Resolved findings</span>
              <span className="kpi-value">{summary.resolved_total}</span>
              <span className="kpi-sub">{summary.mttr.resolved_count} in MTTR cohort</span>
            </button>
            <div className="kpi card">
              <span className="kpi-label">Mean time to remediate</span>
              <span className="kpi-value">{summary.mttr.mean_days !== null ? `${summary.mttr.mean_days.toFixed(2)}d` : '—'}</span>
              <span className="kpi-sub">Median {summary.mttr.median_days !== null ? `${summary.mttr.median_days.toFixed(1)}d` : '—'} · scan-confirmed only · acceptance time excluded</span>
            </div>
            <button type="button" className="kpi card interactive" onClick={() => addFilter({ threat_flag: 'true', status: 'open' })}>
              <span className="kpi-label">Mortgage watchlist (open)</span>
              <span className="kpi-value">{summary.threat_open}</span>
              <span className="kpi-sub">Curated watchlist matches only</span>
            </button>
            <button type="button" className="kpi card interactive" onClick={() => addFilter({ kev: 'true', status: 'open' })}>
              <span className="kpi-label">CISA KEV (open)</span>
              <span className="kpi-value">{summary.kev_open}</span>
              <span className="kpi-sub">Tracked separately; never sets mortgage flag</span>
            </button>
          </section>

          <div className="grid-3">
            <section className="card" aria-labelledby="band-heading">
              <h2 id="band-heading">Open findings by VPR band</h2>
              <div className="bars">
                {BAND_ORDER.map((band) => (
                  <BarRow
                    key={band}
                    label={band}
                    value={summary.open_by_band[band] ?? 0}
                    max={bandMax}
                    tone={`band-bar-${band.toLowerCase()}`}
                    href={`/findings${buildQuery({ ...filtersToParams(filters), status: 'open', vpr_band: band })}`}
                  />
                ))}
              </div>
            </section>

            <section className="card" aria-labelledby="dept-heading">
              <h2 id="dept-heading">Open findings by department</h2>
              <div className="bars">
                {Object.entries(summary.open_by_department).length === 0 && <p className="muted">No open findings in scope.</p>}
                {Object.entries(summary.open_by_department).map(([dept, count]) => (
                  <BarRow
                    key={dept}
                    label={dept}
                    value={count}
                    max={deptMax}
                    tone="dept"
                    href={`/findings${buildQuery({ ...filtersToParams(filters), status: 'open', department: dept })}`}
                  />
                ))}
              </div>
            </section>

            <section className="card" aria-labelledby="env-heading">
              <h2 id="env-heading">Open findings by environment</h2>
              <div className="bars">
                {Object.entries(summary.open_by_environment).map(([env, count]) => (
                  <BarRow
                    key={env}
                    label={env}
                    value={count}
                    max={envMax}
                    tone="env"
                    href={`/findings${buildQuery({ ...filtersToParams(filters), status: 'open', environment: env })}`}
                  />
                ))}
              </div>
              <h3 className="spaced-top">Patch availability (open)</h3>
              <div className="bars">
                {(['available', 'not_yet_available', 'unknown'] as const).map((status) => (
                  <BarRow
                    key={status}
                    label={status === 'available' ? 'Available' : status === 'not_yet_available' ? 'Not yet available' : 'Unknown'}
                    value={summary.patch_status_open[status] ?? 0}
                    max={patchMax}
                    tone={`patch-bar-${status}`}
                    href={`/findings${buildQuery({ ...filtersToParams(filters), status: 'open', patch_status: status })}`}
                  />
                ))}
              </div>
              <p className="small muted spaced-top">Unknown means no concrete vendor update was found — never “no patch”.</p>
            </section>
          </div>

          <div className="grid-2">
            <section className="card" aria-labelledby="top-assets-heading">
              <h2 id="top-assets-heading">Top open assets</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Host</th>
                      <th scope="col">Dept / Env</th>
                      <th scope="col">Highest VPR</th>
                      <th scope="col" className="num">Open</th>
                      <th scope="col" className="num">Critical</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.top_assets.length === 0 && (
                      <tr><td colSpan={5} className="muted">No open findings in scope.</td></tr>
                    )}
                    {summary.top_assets.map((asset) => (
                      <tr key={asset.asset_id}>
                        <td><Link to={`/findings${buildQuery({ asset_id: String(asset.asset_id) })}`}>{asset.hostname}</Link></td>
                        <td>{asset.department}<span className="muted"> · {asset.environment}</span></td>
                        <td><BandBadge band={asset.highest_band} score={asset.highest_vpr} /></td>
                        <td className="num"><strong>{asset.open_count}</strong></td>
                        <td className="num">{asset.critical_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="card" aria-labelledby="top-vulns-heading">
              <h2 id="top-vulns-heading">Top open vulnerabilities</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Vulnerability</th>
                      <th scope="col">VPR</th>
                      <th scope="col">Patch</th>
                      <th scope="col" className="num">Open</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.top_vulnerabilities.length === 0 && (
                      <tr><td colSpan={4} className="muted">No open findings in scope.</td></tr>
                    )}
                    {summary.top_vulnerabilities.map((vuln) => (
                      <tr key={vuln.cve || `plugin-${vuln.plugin_id}`}>
                        <td>
                          <div className="strong">{vuln.cve || `Plugin ${vuln.plugin_id}`}</div>
                          <div className="small muted clamp">{vuln.name}</div>
                          <div className="badge-row">
                            <ThreatBadge flag={vuln.threat_flag} compact />
                            <KevBadge listed={vuln.kev} />
                          </div>
                        </td>
                        <td><BandBadge band={vuln.vpr_band} score={vuln.vpr_score} /></td>
                        <td><PatchBadge status={vuln.patch_status} /></td>
                        <td className="num"><strong>{vuln.open_count}</strong></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          <p className="small muted">
            Tip: click a KPI or chart row to drill into the findings list with the same filters.{' '}
            <button type="button" className="link-btn" onClick={() => navigate('/findings')}>Open all findings</button>
          </p>
        </>
      )}
    </div>
  )
}
