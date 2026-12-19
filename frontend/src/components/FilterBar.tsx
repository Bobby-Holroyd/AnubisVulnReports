import { useEffect, useState, type FormEvent } from 'react'
import type { FindingFilters } from '../types'

interface Props {
  filters: FindingFilters
  onApply: (filters: FindingFilters) => void
  departments: string[]
  environments: string[]
  vprBands?: string[]
  patchStatuses?: string[]
  showStatus?: boolean
}

const EMPTY: FindingFilters = {}

export function FilterBar({
  filters,
  onApply,
  departments,
  environments,
  vprBands = ['Critical', 'High', 'Medium', 'Low', 'Unknown'],
  patchStatuses = ['available', 'not_yet_available', 'unknown'],
  showStatus = true,
}: Props) {
  const [draft, setDraft] = useState<FindingFilters>(filters)
  useEffect(() => setDraft(filters), [filters])

  const set = (key: keyof FindingFilters, value: string) => {
    setDraft((prev) => ({ ...prev, [key]: value }))
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    const cleaned: FindingFilters = {}
    for (const [key, value] of Object.entries(draft)) {
      if (value !== undefined && value !== null && String(value).trim() !== '') {
        ;(cleaned as Record<string, string>)[key] = String(value).trim()
      }
    }
    onApply(cleaned)
  }

  const reset = () => {
    setDraft(EMPTY)
    onApply(EMPTY)
  }

  const activeCount = Object.values(filters).filter((v) => v !== undefined && v !== '').length

  return (
    <form className="filter-bar card" onSubmit={submit} aria-label="Filters">
      <div className="filter-grid">
        <div className="field">
          <label htmlFor="filter-q">Search</label>
          <input
            id="filter-q"
            type="search"
            placeholder="Host, IP, CVE, vulnerability…"
            value={draft.q ?? ''}
            onChange={(e) => set('q', e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="filter-dept">Department</label>
          <select id="filter-dept" value={draft.department ?? ''} onChange={(e) => set('department', e.target.value)}>
            <option value="">All in my scope</option>
            {departments.map((dept) => <option key={dept} value={dept}>{dept}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="filter-env">Environment</label>
          <select id="filter-env" value={draft.environment ?? ''} onChange={(e) => set('environment', e.target.value)}>
            <option value="">All in my scope</option>
            {environments.map((env) => <option key={env} value={env}>{env}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="filter-band">VPR band</label>
          <select id="filter-band" value={draft.vpr_band ?? ''} onChange={(e) => set('vpr_band', e.target.value)}>
            <option value="">All bands</option>
            {vprBands.map((band) => <option key={band} value={band}>{band}</option>)}
          </select>
        </div>
        {showStatus && (
          <div className="field">
            <label htmlFor="filter-status">Status</label>
            <select id="filter-status" value={draft.status ?? ''} onChange={(e) => set('status', e.target.value)}>
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="accepted">Accepted risk</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor="filter-patch">Patch availability</label>
          <select id="filter-patch" value={draft.patch_status ?? ''} onChange={(e) => set('patch_status', e.target.value)}>
            <option value="">Any</option>
            {patchStatuses.map((status) => (
              <option key={status} value={status}>
                {status === 'available' ? 'Available' : status === 'not_yet_available' ? 'Not yet available' : 'Unknown'}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="filter-threat">Mortgage threat</label>
          <select id="filter-threat" value={draft.threat_flag ?? ''} onChange={(e) => set('threat_flag', e.target.value)}>
            <option value="">Any</option>
            <option value="true">Watchlist match</option>
            <option value="false">No watchlist match</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="filter-kev">CISA KEV</label>
          <select id="filter-kev" value={draft.kev ?? ''} onChange={(e) => set('kev', e.target.value)}>
            <option value="">Any</option>
            <option value="true">In KEV</option>
            <option value="false">Not in KEV</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="filter-from">Seen from</label>
          <input id="filter-from" type="date" value={draft.date_from ?? ''} onChange={(e) => set('date_from', e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="filter-to">Seen to</label>
          <input id="filter-to" type="date" value={draft.date_to ?? ''} onChange={(e) => set('date_to', e.target.value)} />
        </div>
        <div className="field narrow">
          <label htmlFor="filter-cvss-min">CVSS min</label>
          <input
            id="filter-cvss-min" type="number" min={0} max={10} step={0.1} inputMode="decimal"
            value={draft.cvss_min ?? ''} onChange={(e) => set('cvss_min', e.target.value)}
          />
        </div>
        <div className="field narrow">
          <label htmlFor="filter-cvss-max">CVSS max</label>
          <input
            id="filter-cvss-max" type="number" min={0} max={10} step={0.1} inputMode="decimal"
            value={draft.cvss_max ?? ''} onChange={(e) => set('cvss_max', e.target.value)}
          />
        </div>
      </div>
      <div className="filter-actions">
        <span className="muted small" aria-live="polite">
          {activeCount ? `${activeCount} filter${activeCount === 1 ? '' : 's'} active` : 'No filters active — showing your full authorised scope'}
        </span>
        <div className="row gap">
          {activeCount > 0 && <button type="button" className="btn secondary" onClick={reset}>Reset</button>}
          <button type="submit" className="btn primary">Apply filters</button>
        </div>
      </div>
    </form>
  )
}
