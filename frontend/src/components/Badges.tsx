import { bandSlug, patchLabel, statusLabel } from '../format'

export function StatusBadge({ status }: { status: string }) {
  return <span className={`badge status-${status}`}>{statusLabel(status)}</span>
}

export function BandBadge({ band, score }: { band: string; score?: number | null }) {
  return (
    <span className={`badge band-${bandSlug(band)}`} title={`VPR band: ${band}`}>
      {band}{score !== null && score !== undefined ? ` · ${score.toFixed(1)}` : ''}
    </span>
  )
}

export function PatchBadge({ status }: { status: string }) {
  return <span className={`badge patch-${status}`}>{patchLabel(status)}</span>
}

export function ThreatBadge({ flag, compact = false }: { flag: boolean; compact?: boolean }) {
  if (!flag) return null
  return (
    <span className="badge threat" title="Matches the curated Anubis Mortgage Threat Watchlist">
      {compact ? 'Watchlist' : 'Mortgage threat match'}
    </span>
  )
}

export function KevBadge({ listed }: { listed: boolean }) {
  if (!listed) return null
  return (
    <span className="badge kev" title="Listed in the CISA Known Exploited Vulnerabilities catalog">
      CISA KEV
    </span>
  )
}

export function CvssBadge({ score, version }: { score: number | null; version: string | null }) {
  if (score === null) return <span className="muted">—</span>
  return (
    <span className="cvss" title={`CVSS ${version || ''} base score ${score}`}>
      <strong>{score.toFixed(1)}</strong>
      <span className="muted small"> CVSS {version || ''}</span>
    </span>
  )
}
