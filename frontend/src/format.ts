export function formatDate(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value.length <= 10 ? `${value}T00:00:00Z` : value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' })
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC',
  }) + ' UTC'
}

export function formatScore(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined) return '—'
  return Number(value).toFixed(digits)
}

export function titleCase(value: string | null | undefined): string {
  if (!value) return '—'
  return value.replace(/_/g, ' ').replace(/\b\w/g, (ch) => ch.toUpperCase())
}

export function patchLabel(status: string | null | undefined): string {
  if (status === 'available') return 'Patch available'
  if (status === 'not_yet_available') return 'Not yet available'
  return 'Unknown'
}

export function bandSlug(band: string | null | undefined): string {
  const lower = (band || 'unknown').toLowerCase()
  return ['critical', 'high', 'medium', 'low'].includes(lower) ? lower : 'unknown'
}

export function statusLabel(status: string): string {
  if (status === 'open') return 'Open'
  if (status === 'accepted') return 'Accepted'
  if (status === 'resolved') return 'Resolved'
  return titleCase(status)
}
