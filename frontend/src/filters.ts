import { useCallback, useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'
import type { FindingFilters } from './types'

const KEYS: (keyof FindingFilters)[] = [
  'date_from', 'date_to', 'department', 'environment', 'vpr_band', 'cvss_min', 'cvss_max',
  'patch_status', 'threat_flag', 'kev', 'status', 'q', 'asset_id',
]

export function useFilterParams(): [FindingFilters, (next: FindingFilters) => void] {
  const [searchParams, setSearchParams] = useSearchParams()
  const search = searchParams.toString()
  const filters = useMemo(() => {
    const parsed = new URLSearchParams(search)
    const next: FindingFilters = {}
    for (const key of KEYS) {
      const value = parsed.get(key)
      if (value !== null && value !== '') (next as Record<string, string>)[key] = value
    }
    return next
  }, [search])
  const update = useCallback((next: FindingFilters) => {
    const params = new URLSearchParams()
    for (const key of KEYS) {
      const value = next[key]
      if (value !== undefined && value !== null && String(value).trim() !== '') {
        params.set(key, String(value).trim())
      }
    }
    setSearchParams(params, { replace: false })
  }, [setSearchParams])
  return [filters, update]
}
