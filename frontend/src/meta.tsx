import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { api } from './api'
import type { Meta } from './types'

const MetaContext = createContext<Meta | null>(null)

export function MetaProvider({ children }: { children: ReactNode }) {
  const [meta, setMeta] = useState<Meta | null>(null)
  useEffect(() => {
    let cancelled = false
    api<Meta>('/api/meta').then((payload) => { if (!cancelled) setMeta(payload) }).catch(() => undefined)
    return () => { cancelled = true }
  }, [])
  return <MetaContext.Provider value={meta}>{children}</MetaContext.Provider>
}

export function useMeta(): Meta | null {
  return useContext(MetaContext)
}

export const FALLBACK_DEPARTMENTS = ['IT', 'PowerBI', 'HR', 'SalesUseDevices', 'EntraDevices', 'ComplianceDevices']
export const FALLBACK_ENVIRONMENTS = ['Production', 'Staging', 'Development']
