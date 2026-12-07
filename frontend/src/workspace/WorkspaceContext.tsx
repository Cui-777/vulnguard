import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { workspaceApi } from '../api/endpoints'
import type { Workspace } from '../api/types'

const STORAGE_KEY = 'vulnguard.workspace'

interface WorkspaceState {
  workspaces: Workspace[]
  current: Workspace | null
  loading: boolean
  error: string | null
  select: (name: string) => void
  reload: () => Promise<void>
  isReadonly: boolean
}

const WorkspaceContext = createContext<WorkspaceState | null>(null)

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [currentName, setCurrentName] = useState<string | null>(
    () => localStorage.getItem(STORAGE_KEY),
  )
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const reload = useCallback(async () => {
    setLoading(true)
    try {
      const result = await workspaceApi.list()
      setWorkspaces(result.rows)
      setError(null)
      setCurrentName((previous) => {
        if (previous && result.rows.some((ws) => ws.name === previous)) return previous
        return result.rows[0]?.name ?? null
      })
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void reload()
  }, [reload])

  const select = useCallback((name: string) => {
    setCurrentName(name)
  }, [])

  useEffect(() => {
    if (currentName === null) localStorage.removeItem(STORAGE_KEY)
    else localStorage.setItem(STORAGE_KEY, currentName)
  }, [currentName])

  const current = useMemo(
    () => workspaces.find((ws) => ws.name === currentName) ?? null,
    [workspaces, currentName],
  )

  const value = useMemo<WorkspaceState>(
    () => ({
      workspaces,
      current,
      loading,
      error,
      select,
      reload,
      isReadonly: Boolean(current?.readonly),
    }),
    [workspaces, current, loading, error, select, reload],
  )

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>
}

export function useWorkspace() {
  const context = useContext(WorkspaceContext)
  if (!context) throw new Error('useWorkspace 必须在 WorkspaceProvider 内部使用')
  return context
}
