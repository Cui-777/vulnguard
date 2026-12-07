import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { authApi } from '../api/endpoints'
import { ApiError, setUnauthorizedHandler } from '../api/client'
import type { SessionPayload } from '../api/types'

const WORKSPACE_STORAGE_KEY = 'vulnguard.workspace'

interface AuthState {
  session: SessionPayload | null
  loading: boolean
  error: string | null
  login: (email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  clearSession: () => void
  refresh: () => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const [session, setSession] = useState<SessionPayload | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const resetClientState = useCallback(() => {
    setSession(null)
    queryClient.clear()
    try {
      localStorage.removeItem(WORKSPACE_STORAGE_KEY)
    } catch {
      // ignore storage errors
    }
  }, [queryClient])

  const refresh = useCallback(async () => {
    try {
      const payload = await authApi.session()
      setSession(payload)
      setError(null)
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthorized) {
        resetClientState()
      } else {
        setError(err instanceof Error ? err.message : String(err))
      }
    } finally {
      setLoading(false)
    }
  }, [resetClientState])

  useEffect(() => {
    void refresh()
  }, [refresh])

  // 任何接口返回 401 时统一清空会话与缓存，由路由守卫跳回登录页
  useEffect(() => {
    setUnauthorizedHandler(() => resetClientState())
    return () => setUnauthorizedHandler(() => undefined)
  }, [resetClientState])

  const login = useCallback(async (email: string, password: string) => {
    setError(null)
    queryClient.clear()
    try {
      localStorage.removeItem(WORKSPACE_STORAGE_KEY)
    } catch {
      // ignore storage errors
    }
    await authApi.login(email, password)
    const payload = await authApi.session()
    setSession(payload)
  }, [queryClient])

  const logout = useCallback(async () => {
    try {
      await authApi.logout()
    } finally {
      resetClientState()
    }
  }, [resetClientState])

  const clearSession = useCallback(() => {
    resetClientState()
  }, [resetClientState])

  const value = useMemo<AuthState>(
    () => ({ session, loading, error, login, logout, clearSession, refresh }),
    [session, loading, error, login, logout, clearSession, refresh],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) throw new Error('useAuth 必须在 AuthProvider 内部使用')
  return context
}
