import React, { useCallback, useEffect, useState } from 'react'
import {
  fetchCurrentUser,
  fetchHealthStatus,
  getStoredToken,
  logoutUser,
  setStoredToken,
} from './api/client'
import AuthView from './components/AuthView'
import VaultDashboard from './components/VaultDashboard'

export default function App() {
  const [token, setToken] = useState(() => getStoredToken())
  const [user, setUser] = useState(null)
  const [restoring, setRestoring] = useState(() => Boolean(getStoredToken()))
  const [dbStatus, setDbStatus] = useState('checking...')

  const handleLogout = useCallback(() => {
    const activeToken = getStoredToken()
    setStoredToken(null)
    setToken(null)
    setUser(null)
    if (activeToken) {
      logoutUser(activeToken)
    }
  }, [])

  useEffect(() => {
    fetchHealthStatus()
      .then((res) => setDbStatus(res.database || 'connected'))
      .catch(() => setDbStatus('offline'))
  }, [])

  useEffect(() => {
    if (!token) {
      setRestoring(false)
      return
    }
    let active = true
    fetchCurrentUser(token, handleLogout)
      .then((profile) => {
        if (active) {
          setUser(profile)
        }
      })
      .catch(() => {
        if (active) {
          setStoredToken(null)
          setToken(null)
          setUser(null)
        }
      })
      .finally(() => {
        if (active) {
          setRestoring(false)
        }
      })
    return () => {
      active = false
    }
  }, [token, handleLogout])

  function handleAuthenticated(session) {
    setStoredToken(session.access_token)
    setToken(session.access_token)
    setUser(session.user)
  }

  if (restoring) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-[#F7F9FC] text-[#64748B]">
        <p className="text-sm font-medium">Verifying DocuSafe session...</p>
      </main>
    )
  }

  if (!token || !user) {
    return <AuthView onAuthenticated={handleAuthenticated} dbStatus={dbStatus} />
  }

  return (
    <VaultDashboard
      user={user}
      token={token}
      onLogout={handleLogout}
      dbStatus={dbStatus}
    />
  )
}
