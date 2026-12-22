import React, { useCallback, useEffect, useState } from 'react'
import {
  fetchCurrentUser,
  fetchHealthStatus,
  getStoredToken,
  logoutUser,
  setStoredToken,
} from './api/client'
import { applyPalette } from './components/PalettePicker'
import useIdleSession from './useIdleSession'
import Welcome from './components/Welcome'
import AuthView from './components/AuthView'
import VaultDashboard from './components/VaultDashboard'

export default function App() {
  const [screen, setScreen] = useState(() => (location.pathname === '/' ? 'welcome' : 'login'))
  const [destination, setDestination] = useState('vault')

  function navigate(page, target = destination) {
    const switchingForms =
      ['login', 'register'].includes(screen) && ['login', 'register'].includes(page)
    setDestination(page === 'welcome' ? 'vault' : target)
    if (location.pathname !== '/') window.history.replaceState(null, '', '/')
    setScreen(page)
    if (!switchingForms) window.scrollTo({ top: 0, behavior: 'instant' })
  }

  const [token, setToken] = useState(() => getStoredToken())
  const [user, setUser] = useState(null)
  React.useLayoutEffect(() => applyPalette(user?.id), [user?.id])
  const [restoring, setRestoring] = useState(() => Boolean(getStoredToken()))
  const [dbStatus, setDbStatus] = useState('checking...')

  const handleLogout = useCallback(() => {
    const activeToken = getStoredToken()
    setStoredToken(null)
    setToken(null)
    setUser(null)
    setDestination('vault')
    setScreen('welcome')
    if (activeToken) {
      logoutUser(activeToken)
    }
  }, [])

  useIdleSession(token, handleLogout)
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
    fetchCurrentUser(token, () => {
      if (active) handleLogout()
    })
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
    window.scrollTo({ top: 0, behavior: 'instant' })
  }

  if (restoring) {
    return (
      <main className="restoring">
        <p className="eyebrow">Verifying DocuSafe session...</p>
      </main>
    )
  }

  if (!token || !user) {
    if (screen === 'welcome') return <Welcome navigate={navigate} />
    return (
      <AuthView
        mode={screen}
        navigate={navigate}
        onAuthenticated={handleAuthenticated}
        dbStatus={dbStatus}
      />
    )
  }

  return (
    <VaultDashboard
      onSession={handleAuthenticated}
      initialSection={destination}
      user={user}
      token={token}
      onLogout={handleLogout}
      dbStatus={dbStatus}
    />
  )
}
