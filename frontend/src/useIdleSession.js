import { useEffect } from 'react'
import { fetchCurrentUser } from './api/client'

const idleMs = 15 * 60 * 1000
const events = [
  'pointerdown',
  'pointermove',
  'keydown',
  'wheel',
  'touchstart',
  'touchmove',
  'input',
]

export default function useIdleSession(token, logout) {
  useEffect(() => {
    if (!token) return
    let active = true
    let deadline = Date.now() + idleMs
    let expiry, report
    function check() {
      if (!active) return false
      if (Date.now() >= deadline) {
        active = false
        logout()
        return false
      }
      return true
    }
    function expire() {
      if (check()) expiry = setTimeout(expire, deadline - Date.now())
    }
    function activity(event) {
      if (!event.isTrusted || document.hidden || !check()) return
      deadline = Date.now() + idleMs
      // Batch real interactions only. An untouched page never refreshes the session.
      if (!report)
        report = setTimeout(() => {
          report = null
          if (!check()) return
          fetchCurrentUser(token, () => {
            if (active) logout()
          }).catch(() => {})
        }, 10000)
    }
    expire()
    for (const event of events)
      window.addEventListener(event, activity, { passive: true, capture: true })
    window.addEventListener('pageshow', check)
    document.addEventListener('visibilitychange', check)
    return () => {
      active = false
      clearTimeout(expiry)
      clearTimeout(report)
      for (const event of events) window.removeEventListener(event, activity, true)
      window.removeEventListener('pageshow', check)
      document.removeEventListener('visibilitychange', check)
    }
  }, [token, logout])
}
