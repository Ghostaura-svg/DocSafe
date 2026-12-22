import React, { useEffect, useRef } from 'react'
import { TriangleAlert, Trash2 } from 'lucide-react'

const HOLD_MS = 2000
const holdKey = (key) => key === ' ' || key === 'Enter'

export default function ConfirmDialog({
  open,
  documentName,
  accountEmail,
  error,
  busy,
  onCancel,
  onConfirm,
}) {
  const password = useRef(null)
  const [hasPassword, setHasPassword] = React.useState(false)
  const modal = useRef(null)
  const button = useRef(null)
  const hold = useRef(null)

  function reset() {
    if (!hold.current) return
    cancelAnimationFrame(hold.current.frame)
    hold.current = null
    button.current?.style.removeProperty('--filled')
  }

  useEffect(() => {
    const dialog = modal.current
    if (!open) {
      dialog.close()
      button.current.style.removeProperty('--filled')
      return
    }
    dialog.showModal()
    window.addEventListener('blur', reset)
    document.addEventListener('visibilitychange', reset)
    return () => {
      reset()
      window.removeEventListener('blur', reset)
      document.removeEventListener('visibilitychange', reset)
    }
  }, [open])

  useEffect(() => {
    if (!busy) button.current.style.removeProperty('--filled')
  }, [busy])

  function cancel() {
    reset()
    if (!busy) onCancel()
  }

  function begin(input) {
    if (busy || hold.current || !modal.current.open) return
    const start = performance.now()
    const current = { input }
    hold.current = current
    // Use elapsed time for both the fill and the decision, independent of CSS motion settings.
    function tick() {
      if (hold.current !== current) return
      if (document.hidden || !modal.current?.open) return reset()
      const progress = Math.min(1, (performance.now() - start) / HOLD_MS)
      button.current.style.setProperty('--filled', progress * 100 + '%')
      if (progress < 1) {
        current.frame = requestAnimationFrame(tick)
      } else {
        hold.current = null
        onConfirm(password.current?.value)
      }
    }
    tick()
  }

  function stopPointer(event) {
    if (hold.current?.input === event.pointerId) reset()
  }

  const label = busy ? 'Deleting…' : 'Hold to delete · ' + HOLD_MS / 1000 + 's'
  return (
    <dialog
      ref={modal}
      className="panel delete-dialog"
      aria-labelledby="delete-title"
      aria-describedby="delete-file delete-warning delete-instructions"
      onCancel={(event) => {
        event.preventDefault()
        cancel()
      }}
    >
      <TriangleAlert aria-hidden="true" />
      <h2 id="delete-title">
        {accountEmail ? 'Permanently delete your account?' : 'Permanently delete this file?'}
      </h2>
      <p id="delete-file">
        <bdi>{accountEmail || documentName}</bdi>
      </p>
      <p id="delete-warning">
        {accountEmail ? (
          <>
            You will lose <strong>every file in your vault</strong> and be signed out on all
            devices. Download any files you want to keep first.
          </>
        ) : (
          <>
            This removes the encrypted file from your vault. If this is your only copy, you’ll lose
            it forever.
          </>
        )}{' '}
        <strong>This cannot be undone.</strong>
      </p>
      {accountEmail && (
        <>
          <p className="audit-notice">
            Protected activity logs remain and may include your email, IP address and file names.
          </p>
          <label className="delete-password">
            Current password
            <input
              ref={password}
              type="password"
              autoComplete="current-password"
              maxLength={128}
              required
              disabled={busy}
              onChange={(e) => {
                reset()
                setHasPassword(Boolean(e.target.value))
              }}
            />
          </label>
          {error && (
            <p role="alert" className="message error">
              {error}
            </p>
          )}
        </>
      )}
      <p id="delete-instructions">
        Hold the delete button for {HOLD_MS / 1000} seconds to confirm. Release early to cancel.
      </p>
      <div className="inline">
        <button type="button" className="btn outline" disabled={busy} onClick={cancel}>
          Cancel
        </button>
        <button
          type="button"
          ref={button}
          className="btn hold-delete"
          disabled={busy || (Boolean(accountEmail) && !hasPassword)}
          aria-describedby="delete-instructions"
          onPointerDown={(event) => {
            if (!event.isPrimary || event.button !== 0 || hold.current) return
            event.currentTarget.setPointerCapture(event.pointerId)
            begin(event.pointerId)
          }}
          onPointerMove={(event) => {
            if (hold.current?.input !== event.pointerId) return
            const rect = event.currentTarget.getBoundingClientRect()
            if (
              event.clientX < rect.left ||
              event.clientX > rect.right ||
              event.clientY < rect.top ||
              event.clientY > rect.bottom
            )
              reset()
          }}
          onPointerUp={stopPointer}
          onPointerCancel={stopPointer}
          onLostPointerCapture={stopPointer}
          onContextMenu={(event) => event.preventDefault()}
          onBlur={reset}
          onKeyDown={(event) => {
            if (!holdKey(event.key)) return
            event.preventDefault()
            if (!event.repeat) begin(event.key)
          }}
          onKeyUp={(event) => {
            if (event.key === hold.current?.input) reset()
          }}
        >
          <Trash2 aria-hidden="true" size={18} />
          {label}
          <span className="delete-fill" aria-hidden="true">
            <Trash2 size={18} />
            {label}
          </span>
        </button>
      </div>
    </dialog>
  )
}
