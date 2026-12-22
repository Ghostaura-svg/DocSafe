import { passwordHint, validNewPassword } from '../passwordPolicy'
import React, { useState } from 'react'
import PalettePicker from './PalettePicker'
import ConfirmDialog from './ConfirmDialog'
import { KeyRound, UserRound, Trash2 } from 'lucide-react'
import { changePassword, deleteAccount, setStoredToken } from '../api/client'

export default function Profile({ user, token, onSession, onLogout }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)
  const [confirming, setConfirming] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  async function removeAccount(password) {
    setDeleting(true)
    setDeleteError('')
    try {
      await deleteAccount(token, password, onLogout)
    } catch (err) {
      setDeleteError(err.message || 'Account deletion failed.')
      setDeleting(false)
      return
    }
    setStoredToken(null)
    localStorage.removeItem('docusafe.palette.' + user.id)
    if (localStorage.getItem('docusafe.rememberedEmail')?.trim().toLowerCase() === user.email)
      localStorage.removeItem('docusafe.rememberedEmail')
    onLogout()
  }
  async function submit(event) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    setError('')
    setDone(false)
    if (!validNewPassword(fields.get('next'))) return setError(passwordHint)
    if (fields.get('next') !== fields.get('confirm')) return setError('New passwords do not match.')
    setBusy(true)
    try {
      const session = await changePassword(
        token,
        fields.get('current'),
        fields.get('next'),
        onLogout,
      )
      form.reset()
      onSession(session)
      setDone(true)
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="account-grid enter">
      <div className="account-info panel">
        <UserRound />
        <h2>{user.full_name}</h2>
        <p>{user.email}</p>
        <p>
          Member since{' '}
          {new Date(user.created_at).toLocaleDateString(undefined, { dateStyle: 'long' })}
        </p>
        <PalettePicker userId={user.id} />
      </div>
      <div className="account-settings">
        <form
          className="account-form panel"
          onSubmit={submit}
          onChange={() => {
            setDone(false)
            setError('')
          }}
        >
          <h2>Change password</h2>
          <p>{passwordHint} Other sessions will be signed out.</p>
          {['Current password', 'New password', 'Confirm new password'].map((label, i) => (
            <label key={label}>
              {label}
              <input
                name={['current', 'next', 'confirm'][i]}
                required
                type="password"
                autoComplete={i ? 'new-password' : 'current-password'}
                disabled={busy}
              />
            </label>
          ))}
          {error && (
            <p role="alert" className="message error">
              {error}
            </p>
          )}
          {done && (
            <p role="status" className="message">
              Password updated. You’re still signed in here.
            </p>
          )}
          <button className="btn primary" disabled={busy}>
            <KeyRound />
            {busy ? 'Updating…' : 'Update password'}
          </button>
        </form>
        <section className="panel remove-account">
          <h2>Delete account</h2>
          <p>Permanently delete your account and every file in your vault.</p>
          <button
            className="btn"
            type="button"
            disabled={busy || deleting}
            onClick={() => {
              setDeleteError('')
              setConfirming(true)
            }}
          >
            <Trash2 size={18} /> Delete account
          </button>
        </section>
      </div>
      {confirming && (
        <ConfirmDialog
          open
          accountEmail={user.email}
          busy={deleting}
          error={deleteError}
          onCancel={() => setConfirming(false)}
          onConfirm={removeAccount}
        />
      )}
    </section>
  )
}
