import { passwordHint, validNewPassword } from '../passwordPolicy'
import SiteHeader from './SiteHeader'
import React, { useRef, useState } from 'react'
import { loginUser, registerUser } from '../api/client'
import { ArrowLeft, Eye, EyeOff, Mail, UserRound, CircleHelp } from 'lucide-react'
import { Brand } from './Welcome'
import './auth.css'

export default function AuthView({ mode, navigate, onAuthenticated, dbStatus }) {
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState(() => localStorage.getItem('docusafe.rememberedEmail') || '')
  const [remember, setRemember] = useState(Boolean(email))
  const [help, setHelp] = useState(false)
  const [phase, setPhase] = useState('')
  const firstField = useRef(null)
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [retryAt, setRetryAt] = useState(0)
  const [secondsLeft, setRemaining] = useState(0)
  const [lockedEmail, setLockedEmail] = useState('')
  const remaining = lockedEmail === email.trim().toLowerCase() ? secondsLeft : 0
  React.useEffect(() => {
    if (!retryAt) return
    const timer = setInterval(() => {
      const left = Math.max(0, Math.ceil((retryAt - Date.now()) / 1000))
      setRemaining(left)
      if (!left) setRetryAt(0)
    }, 250)
    return () => clearInterval(timer)
  }, [retryAt])
  const [notice, setNotice] = useState('')

  const register = mode === 'register'

  // Only exchange the content when the translating panel covers the whole form.
  function advanceWipe() {
    if (phase === 'reveal') {
      setPhase('')
      if (window.matchMedia('(pointer:fine)').matches)
        firstField.current?.focus({ preventScroll: true })
      return
    }
    if (phase !== 'cover') return
    setPhase('reveal')
    navigate(register ? 'login' : 'register')
    setHelp(false)
    setShowPassword(false)
    setShowConfirmPassword(false)
    setPassword('')
    setError('')
    setNotice('')
    setConfirmPassword('')
  }

  async function handleSubmit(event) {
    event.preventDefault()
    if (phase || loading || (!register && remaining)) return
    setError('')
    setNotice('')

    if (mode === 'register') {
      if (fullName.trim().length < 2) {
        setError('Please enter your full name (at least 2 characters).')
        return
      }
      if (!validNewPassword(password)) {
        setError(passwordHint)
        return
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.')
        return
      }
    }

    setLoading(true)
    try {
      if (mode === 'register') {
        await registerUser({
          full_name: fullName.trim(),
          email: email.trim(),
          password,
        })
        setNotice('Account created successfully. Signing you into your vault...')
      }
      const session = await loginUser({ email: email.trim(), password })
      if (!register && remember) localStorage.setItem('docusafe.rememberedEmail', email.trim())
      onAuthenticated(session)
    } catch (err) {
      if (!register && err.retryAfter) {
        setLockedEmail(email.trim().toLowerCase())
        setRemaining(err.retryAfter)
        setRetryAt(Date.now() + err.retryAfter * 1000)
      } else setError(err.message || 'Authentication failed.')
    } finally {
      setLoading(false)
    }
  }

  function passwordField(confirm = false) {
    const visible = confirm ? showConfirmPassword : showPassword
    const toggle = confirm ? setShowConfirmPassword : setShowPassword
    const update = confirm ? setConfirmPassword : setPassword
    const label = confirm ? 'Confirm password' : 'Password'
    return (
      <div className="auth-line">
        <input
          id={confirm ? 'confirmation' : 'password'}
          required
          type={visible ? 'text' : 'password'}
          autoComplete={register ? 'new-password' : 'current-password'}
          value={confirm ? confirmPassword : password}
          onChange={(e) => update(e.target.value)}
          placeholder=" "
        />
        <label htmlFor={confirm ? 'confirmation' : 'password'}>{label}</label>
        <button
          type="button"
          className="visibility"
          onClick={() => toggle(!visible)}
          aria-label={(visible ? 'Hide ' : 'Show ') + label.toLowerCase()}
        >
          {visible ? <EyeOff /> : <Eye />}
        </button>
      </div>
    )
  }
  return (
    <main className={'auth-page ' + (register ? 'register' : 'login')}>
      <SiteHeader>
        <Brand onClick={() => navigate('welcome')} />
        <button className="back" onClick={() => navigate('welcome')}>
          <ArrowLeft /> Back home
        </button>
      </SiteHeader>
      <section className={'auth-shell ' + phase}>
        <div className="auth-blade" onAnimationEnd={advanceWipe} aria-hidden="true" />
        <div className="auth-info">
          <span>DocuSafe</span>
          <h2>
            {register ? 'Make it' : 'Welcome'}
            <br />
            <em>{register ? 'yours.' : 'back.'}</em>
          </h2>
          <p>
            {register
              ? 'Keep your files together and see how AES protects them.'
              : 'Access your files and see the latest activity in your vault.'}
          </p>
        </div>
        <div className="auth-fields">
          <form onSubmit={handleSubmit} aria-busy={loading}>
            <h1>{register ? 'Create account' : 'Sign in'}</h1>
            {register && (
              <div className="auth-line">
                <input
                  ref={firstField}
                  id="full-name"
                  autoComplete="name"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder=" "
                />
                <label htmlFor="full-name">Full name</label>
                <UserRound />
              </div>
            )}
            <div className="auth-line">
              <input
                ref={register ? null : firstField}
                id="email"
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder=" "
              />
              <label htmlFor="email">Email address</label>
              {register ? <Mail /> : <UserRound />}
            </div>
            {passwordField()}
            {register ? (
              <>
                <small>{passwordHint}</small>
                {passwordField(true)}
              </>
            ) : (
              <>
                <div className="auth-options">
                  <label>
                    <input
                      type="checkbox"
                      checked={remember}
                      onChange={(e) => {
                        setRemember(e.target.checked)
                        if (!e.target.checked) localStorage.removeItem('docusafe.rememberedEmail')
                      }}
                    />
                    Remember email
                  </label>
                  <button type="button" aria-expanded={help} onClick={() => setHelp(!help)}>
                    Sign-in help
                  </button>
                </div>
                {help && (
                  <p className="auth-help">
                    <CircleHelp />
                    Use the email you registered with. Passwords are case-sensitive. Use the eye
                    icon to check what you typed.
                  </p>
                )}
              </>
            )}
            {!register && remaining > 0 && (
              <p className="message error" role="alert">
                Too many attempts. Sign-in is temporarily locked.
              </p>
            )}
            {error && (
              <p className="message error" role="alert">
                {error}
              </p>
            )}
            {notice && (
              <p className="message" role="status">
                {notice}
              </p>
            )}
            {dbStatus === 'offline' && <p className="status warning">Vault service offline</p>}
            <button className="btn auth-submit" disabled={loading || (!register && remaining > 0)}>
              {!register && remaining > 0
                ? 'Try again in ' + remaining + 's'
                : loading
                  ? 'Please wait…'
                  : register
                    ? 'Create account'
                    : 'Sign in'}
            </button>
            <p className="auth-alt">
              {register ? 'Already have an account?' : 'New to DocuSafe?'}{' '}
              <button
                type="button"
                disabled={loading}
                onClick={() => {
                  if (!phase) setPhase('cover')
                }}
              >
                {register ? 'Sign in' : 'Create an account'}
              </button>
            </p>
          </form>
        </div>
      </section>
    </main>
  )
}
