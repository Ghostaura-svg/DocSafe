import React, { useState } from 'react'
import { loginUser, registerUser } from '../api/client'
import {
  AlertCircleIcon,
  CheckCircleIcon,
  EyeIcon,
  EyeOffIcon,
  LockIcon,
  ShieldCheckIcon,
} from './Icons'

export default function AuthView({ onAuthenticated, dbStatus }) {
  const [mode, setMode] = useState('login')
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  function switchMode(nextMode) {
    setMode(nextMode)
    setError('')
    setNotice('')
    setConfirmPassword('')
  }

  async function handleSubmit(event) {
    event.preventDefault()
    setError('')
    setNotice('')

    if (mode === 'register') {
      if (fullName.trim().length < 2) {
        setError('Please enter your full name (at least 2 characters).')
        return
      }
      if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
        setError('Password must be at least 8 characters and include a letter and a number.')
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
      onAuthenticated(session)
    } catch (err) {
      setError(err.message || 'Authentication failed.')
    } finally {
      setLoading(false)
    }
  }

  const isConnected = dbStatus === 'connected'

  return (
    <div className="min-h-screen bg-[#F7F9FC] text-[#172033] flex items-center justify-center px-4 py-10">
      <div className="mx-auto w-full max-w-5xl grid gap-10 lg:grid-cols-12 items-center">
        {/* Left Brand & Security Overview */}
        <div className="lg:col-span-6 space-y-6">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-[#2563EB] text-white shadow-sm">
              <ShieldCheckIcon className="h-6 w-6" />
            </div>
            <div>
              <span className="text-xl font-bold tracking-tight text-[#172033]">DocuSafe</span>
              <span className="ml-2 inline-flex items-center rounded-md bg-[#0F9D8A]/10 px-2 py-0.5 text-xs font-medium text-[#0F9D8A]">
                Secure Vault
              </span>
            </div>
          </div>

          <div className="space-y-3">
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#172033] leading-snug">
              Your documents. Protected with confidence.
            </h1>
            <p className="text-sm sm:text-base leading-relaxed text-[#64748B]">
              Store, manage, and retrieve your important documents through a secure encrypted vault.
            </p>
          </div>

          <ul className="space-y-3.5 pt-1">
            <li className="flex items-center gap-3 text-sm text-[#172033]">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#0F9D8A]/10 text-[#0F9D8A]">
                <LockIcon className="h-4 w-4" />
              </span>
              <span>AES-256-GCM document encryption.</span>
            </li>
            <li className="flex items-center gap-3 text-sm text-[#172033]">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#2563EB]/10 text-[#2563EB]">
                <ShieldCheckIcon className="h-4 w-4" />
              </span>
              <span>Secure account authentication.</span>
            </li>
            <li className="flex items-center gap-3 text-sm text-[#172033]">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[#0F9D8A]/10 text-[#0F9D8A]">
                <CheckCircleIcon className="h-4 w-4" />
              </span>
              <span>Private document access.</span>
            </li>
          </ul>

          <div className="inline-flex items-center gap-2 rounded-full border border-[#E2E8F0] bg-white px-3.5 py-1.5 text-xs text-[#64748B] shadow-sm">
            <span
              className={`h-2 w-2 rounded-full ${
                isConnected ? 'bg-[#16A34A]' : 'bg-amber-500'
              }`}
            />
            <span>
              Service status:{' '}
              <strong className="font-medium text-[#172033]">
                {isConnected ? 'API & PostgreSQL connected' : dbStatus}
              </strong>
            </span>
          </div>
        </div>

        {/* Right Authentication Card */}
        <div className="lg:col-span-6">
          <div className="mx-auto w-full max-w-md rounded-2xl border border-[#E2E8F0] bg-white p-6 sm:p-8 shadow-sm">
            <div className="mb-6">
              <h2 className="text-xl font-semibold text-[#172033]">
                {mode === 'login' ? 'Sign in to your vault' : 'Create your DocuSafe account'}
              </h2>
              <p className="mt-1 text-sm text-[#64748B]">
                {mode === 'login'
                  ? 'Enter your credentials to access your encrypted documents.'
                  : 'Register a private account to start encrypting documents.'}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="mb-4 flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-[#DC2626]"
              >
                <AlertCircleIcon className="h-4 w-4 mt-0.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="mb-4 flex items-start gap-2.5 rounded-xl border border-green-200 bg-green-50 px-3.5 py-3 text-sm text-[#16A34A]"
              >
                <CheckCircleIcon className="h-4 w-4 mt-0.5 shrink-0" />
                <span>{notice}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === 'register' && (
                <div>
                  <label
                    htmlFor="auth-fullname"
                    className="block text-xs font-semibold uppercase tracking-wide text-[#64748B] mb-1.5"
                  >
                    Full Name
                  </label>
                  <input
                    id="auth-fullname"
                    type="text"
                    required
                    minLength={2}
                    maxLength={120}
                    autoComplete="name"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Abdur Rehman"
                    className="w-full rounded-xl border border-[#E2E8F0] bg-white px-3.5 py-2.5 text-sm text-[#172033] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                  />
                </div>
              )}

              <div>
                <label
                  htmlFor="auth-email"
                  className="block text-xs font-semibold uppercase tracking-wide text-[#64748B] mb-1.5"
                >
                  Email Address
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="w-full rounded-xl border border-[#E2E8F0] bg-white px-3.5 py-2.5 text-sm text-[#172033] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                />
              </div>

              <div>
                <label
                  htmlFor="auth-password"
                  className="block text-xs font-semibold uppercase tracking-wide text-[#64748B] mb-1.5"
                >
                  Password
                </label>
                <div className="relative">
                  <input
                    id="auth-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={mode === 'register' ? 8 : 1}
                    maxLength={128}
                    autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      mode === 'register'
                        ? 'At least 8 characters (letters + numbers)'
                        : 'Enter your password'
                    }
                    className="w-full rounded-xl border border-[#E2E8F0] bg-white pl-3.5 pr-11 py-2.5 text-sm text-[#172033] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] hover:text-[#172033]"
                  >
                    {showPassword ? <EyeOffIcon className="h-4 w-4" /> : <EyeIcon className="h-4 w-4" />}
                  </button>
                </div>
                {mode === 'register' && (
                  <p className="mt-1.5 text-xs text-[#64748B]">
                    Must be at least 8 characters with one letter and one number.
                  </p>
                )}
              </div>

              {mode === 'register' && (
                <div>
                  <label
                    htmlFor="auth-confirm-password"
                    className="block text-xs font-semibold uppercase tracking-wide text-[#64748B] mb-1.5"
                  >
                    Confirm Password
                  </label>
                  <div className="relative">
                    <input
                      id="auth-confirm-password"
                      type={showConfirmPassword ? 'text' : 'password'}
                      required
                      minLength={8}
                      maxLength={128}
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter your password"
                      className="w-full rounded-xl border border-[#E2E8F0] bg-white pl-3.5 pr-11 py-2.5 text-sm text-[#172033] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((prev) => !prev)}
                      aria-label={showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                      className="absolute inset-y-0 right-0 flex items-center px-3 text-[#64748B] hover:text-[#172033]"
                    >
                      {showConfirmPassword ? (
                        <EyeOffIcon className="h-4 w-4" />
                      ) : (
                        <EyeIcon className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full rounded-xl bg-[#2563EB] py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-60 transition"
              >
                {loading
                  ? mode === 'register'
                    ? 'Creating Account...'
                    : 'Signing In...'
                  : mode === 'register'
                    ? 'Create Account'
                    : 'Sign In'}
              </button>
            </form>

            <div className="mt-6 border-t border-[#E2E8F0] pt-5 text-center text-sm text-[#64748B]">
              {mode === 'login' ? (
                <>
                  Don&apos;t have a vault account?{' '}
                  <button
                    type="button"
                    onClick={() => switchMode('register')}
                    className="font-semibold text-[#2563EB] hover:underline"
                  >
                    Create Account
                  </button>
                </>
              ) : (
                <>
                  Already have an account?{' '}
                  <button
                    type="button"
                    onClick={() => switchMode('login')}
                    className="font-semibold text-[#2563EB] hover:underline"
                  >
                    Sign In
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
