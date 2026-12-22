import React, { useState } from 'react'
import { Bot, Lock, Shield, ShieldCheck } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner } from '../components/UI'

export default function AuthPage() {
  const { login, adminLogin, register } = useAuth()
  const [mode, setMode] = useState('login') // 'login' | 'register' | 'admin'
  const [fullName, setFullName] = useState('')
  const [organization, setOrganization] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      if (mode === 'login') {
        await login(email, password)
      } else if (mode === 'admin') {
        await adminLogin(email, password)
      } else {
        await register(fullName, email, password, organization)
      }
    } catch (err) {
      setError(err.message || 'Authentication failed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen bg-navy-950 cyber-grid flex items-center justify-center p-4">
      <div className="w-full max-w-4xl grid md:grid-cols-2 rounded-2xl overflow-hidden border border-navy-700 bg-navy-900 shadow-2xl">
        {/* Left brand panel */}
        <div className="p-8 sm:p-10 bg-gradient-to-br from-navy-850 via-navy-900 to-navy-950 border-b md:border-b-0 md:border-r border-navy-700 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-3 mb-8">
              <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
                <Bot className="w-6 h-6 text-white" />
              </div>
              <div>
                <h1 className="text-xl font-bold tracking-tight text-white">AI AGENT HUNTER</h1>
                <p className="text-xs text-cyan-400 tracking-wider uppercase font-medium">
                  Discover. Monitor. Detect. Secure.
                </p>
              </div>
            </div>

            <h2 className="text-2xl font-bold text-white leading-snug">
              24/7 AI Threat Watchdog &amp; Security Intelligence
            </h2>
            <p className="text-sm text-slate-400 mt-3 leading-relaxed">
              Continuously tracks public AI vulnerabilities (NVD, GitHub Advisories, CISA KEV), discovers public MCP/A2A agents, and performs safe defensive assessments across websites, code, and AI systems.
            </p>
          </div>

          <div className="mt-8 space-y-3 text-xs text-slate-400">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>Single-admin security model — public sign-ups are standard users only</span>
            </div>
            <div className="flex items-center gap-2.5">
              <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>SMTP email alerts dispatched exclusively to the administrator</span>
            </div>
          </div>
        </div>

        {/* Right form panel */}
        <div className="p-8 sm:p-10 flex flex-col justify-center">
          <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-navy-950 border border-navy-700 mb-6">
            <button
              type="button"
              onClick={() => { setMode('login'); setError('') }}
              className={`py-2 rounded-md text-xs font-medium transition-colors ${
                mode === 'login' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30' : 'text-slate-400 hover:text-white'
              }`}
            >
              User Login
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError('') }}
              className={`py-2 rounded-md text-xs font-medium transition-colors ${
                mode === 'register' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30' : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign Up
            </button>
            <button
              type="button"
              onClick={() => { setMode('admin'); setError('') }}
              className={`py-2 rounded-md text-xs font-medium transition-colors flex items-center justify-center gap-1 ${
                mode === 'admin' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'text-slate-400 hover:text-amber-300'
              }`}
            >
              <Shield className="w-3 h-3" /> Admin
            </button>
          </div>

          {mode === 'admin' && (
            <div className="mb-4 p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2">
              <Shield className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              <span>
                <strong>Special Administrator Portal.</strong> Only the single configured platform owner account may sign in here.
              </span>
            </div>
          )}

          <ErrorBanner message={error} onDismiss={() => setError('')} />

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                  <input
                    required
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">Organization (Optional)</label>
                  <input
                    type="text"
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Your Team"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                {mode === 'admin' ? 'Administrator Email' : 'Email Address'}
              </label>
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder={mode === 'admin' ? 'admin@yourdomain.com' : 'user@company.com'}
                className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
              <input
                required
                minLength={mode === 'register' ? 8 : 1}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter your password'}
                className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <button
              type="submit"
              disabled={busy}
              className={`w-full py-2.5 rounded-lg text-white font-semibold text-sm shadow-lg disabled:opacity-60 transition-all ${
                mode === 'admin'
                  ? 'bg-gradient-to-r from-amber-500 to-orange-600 hover:from-amber-400 hover:to-orange-500 shadow-amber-500/20'
                  : 'bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 shadow-cyan-500/20'
              }`}
            >
              {busy
                ? 'Authenticating...'
                : mode === 'admin'
                  ? 'Sign In as Administrator'
                  : mode === 'login'
                    ? 'Sign In'
                    : 'Create Standard User Account'}
            </button>
          </form>

          <p className="text-[11px] text-slate-500 mt-5 text-center">
            {mode === 'register'
              ? 'Public registration always creates a standard user account. Admin privileges cannot be self-assigned.'
              : mode === 'admin'
                ? 'Configured via ADMIN_EMAIL and ADMIN_PASSWORD environment variables.'
                : 'Database enforces a strict maximum of one administrator account.'}
          </p>
        </div>
      </div>
    </div>
  )
}
