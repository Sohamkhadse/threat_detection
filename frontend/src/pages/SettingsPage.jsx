import React, { useEffect, useState } from 'react'
import { CheckCircle2, Mail, RefreshCw, Save, Shield, Terminal, Trash2, Users } from 'lucide-react'
import { apiRequest, formatDateTime } from '../api'
import {
  ErrorBanner,
  LoadingSpinner,
  PageHeader,
  Panel,
  StatusBadge,
  SuccessBanner,
} from '../components/UI'

export default function SettingsPage() {
  const [data, setData] = useState(null)
  const [auditLogs, setAuditLogs] = useState([])
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(true)
  const [testing, setTesting] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testingEmail, setTestingEmail] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [form, setForm] = useState({
    LLM_PROVIDER: 'gemini',
    LLM_MODEL: 'gemini-2.5-flash',
    GEMINI_API_KEY: '',
    OPENAI_API_KEY: '',
    ANTHROPIC_API_KEY: '',
    OLLAMA_BASE_URL: 'http://127.0.0.1:11434',
    GITHUB_TOKEN: '',
    SERPER_API_KEY: '',
    SHODAN_API_KEY: '',
    ZAP_API_URL: '',
    ZAP_API_KEY: '',
    SMTP_HOST: '',
    SMTP_PORT: '587',
    SMTP_USER: '',
    SMTP_PASSWORD: '',
    SMTP_FROM: '',
    ALERT_EMAIL_TO: '',
    RESEND_API_KEY: '',
    BREVO_API_KEY: '',
  })

  const load = async (verify = false) => {
    setError('')
    if (verify) setTesting(true)
    try {
      const [intRes, logRes, usrRes] = await Promise.all([
        apiRequest(`/api/settings/integrations?verify=${verify}`),
        apiRequest('/api/audit-logs?limit=40'),
        apiRequest('/api/auth/admin/users'),
      ])
      setData(intRes)
      setAuditLogs(logRes.items || [])
      setUsers(usrRes.items || [])
      setForm((prev) => ({
        ...prev,
        LLM_PROVIDER: intRes.llm_provider || 'gemini',
        LLM_MODEL: intRes.llm_model || 'gemini-2.5-flash',
        OLLAMA_BASE_URL: intRes.config_preview?.OLLAMA_BASE_URL || 'http://127.0.0.1:11434',
        ZAP_API_URL: intRes.config_preview?.ZAP_API_URL || '',
        SMTP_HOST: intRes.config_preview?.SMTP_HOST || '',
        SMTP_PORT: intRes.config_preview?.SMTP_PORT || '587',
        SMTP_USER: intRes.config_preview?.SMTP_USER || '',
        SMTP_FROM: intRes.config_preview?.SMTP_FROM || '',
        ALERT_EMAIL_TO: intRes.config_preview?.ALERT_EMAIL_TO || '',
      }))
      if (verify) setSuccess('Live connectivity checks completed.')
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
      setTesting(false)
    }
  }

  const handleDeleteUser = async (id, email) => {
    if (!window.confirm(`Remove standard user '${email}'?`)) return
    setError('')
    try {
      await apiRequest(`/api/auth/admin/users/${id}`, { method: 'DELETE' })
      setSuccess(`Removed user ${email}.`)
      await load(false)
    } catch (err) {
      setError(err.message)
    }
  }

  const handleTestEmail = async () => {
    setError('')
    setSuccess('')
    setTestingEmail(true)
    try {
      const res = await apiRequest('/api/watchdog/test-email', { method: 'POST' })
      if (res.sent) setSuccess(res.detail)
      else setError(res.detail)
    } catch (err) {
      setError(err.message)
    } finally {
      setTestingEmail(false)
    }
  }

  useEffect(() => {
    load(false)
  }, [])

  const handleSave = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setSaving(true)
    try {
      const payload = {}
      Object.entries(form).forEach(([k, v]) => {
        if (v !== '') payload[k] = v
      })
      const res = await apiRequest('/api/settings/integrations', {
        method: 'PUT',
        body: payload,
      })
      setData(res)
      setSuccess(`Saved integration configuration (${res.updated_keys?.join(', ') || 'no changes'}). Click 'Test Live Connections' to verify.`)
      // Clear secret fields from UI state after saving
      setForm((prev) => ({
        ...prev,
        GEMINI_API_KEY: '',
        OPENAI_API_KEY: '',
        ANTHROPIC_API_KEY: '',
        GITHUB_TOKEN: '',
        SERPER_API_KEY: '',
        SHODAN_API_KEY: '',
        ZAP_API_KEY: '',
        SMTP_PASSWORD: '',
        RESEND_API_KEY: '',
        BREVO_API_KEY: '',
      }))
    } catch (err) {
      setError(err.message)
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <LoadingSpinner label="Checking API integrations and installed scanners..." />

  return (
    <div>
      <PageHeader
        title="Settings & API Integrations"
        subtitle="Manage real external API keys, verify live connectivity, and inspect installed local security scanners."
        actions={
          <button
            onClick={() => load(true)}
            disabled={testing}
            className="px-4 py-2 rounded-lg bg-navy-800 border border-cyan-500/40 text-cyan-300 text-sm font-medium flex items-center gap-2 disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 ${testing ? 'animate-spin' : ''}`} />
            {testing ? 'Testing Connections...' : 'Test Live Connections'}
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {/* External API Integrations Status */}
      <Panel className="p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400" /> External API Integration Status
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {(data?.integrations || []).map((intg) => (
            <div key={intg.id} className="p-3.5 rounded-lg bg-navy-950 border border-navy-700/80 text-xs">
              <div className="flex items-start justify-between gap-2 mb-1.5">
                <div>
                  <div className="font-semibold text-white">{intg.name}</div>
                  <div className="text-[10px] text-slate-500 uppercase">{intg.category}</div>
                </div>
                <StatusBadge status={intg.status} />
              </div>
              <p className="text-slate-400 leading-relaxed">{intg.detail}</p>
              <div className="mt-2 text-[10px] font-mono text-slate-500">
                Env: {intg.required_env}
                {intg.masked_key ? ` · Saved: ${intg.masked_key}` : ''}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {/* Installed CLI Scanners */}
      <Panel className="p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
          <Terminal className="w-4 h-4 text-cyan-400" /> Local Security Scanner Binaries
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(data?.cli_scanners || []).map((sc) => (
            <div key={sc.name} className="p-3 rounded-lg bg-navy-950 border border-navy-700/80 flex items-center justify-between gap-3 text-xs">
              <div className="min-w-0">
                <div className="font-semibold text-white font-mono">{sc.name}</div>
                <div className="text-slate-400 mt-0.5">{sc.purpose}</div>
                {sc.path && <div className="text-[10px] text-slate-500 font-mono truncate mt-0.5">{sc.path}</div>}
              </div>
              <StatusBadge status={sc.status} />
            </div>
          ))}
        </div>
      </Panel>

      {/* API Configuration Form */}
      <Panel className="p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-1">Configure API Credentials</h2>
        <p className="text-xs text-slate-400 mb-4">
          Leave secret fields blank to keep existing values. Keys are stored in MongoDB overrides or can be configured directly via <code>.env</code>.
        </p>
        <form onSubmit={handleSave} className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block text-slate-300 mb-1">Active LLM Provider</label>
            <select value={form.LLM_PROVIDER} onChange={(e) => setForm({ ...form, LLM_PROVIDER: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-white">
              <option value="gemini">Google Gemini</option>
              <option value="openai">OpenAI</option>
              <option value="anthropic">Anthropic Claude</option>
              <option value="ollama">Ollama (Local)</option>
            </select>
          </div>
          <div>
            <label className="block text-slate-300 mb-1">LLM Model Name</label>
            <input value={form.LLM_MODEL} onChange={(e) => setForm({ ...form, LLM_MODEL: e.target.value })} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-white" />
          </div>
          {[
            ['GEMINI_API_KEY', 'Gemini API Key'],
            ['OPENAI_API_KEY', 'OpenAI API Key'],
            ['ANTHROPIC_API_KEY', 'Anthropic API Key'],
            ['GITHUB_TOKEN', 'GitHub Token (raises rate limit to 5,000/hr)'],
            ['SERPER_API_KEY', 'Serper Web Search API Key'],
            ['SHODAN_API_KEY', 'Shodan API Key'],
            ['ZAP_API_URL', 'OWASP ZAP Daemon URL (e.g. http://127.0.0.1:8080)'],
            ['ZAP_API_KEY', 'OWASP ZAP API Key'],
            ['OLLAMA_BASE_URL', 'Ollama Base URL'],
            ['SMTP_HOST', 'SMTP Host (e.g. smtp.gmail.com)'],
            ['SMTP_PORT', 'SMTP Port (587 or 465)'],
            ['SMTP_USER', 'SMTP Username / Email'],
            ['SMTP_PASSWORD', 'SMTP Password / App Password'],
            ['SMTP_FROM', 'SMTP From Email (optional)'],
            ['ALERT_EMAIL_TO', 'Admin Alert Recipient Email'],
            ['RESEND_API_KEY', 'Resend API Key (HTTPS Email — works on Render Free Tier!)'],
            ['BREVO_API_KEY', 'Brevo API Key (HTTPS Email — works on Render Free Tier!)'],
          ].map(([key, label]) => (
            <div key={key}>
              <label className="block text-slate-300 mb-1">{label}</label>
              <input
                type={key.includes('KEY') || key.includes('TOKEN') || key.includes('PASSWORD') ? 'password' : 'text'}
                value={form[key]}
                onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                placeholder={data?.config_preview?.[key] ? `Current: ${data.config_preview[key]}` : 'Not set'}
                className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-white"
              />
            </div>
          ))}
          <div className="md:col-span-2 pt-2 flex flex-wrap gap-3">
            <button type="submit" disabled={saving} className="px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm flex items-center gap-2 disabled:opacity-50">
              <Save className="w-4 h-4" />
              {saving ? 'Saving...' : 'Save Configuration'}
            </button>
            <button type="button" onClick={handleTestEmail} disabled={testingEmail} className="px-4 py-2.5 rounded-lg bg-navy-800 border border-cyan-500/40 text-cyan-300 font-medium text-sm flex items-center gap-2 disabled:opacity-50">
              <Mail className="w-4 h-4" />
              {testingEmail ? 'Sending Test...' : 'Send Test Admin Email'}
            </button>
          </div>
        </form>
      </Panel>

      {/* Admin User Management */}
      <Panel className="p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-1 flex items-center gap-2">
          <Users className="w-4 h-4 text-amber-400" /> User Accounts (Single-Admin Enforced)
        </h2>
        <p className="text-xs text-slate-400 mb-4">
          Only one administrator account is permitted in MongoDB. All public registrations receive the standard <code>user</code> role.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-navy-700">
              <tr>
                <th className="py-2 pr-3 font-medium">Name</th>
                <th className="py-2 pr-3 font-medium">Email</th>
                <th className="py-2 pr-3 font-medium">Role</th>
                <th className="py-2 pr-3 font-medium">Joined</th>
                <th className="py-2 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2.5 pr-3 text-white font-medium">{u.full_name}</td>
                  <td className="py-2.5 pr-3 text-slate-300 font-mono">{u.email}</td>
                  <td className="py-2.5 pr-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${u.role === 'admin' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'bg-navy-800 text-slate-300'}`}>
                      {u.role}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 text-slate-400 whitespace-nowrap">{formatDateTime(u.created_at)}</td>
                  <td className="py-2.5 text-right">
                    {u.role !== 'admin' ? (
                      <button
                        onClick={() => handleDeleteUser(u.id, u.email)}
                        className="p-1.5 rounded bg-red-500/10 border border-red-500/20 text-red-400 hover:bg-red-500/20"
                        title="Remove user"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    ) : (
                      <span className="text-[11px] text-amber-300">Owner</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Audit Logs */}
      <Panel className="p-5">
        <h2 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-400" /> Security Audit Logs ({auditLogs.length})
        </h2>
        <div className="overflow-x-auto max-h-80 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-navy-700">
              <tr>
                <th className="py-2 pr-3 font-medium">Timestamp</th>
                <th className="py-2 pr-3 font-medium">Action</th>
                <th className="py-2 pr-3 font-medium">User</th>
                <th className="py-2 pr-3 font-medium">Target</th>
                <th className="py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {auditLogs.map((l) => (
                <tr key={l.id}>
                  <td className="py-2 pr-3 text-slate-400 whitespace-nowrap">{formatDateTime(l.timestamp)}</td>
                  <td className="py-2 pr-3 font-mono text-cyan-300">{l.action}</td>
                  <td className="py-2 pr-3 text-slate-300">{l.user_email || '—'}</td>
                  <td className="py-2 pr-3 text-slate-400 truncate max-w-[200px]">{l.target || '—'}</td>
                  <td className="py-2"><StatusBadge status={l.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}

