import React, { useEffect, useState } from 'react'
import { ExternalLink, Mail, Play, Radar, RefreshCw, Save, Search } from 'lucide-react'
import { apiRequest, formatDateTime } from '../api'
import { useAuth } from '../context/AuthContext'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  PageHeader,
  Panel,
  SeverityBadge,
  StatCard,
  StatusBadge,
  SuccessBanner,
} from '../components/UI'

export default function ThreatWatchPage({ liveTick }) {
  const { isAdmin } = useAuth()
  const [status, setStatus] = useState(null)
  const [threats, setThreats] = useState([])
  const [sources, setSources] = useState([])
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [testingEmail, setTestingEmail] = useState(false)
  const [savingCfg, setSavingCfg] = useState(false)

  const [severity, setSeverity] = useState('all')
  const [source, setSource] = useState('all')
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [cfgEnabled, setCfgEnabled] = useState(true)
  const [cfgInterval, setCfgInterval] = useState(30)
  const [cfgMinSev, setCfgMinSev] = useState('High')

  const load = async () => {
    try {
      const qs = new URLSearchParams()
      if (severity !== 'all') qs.set('severity', severity)
      if (source !== 'all') qs.set('source', source)
      if (search) qs.set('search', search)
      const [st, th] = await Promise.all([
        apiRequest('/api/watchdog/status'),
        apiRequest(`/api/watchdog/threats?${qs.toString()}`),
      ])
      setStatus(st)
      setCfgEnabled(Boolean(st.enabled))
      setCfgInterval(st.interval_minutes || 30)
      setCfgMinSev(st.min_email_severity || 'High')
      setThreats(th.items || [])
      setSources(th.sources || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [liveTick, severity, source])

  const handleRunNow = async () => {
    setError('')
    setSuccess('')
    setRunning(true)
    try {
      const res = await apiRequest('/api/watchdog/run-now', { method: 'POST' })
      setSuccess(
        `Watchdog check complete: ${res.candidates_scanned} scanned, ${res.new_threats_found} new AI threat(s) recorded. Email: ${res.email_result?.detail || 'checked'}.`
      )
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setRunning(false)
    }
  }

  const handleTestEmail = async () => {
    setError('')
    setSuccess('')
    setTestingEmail(true)
    try {
      const res = await apiRequest('/api/watchdog/test-email', { method: 'POST' })
      if (res.sent) {
        setSuccess(res.detail)
      } else {
        setError(res.detail)
      }
    } catch (err) {
      setError(err.message)
    } finally {
      setTestingEmail(false)
    }
  }

  const handleSaveConfig = async () => {
    setError('')
    setSuccess('')
    setSavingCfg(true)
    try {
      await apiRequest('/api/watchdog/config', {
        method: 'PUT',
        body: {
          WATCHDOG_ENABLED: cfgEnabled,
          WATCHDOG_INTERVAL_MINUTES: Number(cfgInterval),
          WATCHDOG_MIN_EMAIL_SEVERITY: cfgMinSev,
        },
      })
      setSuccess('24/7 Watchdog schedule and email threshold saved.')
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setSavingCfg(false)
    }
  }

  if (loading) return <LoadingSpinner label="Loading 24/7 AI Threat Watchdog..." />

  return (
    <div>
      <PageHeader
        title="24/7 AI Threat Watchdog"
        subtitle="Continuously monitors GitHub Security Advisories, NIST NVD CVE API v2, and CISA KEV for threats targeting AI, LLMs, and agents."
        actions={
          isAdmin ? (
            <>
              <button
                onClick={handleTestEmail}
                disabled={testingEmail}
                className="px-3.5 py-2 rounded-lg bg-navy-800 border border-navy-600 hover:border-cyan-500/40 text-xs font-medium text-white flex items-center gap-1.5 disabled:opacity-50"
              >
                <Mail className="w-4 h-4 text-cyan-400" />
                {testingEmail ? 'Sending...' : 'Send Test Email'}
              </button>
              <button
                onClick={handleRunNow}
                disabled={running}
                className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold flex items-center gap-2 disabled:opacity-50"
              >
                <Play className={`w-4 h-4 ${running ? 'animate-pulse' : ''}`} />
                {running ? 'Scanning Live Feeds...' : 'Run Watchdog Now'}
              </button>
            </>
          ) : (
            <button onClick={load} className="px-3.5 py-2 rounded-lg bg-navy-800 border border-navy-700 text-xs text-slate-200 flex items-center gap-1.5">
              <RefreshCw className="w-4 h-4" /> Refresh
            </button>
          )
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {/* Summary Stats */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <StatCard
          label="Watchdog Status"
          value={status?.enabled ? 'ACTIVE 24/7' : 'PAUSED'}
          icon={Radar}
          accent={status?.enabled ? 'emerald' : 'slate'}
          sublabel={`Checks every ${status?.interval_minutes || 30} min`}
        />
        <StatCard label="AI Threats Tracked" value={status?.total_threats ?? 0} icon={Radar} accent="cyan" />
        <StatCard label="Critical Threats" value={status?.critical_threats ?? 0} icon={Radar} accent="red" />
        <StatCard
          label="Admin Email Alerts"
          value={status?.email_configured ? 'CONNECTED' : 'NOT SET'}
          icon={Mail}
          accent={status?.email_configured ? 'emerald' : 'amber'}
          sublabel={`Min severity: ${status?.min_email_severity || 'High'}`}
        />
      </div>

      {/* Admin Controls */}
      {isAdmin && (
        <Panel className="p-5 mb-6 border-amber-500/30">
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <div>
              <h2 className="text-sm font-semibold text-white">Administrator Watchdog &amp; Email Controls</h2>
              <p className="text-xs text-slate-400">
                Alert Recipient (Admin Only): <strong className="text-cyan-300">{status?.email_recipient || 'Set ALERT_EMAIL_TO or ADMIN_EMAIL in Settings/.env'}</strong>
              </p>
            </div>
            <StatusBadge status={status?.email_configured ? 'Connected' : 'Not configured'} />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs items-end">
            <label className="flex items-center gap-2 p-2.5 rounded-lg bg-navy-950 border border-navy-700 text-white cursor-pointer">
              <input type="checkbox" checked={cfgEnabled} onChange={(e) => setCfgEnabled(e.target.checked)} className="accent-cyan-500" />
              Enable 24/7 Polling
            </label>
            <div>
              <label className="block text-slate-400 mb-1">Check Interval (minutes)</label>
              <input type="number" min={5} max={1440} value={cfgInterval} onChange={(e) => setCfgInterval(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-white" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Min Severity to Email</label>
              <select value={cfgMinSev} onChange={(e) => setCfgMinSev(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-white">
                <option value="Critical">Critical only</option>
                <option value="High">High &amp; Critical</option>
                <option value="Medium">Medium, High &amp; Critical</option>
                <option value="Low">Low and above</option>
              </select>
            </div>
            <button onClick={handleSaveConfig} disabled={savingCfg} className="py-2 rounded-lg bg-cyan-500/20 border border-cyan-500/40 text-cyan-200 font-semibold flex items-center justify-center gap-1.5">
              <Save className="w-3.5 h-3.5" /> {savingCfg ? 'Saving...' : 'Save Schedule'}
            </button>
          </div>
        </Panel>
      )}

      {/* Live Threat Feed */}
      <Panel className="p-5 mb-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div className="text-sm font-semibold text-white">Live AI Vulnerability &amp; Threat Feed ({threats.length})</div>
          <div className="flex flex-wrap gap-2">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && load()}
                placeholder="Search CVE/GHSA/keyword..."
                className="pl-9 pr-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white"
              />
            </div>
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white">
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select value={source} onChange={(e) => setSource(e.target.value)} className="px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white">
              <option value="all">All Feeds</option>
              {sources.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <button onClick={load} className="px-3 py-1.5 rounded-lg bg-navy-800 border border-navy-700 text-xs text-cyan-300">Apply</button>
          </div>
        </div>

        {threats.length === 0 ? (
          <EmptyState
            icon={Radar}
            title="No AI Threats Recorded Yet"
            description="The 24/7 watchdog runs automatically every 30 minutes (starting 10 seconds after boot) against GitHub Security Advisories, NIST NVD, and CISA KEV."
          />
        ) : (
          <div className="space-y-2.5 max-h-[55vh] overflow-y-auto pr-1">
            {threats.map((t) => (
              <div key={t.threat_id} className="p-3.5 rounded-lg bg-navy-850 border border-navy-700/80 hover:border-cyan-500/30 transition-colors text-xs">
                <div className="flex flex-wrap items-start justify-between gap-2 mb-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <SeverityBadge severity={t.severity} />
                    <span className="font-mono text-cyan-300 font-semibold">{t.threat_id}</span>
                    <span className="text-slate-400">{t.source}</span>
                    {t.notified_email && <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 text-[10px]">Emailed</span>}
                  </div>
                  {t.url && (
                    <a href={t.url} target="_blank" rel="noreferrer" className="text-cyan-400 hover:underline inline-flex items-center gap-1">
                      Advisory <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
                <div className="text-sm font-semibold text-white">{t.title}</div>
                <p className="text-slate-300 mt-1 leading-relaxed">{t.summary}</p>
                <div className="text-[11px] text-slate-500 mt-1.5 flex flex-wrap gap-3">
                  <span>Discovered: {formatDateTime(t.discovered_at)}</span>
                  {t.cvss_score != null && <span>CVSS: {t.cvss_score}</span>}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {/* Recent Watchdog Runs */}
      <Panel className="p-5">
        <h2 className="text-sm font-semibold text-white mb-3">Recent Watchdog Cycles</h2>
        {(status?.recent_runs || []).length === 0 ? (
          <p className="text-xs text-slate-500 py-4 text-center">No cycles logged yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2 pr-3">Started</th>
                  <th className="py-2 pr-3">Trigger</th>
                  <th className="py-2 pr-3">Scanned</th>
                  <th className="py-2 pr-3">New Threats</th>
                  <th className="py-2 pr-3">Agents Checked</th>
                  <th className="py-2">Email Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {status.recent_runs.map((r, i) => (
                  <tr key={i}>
                    <td className="py-2 pr-3 text-slate-300 whitespace-nowrap">{formatDateTime(r.started_at)}</td>
                    <td className="py-2 pr-3 text-cyan-300">{r.trigger}</td>
                    <td className="py-2 pr-3 tabular-nums text-white">{r.candidates_scanned}</td>
                    <td className="py-2 pr-3 tabular-nums font-semibold text-amber-300">{r.new_threats_found}</td>
                    <td className="py-2 pr-3 tabular-nums text-slate-300">{r.agents_checked}</td>
                    <td className="py-2 text-slate-400 truncate max-w-xs">{r.email_result?.detail || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  )
}

