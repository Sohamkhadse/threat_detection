import React, { useEffect, useState } from 'react'
import { Activity, Bell, CheckCircle2, Info, Play, Plus, Trash2 } from 'lucide-react'
import { apiRequest, formatDateTime } from '../api'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  Modal,
  PageHeader,
  Panel,
  SeverityBadge,
  StatusBadge,
  SuccessBanner,
} from '../components/UI'

export default function MonitoringPage({ liveTick, onAlertsChange }) {
  const [agents, setAgents] = useState([])
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [checkingId, setCheckingId] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [addOpen, setAddOpen] = useState(false)
  const [newName, setNewName] = useState('')
  const [newUrl, setNewUrl] = useState('')
  const [newProtocol, setNewProtocol] = useState('A2A')
  const [requireHttps, setRequireHttps] = useState(true)
  const [requireAuth, setRequireAuth] = useState(false)

  const load = async () => {
    try {
      const [ag, ev, al] = await Promise.all([
        apiRequest('/api/agents'),
        apiRequest('/api/monitoring/events?limit=40'),
        apiRequest('/api/alerts?limit=40'),
      ])
      setAgents(ag.items || [])
      setEvents(ev.items || [])
      setAlerts(al.items || [])
      onAlertsChange?.(al.unread || 0)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [liveTick])

  const handleCheck = async (agentId) => {
    setError('')
    setSuccess('')
    setCheckingId(agentId)
    try {
      const res = await apiRequest(`/api/agents/${agentId}/check`, { method: 'POST' })
      setSuccess(`Check complete — Status: ${res.status}${res.alerts_generated?.length ? ` (${res.alerts_generated.length} alert(s) triggered)` : ''}.`)
      await load()
    } catch (err) {
      setError(err.message)
    } finally {
      setCheckingId('')
    }
  }

  const handleDelete = async (agentId) => {
    if (!window.confirm('Remove this agent from monitoring and delete its event history?')) return
    try {
      await apiRequest(`/api/agents/${agentId}`, { method: 'DELETE' })
      await load()
    } catch (err) {
      setError(err.message)
    }
  }

  const handleAck = async (alertId) => {
    try {
      await apiRequest(`/api/alerts/${alertId}/acknowledge`, { method: 'POST' })
      await load()
    } catch (err) {
      setError(err.message)
    }
  }

  const handleAdd = async (e) => {
    e.preventDefault()
    setError('')
    try {
      await apiRequest('/api/agents/register', {
        method: 'POST',
        body: {
          name: newName,
          endpoint: newUrl,
          protocol: newProtocol,
          enable_monitoring: true,
          policy_require_https: requireHttps,
          policy_require_auth: requireAuth,
        },
      })
      setAddOpen(false)
      setNewName('')
      setNewUrl('')
      setSuccess('Agent registered for monitoring.')
      await load()
    } catch (err) {
      setError(err.message)
    }
  }

  if (loading) return <LoadingSpinner label="Loading agent monitoring state..." />

  return (
    <div>
      <PageHeader
        title="AI Agent Monitoring"
        subtitle="Track availability, TLS health, headers, metadata changes, and policy violations across registered public endpoints."
        actions={
          <button
            onClick={() => setAddOpen(true)}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold flex items-center gap-2"
          >
            <Plus className="w-4 h-4" /> Register Agent
          </button>
        }
      />

      <div className="mb-4 p-3 rounded-lg bg-navy-850 border border-navy-700 text-xs text-slate-400 flex items-center gap-2">
        <Info className="w-4 h-4 text-cyan-400 shrink-0" />
        <span>
          <strong>Observation scope:</strong> Public endpoint metadata, HTTP status, TLS certificates, security headers, and A2A/MCP capability manifests only. Private internal agent actions are not claimed to be observed.
        </span>
      </div>

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {/* Registered Agents */}
      <Panel className="p-5 mb-6">
        <h2 className="text-sm font-semibold text-white mb-4">Registered Agents ({agents.length})</h2>
        {agents.length === 0 ? (
          <EmptyState
            icon={Activity}
            title="No Agents Registered for Monitoring"
            description="Register an agent from Agent Discovery or click 'Register Agent' above to begin live endpoint monitoring."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2 pr-3 font-medium">Agent</th>
                  <th className="py-2 pr-3 font-medium">Status</th>
                  <th className="py-2 pr-3 font-medium">Protocol</th>
                  <th className="py-2 pr-3 font-medium">HTTP / Latency</th>
                  <th className="py-2 pr-3 font-medium">Policies</th>
                  <th className="py-2 pr-3 font-medium">Last Checked</th>
                  <th className="py-2 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {agents.map((a) => (
                  <tr key={a.id} className="hover:bg-navy-850/60">
                    <td className="py-3 pr-3">
                      <div className="text-sm font-semibold text-white">{a.name}</div>
                      <div className="text-[11px] text-slate-400 font-mono truncate max-w-[240px]">{a.endpoint}</div>
                    </td>
                    <td className="py-3 pr-3"><StatusBadge status={a.monitoring_status} /></td>
                    <td className="py-3 pr-3 text-cyan-300">{a.protocol}</td>
                    <td className="py-3 pr-3 text-slate-300 tabular-nums">
                      {a.last_http_status ? `HTTP ${a.last_http_status}` : '—'}
                      {a.last_response_ms != null ? ` · ${a.last_response_ms}ms` : ''}
                    </td>
                    <td className="py-3 pr-3 text-slate-400">
                      {a.policies?.require_https ? 'HTTPS ' : ''}
                      {a.policies?.require_auth ? 'AUTH ' : ''}
                    </td>
                    <td className="py-3 pr-3 text-slate-400 whitespace-nowrap">{formatDateTime(a.last_checked_at)}</td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <button
                          onClick={() => handleCheck(a.id)}
                          disabled={checkingId === a.id}
                          className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/25 inline-flex items-center gap-1 disabled:opacity-50"
                        >
                          <Play className="w-3 h-3" />
                          {checkingId === a.id ? 'Checking...' : 'Check Now'}
                        </button>
                        <button
                          onClick={() => handleDelete(a.id)}
                          className="p-1.5 rounded bg-red-500/10 border border-red-500/20 text-red-400 hover:bg-red-500/20"
                          title="Remove agent"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Alerts + Events */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel className="p-5">
          <div className="flex items-center gap-2 mb-4">
            <Bell className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-white">Security Alerts ({alerts.length})</h2>
          </div>
          {alerts.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">No alerts generated yet.</p>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {alerts.map((al) => (
                <div
                  key={al.id}
                  className={`p-3 rounded-lg border ${
                    al.acknowledged ? 'bg-navy-950/60 border-navy-800 opacity-70' : 'bg-navy-850 border-navy-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={al.severity} />
                      <span className="text-xs font-semibold text-white">{al.title}</span>
                    </div>
                    {!al.acknowledged && (
                      <button
                        onClick={() => handleAck(al.id)}
                        className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 flex items-center gap-1 shrink-0"
                      >
                        <CheckCircle2 className="w-3 h-3" /> Ack
                      </button>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 mt-1.5">{al.description}</p>
                  <p className="text-[11px] text-slate-500 mt-1">{formatDateTime(al.created_at)}</p>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Monitoring Event History</h2>
          {events.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">Run a check on a registered agent to record events.</p>
          ) : (
            <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
              {events.map((ev) => (
                <div key={ev.id} className="p-3 rounded-lg bg-navy-850 border border-navy-700/70 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-white truncate">{ev.agent_name}</span>
                    <StatusBadge status={ev.status} />
                  </div>
                  <div className="text-slate-400 mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
                    <span>HTTP: {ev.http_status ?? 'N/A'}</span>
                    <span>Latency: {ev.response_ms != null ? `${ev.response_ms}ms` : 'N/A'}</span>
                    {ev.tls_info?.protocol && <span>TLS: {ev.tls_info.protocol}</span>}
                  </div>
                  {ev.error && <div className="text-red-400 mt-1">{ev.error}</div>}
                  {(ev.changes_detected || []).length > 0 && (
                    <ul className="mt-1.5 text-amber-300 list-disc list-inside space-y-0.5">
                      {ev.changes_detected.map((c, i) => <li key={i}>{c}</li>)}
                    </ul>
                  )}
                  <div className="text-[11px] text-slate-500 mt-1">{formatDateTime(ev.timestamp)}</div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Register Modal */}
      <Modal open={addOpen} onClose={() => setAddOpen(false)} title="Register Authorized Agent Endpoint">
        <form onSubmit={handleAdd} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Agent Name *</label>
            <input required value={newName} onChange={(e) => setNewName(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white" />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Endpoint URL *</label>
            <input required type="url" value={newUrl} onChange={(e) => setNewUrl(e.target.value)} placeholder="https://api.example.com/agent" className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white" />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Protocol</label>
            <select value={newProtocol} onChange={(e) => setNewProtocol(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white">
              <option value="A2A">A2A</option>
              <option value="MCP">MCP</option>
              <option value="REST/OpenAPI">REST/OpenAPI</option>
              <option value="Custom">Custom</option>
            </select>
          </div>
          <div className="flex flex-col gap-2 text-xs text-slate-300">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={requireHttps} onChange={(e) => setRequireHttps(e.target.checked)} className="accent-cyan-500" />
              Policy: Require HTTPS
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={requireAuth} onChange={(e) => setRequireAuth(e.target.checked)} className="accent-cyan-500" />
              Policy: Flag unauthenticated HTTP 200 JSON responses
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setAddOpen(false)} className="px-4 py-2 rounded-lg bg-navy-800 text-sm text-slate-300">Cancel</button>
            <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-navy-950 font-semibold text-sm">Register &amp; Monitor</button>
          </div>
        </form>
      </Modal>
    </div>
  )
}

