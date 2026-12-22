import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  Code2,
  Globe,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { apiRequest, formatDateTime } from '../api'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  PageHeader,
  Panel,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from '../components/UI'

export default function OverviewPage({ liveTick }) {
  const navigate = useNavigate()
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = async () => {
    setError('')
    try {
      const res = await apiRequest('/api/dashboard/summary')
      setData(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [liveTick])

  if (loading) return <LoadingSpinner label="Loading security intelligence metrics from MongoDB..." />

  const m = data?.metrics || {}
  const vulnDist = (data?.vulnerability_distribution || []).filter((d) => d.value > 0)
  const statusEntries = Object.entries(data?.agent_status_breakdown || {})

  return (
    <div>
      <PageHeader
        title="Security Intelligence Overview"
        subtitle="Live metrics calculated strictly from MongoDB records — zero fabricated statistics."
        actions={
          <>
            <button
              onClick={load}
              className="px-3.5 py-2 rounded-lg bg-navy-800 border border-navy-700 hover:border-cyan-500/40 text-sm text-slate-200 flex items-center gap-2"
            >
              <RefreshCw className="w-4 h-4" />
              Refresh
            </button>
            <button
              onClick={() => navigate('/hunter')}
              className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-sm font-semibold text-white flex items-center gap-2"
            >
              <ShieldCheck className="w-4 h-4" />
              New Assessment
            </button>
          </>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      {/* Top KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <StatCard label="Discovered AI Agents" value={m.total_discovered_agents ?? 0} icon={Radio} accent="cyan" sublabel={`${m.registered_agents ?? 0} registered`} />
        <StatCard label="Monitored Agents" value={m.monitored_agents ?? 0} icon={Activity} accent="emerald" sublabel={`${m.unread_alerts ?? 0} unread alerts`} />
        <StatCard label="Total Assessments" value={m.total_assessments ?? 0} icon={ShieldCheck} accent="blue" sublabel={`${m.websites_scanned ?? 0} web · ${m.projects_analyzed ?? 0} code · ${m.ai_assessments ?? 0} AI`} />
        <StatCard label="Vulnerabilities Detected" value={m.total_vulnerabilities ?? 0} icon={ShieldAlert} accent="orange" sublabel={`${m.critical_vulnerabilities ?? 0} critical · ${m.high_vulnerabilities ?? 0} high`} />
      </div>

      {/* Secondary KPI strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 mb-6">
        <StatCard label="Websites Scanned" value={m.websites_scanned ?? 0} icon={Globe} accent="cyan" />
        <StatCard label="Projects Analyzed" value={m.projects_analyzed ?? 0} icon={Code2} accent="blue" />
        <StatCard label="Critical Severity" value={m.critical_vulnerabilities ?? 0} icon={AlertTriangle} accent="red" />
        <StatCard label="High Severity" value={m.high_vulnerabilities ?? 0} icon={Bell} accent="orange" />
      </div>

      {data?.is_empty && (
        <Panel className="mb-6 border-cyan-500/30 bg-cyan-500/5">
          <EmptyState
            icon={Radio}
            title="Your Security Intelligence Database is Fresh & Empty"
            description="No fake agents, mock alerts, or fabricated vulnerabilities are preloaded. Start by discovering real public AI agents from the MCP Registry & GitHub, or run a real passive security assessment."
            action={
              <div className="flex flex-wrap gap-3 justify-center">
                <button
                  onClick={() => navigate('/discovery')}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-navy-950 font-semibold text-sm flex items-center gap-2"
                >
                  Discover Public AI Agents <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  onClick={() => navigate('/hunter')}
                  className="px-4 py-2 rounded-lg bg-navy-800 border border-navy-600 hover:border-cyan-500/50 text-white font-medium text-sm"
                >
                  Launch Vulnerability Scan
                </button>
              </div>
            }
          />
        </Panel>
      )}

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <Panel className="p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Agent Discovery Activity (14 Days)</h2>
              <p className="text-xs text-slate-400">Real discovery timestamps recorded in `agent_discoveries`</p>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.discovery_timeline || []}>
                <defs>
                  <linearGradient id="discGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1c2a4a" />
                <XAxis dataKey="date" tick={{ fill: '#94a3b8', fontSize: 11 }} tickFormatter={(v) => v.slice(5)} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0e1629', borderColor: '#1c2a4a', borderRadius: 8, color: '#fff' }}
                />
                <Area type="monotone" dataKey="discoveries" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#discGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel className="p-5">
          <h2 className="text-sm font-semibold text-white mb-1">Vulnerability Distribution</h2>
          <p className="text-xs text-slate-400 mb-4">Open &amp; reviewed findings by severity</p>
          {vulnDist.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-sm text-slate-500">
              No vulnerabilities recorded yet.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={vulnDist} dataKey="value" nameKey="name" innerRadius={48} outerRadius={78} paddingAngle={3}>
                    {vulnDist.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0e1629', borderColor: '#1c2a4a', borderRadius: 8, color: '#fff' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="grid grid-cols-2 gap-1.5 mt-2">
            {(data?.vulnerability_distribution || []).map((item) => (
              <div key={item.name} className="flex items-center justify-between text-xs px-2 py-1 rounded bg-navy-850">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: item.color }} />
                  {item.name}
                </span>
                <span className="font-semibold text-white tabular-nums">{item.value}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Monitoring Status + Recent Alerts + Recent Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <Panel className="p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Scanning Activity</h2>
            <button onClick={() => navigate('/reports')} className="text-xs text-cyan-400 hover:underline">View Reports</button>
          </div>
          {(data?.recent_scans || []).length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No assessments executed yet.</p>
          ) : (
            <div className="space-y-2.5">
              {data.recent_scans.map((s) => (
                <div key={s.scan_id} className="flex items-center justify-between gap-3 p-3 rounded-lg bg-navy-850 border border-navy-700/70">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono text-cyan-400">{s.scan_id}</span>
                      <span className="text-[11px] px-1.5 py-0.5 rounded bg-navy-700 text-slate-300">{s.scan_type}</span>
                    </div>
                    <div className="text-sm text-white truncate mt-0.5">{s.target}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{formatDateTime(s.created_at)}</div>
                  </div>
                  <div className="text-right shrink-0">
                    <StatusBadge status={s.status} />
                    <div className="text-xs text-slate-400 mt-1">{s.findings_count} findings</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel className="p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Latest Security Alerts</h2>
            <button onClick={() => navigate('/monitoring')} className="text-xs text-cyan-400 hover:underline">Manage Alerts</button>
          </div>
          {(data?.recent_alerts || []).length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No security alerts triggered.</p>
          ) : (
            <div className="space-y-2.5">
              {data.recent_alerts.map((a) => (
                <div key={a.id} className="p-3 rounded-lg bg-navy-850 border border-navy-700/70 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <SeverityBadge severity={a.severity} />
                      <span className="text-xs font-semibold text-white truncate">{a.title}</span>
                    </div>
                    <p className="text-xs text-slate-400 line-clamp-2">{a.description}</p>
                    <p className="text-[11px] text-slate-500 mt-1">{formatDateTime(a.created_at)}</p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {/* Recent Vulnerabilities & Agent Status Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Panel className="p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Vulnerabilities</h2>
            <button onClick={() => navigate('/analysis')} className="text-xs text-cyan-400 hover:underline">Open AI Analysis</button>
          </div>
          {(data?.recent_vulnerabilities || []).length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No vulnerabilities recorded yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-navy-700">
                  <tr>
                    <th className="py-2 pr-3 font-medium">Severity</th>
                    <th className="py-2 pr-3 font-medium">Finding</th>
                    <th className="py-2 pr-3 font-medium">Component</th>
                    <th className="py-2 font-medium">Scanner</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-800">
                  {data.recent_vulnerabilities.map((v) => (
                    <tr key={v.id} className="hover:bg-navy-850/60">
                      <td className="py-2.5 pr-3"><SeverityBadge severity={v.severity} /></td>
                      <td className="py-2.5 pr-3 text-white font-medium max-w-xs truncate">{v.title}</td>
                      <td className="py-2.5 pr-3 text-slate-400 font-mono truncate max-w-[180px]">{v.affected_component}</td>
                      <td className="py-2.5 text-cyan-400">{v.scanner}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel className="p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Agent Monitoring Status</h2>
          {statusEntries.length === 0 ? (
            <p className="text-sm text-slate-500 py-6 text-center">No agents registered for monitoring yet.</p>
          ) : (
            <div className="space-y-2.5">
              {statusEntries.map(([st, cnt]) => (
                <div key={st} className="flex items-center justify-between p-2.5 rounded-lg bg-navy-850 border border-navy-700/70">
                  <StatusBadge status={st} />
                  <span className="text-base font-bold text-white tabular-nums">{cnt}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    </div>
  )
}

