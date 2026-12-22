import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  ExternalLink,
  Info,
  Plus,
  Radio,
  Search,
  ShieldCheck,
} from 'lucide-react'
import { apiRequest, formatDateTime } from '../api'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  Modal,
  PageHeader,
  Panel,
  SuccessBanner,
} from '../components/UI'

export default function DiscoveryPage() {
  const navigate = useNavigate()
  const [items, setItems] = useState([])
  const [facets, setFacets] = useState({ protocols: [], categories: [], sources: [] })
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)

  // Search/run form
  const [query, setQuery] = useState('security agent')
  const [limit, setLimit] = useState(15)
  const [selectedSources, setSelectedSources] = useState(['mcp_registry', 'github', 'huggingface_spaces'])
  const [running, setRunning] = useState(false)
  const [lastReport, setLastReport] = useState(null)

  // Filter state
  const [filterText, setFilterText] = useState('')
  const [filterProtocol, setFilterProtocol] = useState('all')
  const [filterSource, setFilterSource] = useState('all')

  // Manual submission modal
  const [manualOpen, setManualOpen] = useState(false)
  const [manualUrl, setManualUrl] = useState('')
  const [manualName, setManualName] = useState('')
  const [manualDesc, setManualDesc] = useState('')
  const [manualBusy, setManualBusy] = useState(false)

  // Detail modal
  const [selected, setSelected] = useState(null)

  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadList = async () => {
    try {
      const qs = new URLSearchParams()
      if (filterText) qs.set('search', filterText)
      if (filterProtocol !== 'all') qs.set('protocol', filterProtocol)
      if (filterSource !== 'all') qs.set('source', filterSource)
      const res = await apiRequest(`/api/discovery?${qs.toString()}`)
      setItems(res.items || [])
      setTotal(res.total || 0)
      setFacets(res.facets || { protocols: [], categories: [], sources: [] })
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadList()
  }, [filterProtocol, filterSource])

  const toggleSource = (src) => {
    setSelectedSources((prev) =>
      prev.includes(src) ? prev.filter((s) => s !== src) : [...prev, src]
    )
  }

  const handleDiscover = async (e) => {
    e.preventDefault()
    if (selectedSources.length === 0) {
      setError('Select at least one discovery source.')
      return
    }
    setError('')
    setSuccess('')
    setRunning(true)
    try {
      const res = await apiRequest('/api/discovery/search', {
        method: 'POST',
        body: { query, sources: selectedSources, limit: Number(limit) },
      })
      setLastReport(res)
      setSuccess(`Discovery completed: ${res.discovered_total} observed (${res.new_saved} new saved, ${res.duplicates_updated} deduplicated/updated).`)
      await loadList()
    } catch (err) {
      setError(err.message)
    } finally {
      setRunning(false)
    }
  }

  const handleManualSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setManualBusy(true)
    try {
      const res = await apiRequest('/api/discovery/manual', {
        method: 'POST',
        body: { name: manualName || null, endpoint: manualUrl, description: manualDesc },
      })
      setManualOpen(false)
      setManualUrl('')
      setManualName('')
      setManualDesc('')
      setSuccess(
        res.a2a_card_found
          ? 'Endpoint inspected and A2A/Agent metadata card extracted!'
          : 'Endpoint saved and publicly inspected (no standard A2A Agent Card JSON found).'
      )
      await loadList()
    } catch (err) {
      setError(err.message)
    } finally {
      setManualBusy(false)
    }
  }

  const handleRegister = async (discovery) => {
    setError('')
    try {
      const res = await apiRequest('/api/agents/register', {
        method: 'POST',
        body: { discovery_id: discovery.id, enable_monitoring: true },
      })
      setSuccess(`Registered '${res.agent.name}' for monitoring.`)
      setSelected(null)
      await loadList()
    } catch (err) {
      setError(err.message)
    }
  }

  const handleAssessAgent = (discovery) => {
    navigate('/hunter', { state: { prefillAgent: discovery, tab: 'ai' } })
  }

  return (
    <div>
      <PageHeader
        title="AI Agent Discovery"
        subtitle="Discover publicly observable MCP servers, GitHub agent repositories, and A2A Agent Cards from real internet sources."
        actions={
          <button
            onClick={() => setManualOpen(true)}
            className="px-4 py-2 rounded-lg bg-navy-800 border border-navy-600 hover:border-cyan-500/50 text-sm font-medium text-white flex items-center gap-2"
          >
            <Plus className="w-4 h-4 text-cyan-400" />
            Submit Agent Endpoint
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {/* Discovery Runner */}
      <Panel className="p-5 mb-6">
        <form onSubmit={handleDiscover} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Search Query / Keywords</label>
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="e.g., security agent, browser mcp, github"
                className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">Limit Per Source</label>
              <input
                type="number"
                min={1}
                max={50}
                value={limit}
                onChange={(e) => setLimit(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="flex items-end">
              <button
                type="submit"
                disabled={running}
                className="w-full py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm flex items-center justify-center gap-2 disabled:opacity-60"
              >
                <Radio className={`w-4 h-4 ${running ? 'animate-pulse' : ''}`} />
                {running ? 'Querying Live Sources...' : 'Run Live Discovery'}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-1">
            <span className="text-xs text-slate-400">Sources:</span>
            {[
              { id: 'mcp_registry', label: 'Official MCP Registry' },
              { id: 'github', label: 'GitHub Public API' },
              { id: 'huggingface_spaces', label: 'Hugging Face Spaces' },
              { id: 'serper_web', label: 'Serper Web Search (Key Optional)' },
            ].map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => toggleSource(s.id)}
                className={`px-3 py-1 rounded-full text-xs font-medium border transition-colors ${
                  selectedSources.includes(s.id)
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                    : 'bg-navy-950 border-navy-700 text-slate-400 hover:text-white'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>
        </form>

        {lastReport && (
          <div className="mt-4 pt-4 border-t border-navy-700/80 space-y-2">
            <div className="flex flex-wrap gap-2">
              {(lastReport.sources_queried || []).map((sr, i) => (
                <div key={i} className="text-xs px-2.5 py-1 rounded bg-navy-850 border border-navy-700 text-slate-300">
                  <strong className="text-white">{sr.source}:</strong>{' '}
                  <span className={sr.status === 'ok' ? 'text-emerald-400' : sr.status === 'not_configured' ? 'text-amber-300' : 'text-red-400'}>
                    {sr.status}
                  </span>
                  {typeof sr.fetched === 'number' && ` (${sr.fetched} fetched)`}
                  {sr.error && ` — ${sr.error}`}
                </div>
              ))}
            </div>
            <p className="text-[11px] text-slate-500 flex items-start gap-1.5">
              <Info className="w-3.5 h-3.5 mt-0.5 shrink-0 text-cyan-400" />
              <span>Coverage note: {lastReport.limitations?.[0]}</span>
            </p>
          </div>
        )}
      </Panel>

      {/* Filters & Summary */}
      <Panel className="p-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div className="text-sm text-slate-300">
            Showing <strong className="text-white">{items.length}</strong> of <strong className="text-white">{total}</strong> discovered agents
          </div>
          <div className="flex flex-wrap gap-2.5">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && loadList()}
                placeholder="Search agents..."
                className="pl-9 pr-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white focus:outline-none focus:border-cyan-500"
              />
            </div>
            <select
              value={filterProtocol}
              onChange={(e) => setFilterProtocol(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white"
            >
              <option value="all">All Protocols</option>
              {(facets.protocols || []).map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <select
              value={filterSource}
              onChange={(e) => setFilterSource(e.target.value)}
              className="px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white"
            >
              <option value="all">All Sources</option>
              {(facets.sources || []).map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <button onClick={loadList} className="px-3 py-1.5 rounded-lg bg-navy-800 border border-navy-700 text-xs text-cyan-300 hover:bg-navy-700">
              Apply
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingSpinner label="Loading discoveries..." />
        ) : items.length === 0 ? (
          <EmptyState
            icon={Radio}
            title="No Discovered Agents Yet"
            description="Click 'Run Live Discovery' above to query the Official MCP Registry and public GitHub repositories, or submit a public A2A Agent Card URL manually."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2.5 pr-3 font-medium">Agent</th>
                  <th className="py-2.5 pr-3 font-medium">Protocol</th>
                  <th className="py-2.5 pr-3 font-medium">Category</th>
                  <th className="py-2.5 pr-3 font-medium">Source</th>
                  <th className="py-2.5 pr-3 font-medium">Confidence</th>
                  <th className="py-2.5 pr-3 font-medium">Last Discovered</th>
                  <th className="py-2.5 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {items.map((a) => (
                  <tr key={a.id} className="hover:bg-navy-850/60">
                    <td className="py-3 pr-3 max-w-xs">
                      <button onClick={() => setSelected(a)} className="text-left group">
                        <div className="text-sm font-semibold text-white group-hover:text-cyan-300 truncate">{a.name}</div>
                        <div className="text-[11px] text-slate-400 truncate max-w-[260px] font-mono">{a.endpoint}</div>
                      </button>
                    </td>
                    <td className="py-3 pr-3">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 font-medium">
                        {a.protocol}
                      </span>
                    </td>
                    <td className="py-3 pr-3 text-slate-300">{a.category}</td>
                    <td className="py-3 pr-3 text-slate-400">{a.source}</td>
                    <td className="py-3 pr-3">
                      <div className="flex items-center gap-2">
                        <div className="w-14 h-1.5 rounded-full bg-navy-700 overflow-hidden">
                          <div className="h-full bg-cyan-400" style={{ width: `${Math.round((a.confidence || 0) * 100)}%` }} />
                        </div>
                        <span className="text-slate-300 tabular-nums">{Math.round((a.confidence || 0) * 100)}%</span>
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-slate-400 whitespace-nowrap">{formatDateTime(a.last_seen_at || a.discovered_at)}</td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        {!a.registered_agent_id ? (
                          <button
                            onClick={() => handleRegister(a)}
                            className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/25"
                          >
                            Monitor
                          </button>
                        ) : (
                          <span className="px-2 py-1 rounded bg-navy-800 text-slate-400 text-[11px]">Registered</span>
                        )}
                        <button
                          onClick={() => handleAssessAgent(a)}
                          className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/25"
                        >
                          Assess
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

      {/* Manual Submission Modal */}
      <Modal open={manualOpen} onClose={() => setManualOpen(false)} title="Submit Public AI Agent Endpoint">
        <form onSubmit={handleManualSubmit} className="space-y-4">
          <p className="text-xs text-slate-400">
            AI Agent Hunter will safely fetch public metadata and probe standard A2A Agent Card paths (<code>/.well-known/agent-card.json</code> and <code>/.well-known/agent.json</code>). Private/internal IPs are blocked by SSRF policy.
          </p>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Public Endpoint URL *</label>
            <input
              required
              type="url"
              value={manualUrl}
              onChange={(e) => setManualUrl(e.target.value)}
              placeholder="https://example.com"
              className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Display Name (Optional)</label>
            <input
              type="text"
              value={manualName}
              onChange={(e) => setManualName(e.target.value)}
              placeholder="Auto-detected if blank"
              className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Description (Optional)</label>
            <textarea
              rows={3}
              value={manualDesc}
              onChange={(e) => setManualDesc(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-sm text-white"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setManualOpen(false)} className="px-4 py-2 rounded-lg bg-navy-800 text-sm text-slate-300">Cancel</button>
            <button type="submit" disabled={manualBusy} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-navy-950 font-semibold text-sm">
              {manualBusy ? 'Probing...' : 'Probe & Save Agent'}
            </button>
          </div>
        </form>
      </Modal>

      {/* Agent Detail Modal */}
      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.name || 'Agent Details'}>
        {selected && (
          <div className="space-y-4 text-sm">
            <div>
              <span className="text-xs text-slate-400 uppercase tracking-wider">Endpoint</span>
              <div className="flex items-center gap-2 mt-1">
                <code className="text-xs text-cyan-300 bg-navy-950 px-2.5 py-1.5 rounded border border-navy-700 break-all">{selected.endpoint}</code>
                <a href={selected.endpoint} target="_blank" rel="noreferrer" className="text-slate-400 hover:text-cyan-300">
                  <ExternalLink className="w-4 h-4" />
                </a>
              </div>
            </div>
            <p className="text-slate-300 text-sm leading-relaxed">{selected.description || 'No description published.'}</p>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-2.5 rounded bg-navy-950 border border-navy-700">
                <div className="text-slate-500">Protocol</div>
                <div className="text-white font-semibold mt-0.5">{selected.protocol}</div>
              </div>
              <div className="p-2.5 rounded bg-navy-950 border border-navy-700">
                <div className="text-slate-500">Category</div>
                <div className="text-white font-semibold mt-0.5">{selected.category}</div>
              </div>
              <div className="p-2.5 rounded bg-navy-950 border border-navy-700">
                <div className="text-slate-500">Source</div>
                <div className="text-white font-semibold mt-0.5">{selected.source}</div>
              </div>
              <div className="p-2.5 rounded bg-navy-950 border border-navy-700">
                <div className="text-slate-500">Confidence</div>
                <div className="text-cyan-300 font-semibold mt-0.5">{Math.round((selected.confidence || 0) * 100)}%</div>
              </div>
            </div>
            {(selected.capabilities || []).length > 0 && (
              <div>
                <div className="text-xs text-slate-400 uppercase tracking-wider mb-1.5">Exposed Capabilities / Topics</div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.capabilities.map((c, idx) => (
                    <span key={idx} className="text-xs px-2 py-0.5 rounded bg-navy-800 border border-navy-700 text-slate-200">{c}</span>
                  ))}
                </div>
              </div>
            )}
            <div className="flex justify-end gap-2 pt-3 border-t border-navy-700">
              {!selected.registered_agent_id && (
                <button
                  onClick={() => handleRegister(selected)}
                  className="px-3.5 py-2 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-xs font-semibold flex items-center gap-1.5"
                >
                  <Activity className="w-3.5 h-3.5" /> Register for Monitoring
                </button>
              )}
              <button
                onClick={() => handleAssessAgent(selected)}
                className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-navy-950 text-xs font-semibold flex items-center gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5" /> Run AI Security Assessment
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}

