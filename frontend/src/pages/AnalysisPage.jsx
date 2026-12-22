import React, { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { AlertCircle, Search, Sparkles, Wrench } from 'lucide-react'
import { apiRequest } from '../api'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  PageHeader,
  Panel,
  SeverityBadge,
} from '../components/UI'

export default function AnalysisPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const [vulns, setVulns] = useState([])
  const [loading, setLoading] = useState(true)
  const [severity, setSeverity] = useState('all')
  const [search, setSearch] = useState('')
  const [scanId, setScanId] = useState(location.state?.scanId || '')

  const [analyzing, setAnalyzing] = useState(false)
  const [analysisResult, setAnalysisResult] = useState(null)
  const [error, setError] = useState('')

  // Live NVD CVE lookup
  const [cveInput, setCveInput] = useState('')
  const [cveBusy, setCveBusy] = useState(false)
  const [cveData, setCveData] = useState(null)

  const handleLookupCve = async (e) => {
    e.preventDefault()
    if (!cveInput.trim()) return
    setError('')
    setCveData(null)
    setCveBusy(true)
    try {
      const res = await apiRequest(`/api/intelligence/cve/${encodeURIComponent(cveInput.trim())}`)
      setCveData(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setCveBusy(false)
    }
  }

  const load = async () => {
    setError('')
    try {
      const qs = new URLSearchParams()
      if (severity !== 'all') qs.set('severity', severity)
      if (scanId) qs.set('scan_id', scanId)
      if (search) qs.set('search', search)
      const res = await apiRequest(`/api/vulnerabilities?${qs.toString()}`)
      setVulns(res.items || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [severity, scanId])

  const handleRunAI = async () => {
    setError('')
    setAnalyzing(true)
    try {
      const res = await apiRequest('/api/ai/analyze', {
        method: 'POST',
        body: { scan_id: scanId || null },
      })
      setAnalysisResult(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setAnalyzing(false)
    }
  }

  const handleStatusChange = async (id, newStatus) => {
    try {
      await apiRequest(`/api/vulnerabilities/${id}`, {
        method: 'PATCH',
        body: { status: newStatus },
      })
      setVulns((prev) => prev.map((v) => (v.id === id ? { ...v, status: newStatus } : v)))
    } catch (err) {
      setError(err.message)
    }
  }

  return (
    <div>
      <PageHeader
        title="AI Security Analysis"
        subtitle="Grounded triage, prioritization, false-positive review, and impact analysis built strictly from actual scanner evidence."
        actions={
          <button
            onClick={handleRunAI}
            disabled={analyzing || vulns.length === 0}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm flex items-center gap-2 disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4" />
            {analyzing ? 'Running AI Analysis...' : 'Analyze Findings with AI'}
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />

      {/* Live NIST NVD CVE Lookup */}
      <Panel className="p-4 mb-6">
        <form onSubmit={handleLookupCve} className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-center">
          <div className="text-xs font-semibold text-cyan-400 uppercase tracking-wider shrink-0">
            Live NVD CVE Lookup
          </div>
          <input
            value={cveInput}
            onChange={(e) => setCveInput(e.target.value)}
            placeholder="e.g. CVE-2021-44228"
            className="flex-1 px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white font-mono"
          />
          <button
            type="submit"
            disabled={cveBusy}
            className="px-4 py-1.5 rounded-lg bg-navy-800 border border-cyan-500/40 text-cyan-300 text-xs font-medium disabled:opacity-50"
          >
            {cveBusy ? 'Querying NVD...' : 'Lookup Live CVE'}
          </button>
        </form>
        {cveData && (
          <div className="mt-3 p-3 rounded-lg bg-navy-950 border border-cyan-500/30 text-xs space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono font-bold text-white">{cveData.cve_id}</span>
              {cveData.severity && <SeverityBadge severity={cveData.severity.charAt(0) + cveData.severity.slice(1).toLowerCase()} />}
              {cveData.cvss_score != null && <span className="px-2 py-0.5 rounded bg-navy-800 text-amber-300 font-mono">CVSS {cveData.cvss_score}</span>}
              <span className="text-slate-500">{cveData.source}</span>
            </div>
            <p className="text-slate-300">{cveData.description}</p>
            {cveData.vector && <div className="text-[11px] font-mono text-slate-400">Vector: {cveData.vector}</div>}
          </div>
        )}
      </Panel>

      {/* AI Analysis Output Panel */}
      {analysisResult && (
        <Panel className="p-5 mb-6 border-cyan-500/40 bg-cyan-500/5">
          <div className="flex items-center justify-between gap-3 mb-3">
            <div className="flex items-center gap-2">
              <Sparkles className="w-5 h-5 text-cyan-400" />
              <h2 className="text-base font-semibold text-white">
                {analysisResult.llm_used
                  ? `AI Intelligence Report (${analysisResult.provider} · ${analysisResult.model})`
                  : 'Baseline Deterministic Triage (LLM Key Not Configured)'}
              </h2>
            </div>
          </div>

          {!analysisResult.llm_used && (
            <div className="mb-4 p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>
                {analysisResult.error || 'No LLM API key is configured.'} Configure <code>GEMINI_API_KEY</code>, <code>OPENAI_API_KEY</code>, <code>ANTHROPIC_API_KEY</code>, or <code>OLLAMA_BASE_URL</code> in <strong>Settings</strong> to generate live LLM executive synthesis. Below is the factual baseline calculated directly from your database.
              </span>
            </div>
          )}

          {analysisResult.analysis && (
            <div className="space-y-4 text-sm">
              {analysisResult.analysis.executive_summary && (
                <div className="p-4 rounded-lg bg-navy-900 border border-navy-700">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs uppercase tracking-wider text-cyan-400 font-semibold">Executive Summary</span>
                    {analysisResult.analysis.risk_score_0_100 != null && (
                      <span className="text-xs font-bold px-2.5 py-0.5 rounded bg-navy-800 border border-cyan-500/30 text-white">
                        Risk Score: {analysisResult.analysis.risk_score_0_100}/100
                      </span>
                    )}
                  </div>
                  <p className="text-slate-200 leading-relaxed">{analysisResult.analysis.executive_summary}</p>
                </div>
              )}

              {Array.isArray(analysisResult.analysis.prioritized_groups) && analysisResult.analysis.prioritized_groups.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {analysisResult.analysis.prioritized_groups.map((g, i) => (
                    <div key={i} className="p-3.5 rounded-lg bg-navy-900 border border-navy-700 text-xs">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-semibold text-white">{g.group_name}</span>
                        <SeverityBadge severity={g.severity} />
                      </div>
                      <p className="text-slate-300 mt-1"><strong>Impact:</strong> {g.impact}</p>
                      <p className="text-emerald-300 mt-1"><strong>Action:</strong> {g.recommended_action}</p>
                    </div>
                  ))}
                </div>
              )}

              {Array.isArray(analysisResult.analysis.quick_wins) && analysisResult.analysis.quick_wins.length > 0 && (
                <div className="p-3.5 rounded-lg bg-navy-900 border border-navy-700 text-xs">
                  <div className="font-semibold text-emerald-400 mb-1.5">Quick Remediation Wins</div>
                  <ul className="list-disc list-inside text-slate-300 space-y-1">
                    {analysisResult.analysis.quick_wins.map((qw, i) => <li key={i}>{qw}</li>)}
                  </ul>
                </div>
              )}
              {analysisResult.analysis.raw_text && (
                <pre className="p-3 rounded bg-navy-950 text-xs text-slate-300 overflow-x-auto whitespace-pre-wrap">
                  {analysisResult.analysis.raw_text}
                </pre>
              )}
            </div>
          )}

          {analysisResult.baseline_triage && (
            <div className="mt-4 pt-3 border-t border-navy-700/80 grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
              {Object.entries(analysisResult.baseline_triage.severity_counts || {}).map(([k, v]) => (
                <div key={k} className="p-2 rounded bg-navy-900 border border-navy-700 flex items-center justify-between">
                  <span className="text-slate-400">{k}</span>
                  <span className="text-white font-bold tabular-nums">{v}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {/* Vulnerabilities Table */}
      <Panel className="p-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div className="text-sm text-slate-300">
            <strong className="text-white">{vulns.length}</strong> recorded findings
            {scanId && (
              <button onClick={() => setScanId('')} className="ml-2 text-xs text-cyan-400 hover:underline">
                Clear scan filter ({scanId})
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && load()}
                placeholder="Search findings or CVE..."
                className="pl-9 pr-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white"
              />
            </div>
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="px-3 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white">
              <option value="all">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
            <button onClick={load} className="px-3 py-1.5 rounded-lg bg-navy-800 border border-navy-700 text-xs text-cyan-300">
              Filter
            </button>
          </div>
        </div>

        {loading ? (
          <LoadingSpinner label="Loading vulnerabilities..." />
        ) : vulns.length === 0 ? (
          <EmptyState
            icon={Sparkles}
            title="No Vulnerabilities Recorded Yet"
            description="Run a website, source-code, or AI security assessment in Vulnerability Hunter to populate findings for AI analysis."
          />
        ) : (
          <div className="space-y-2.5">
            {vulns.map((v) => (
              <div key={v.id} className="p-4 rounded-lg bg-navy-850 border border-navy-700/80 hover:border-cyan-500/30 transition-colors">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={v.severity} />
                      <span className="text-sm font-semibold text-white">{v.title}</span>
                      {v.cve && <span className="text-[11px] px-1.5 py-0.5 rounded bg-navy-700 text-amber-300 font-mono">{v.cve}</span>}
                      {v.cwe && <span className="text-[11px] px-1.5 py-0.5 rounded bg-navy-700 text-slate-300 font-mono">{v.cwe}</span>}
                    </div>
                    <p className="text-xs text-slate-300 mt-1.5">{v.description}</p>
                    <div className="mt-2 text-[11px] font-mono text-slate-400 bg-navy-950 px-2.5 py-1.5 rounded border border-navy-800 break-all">
                      {v.affected_component} | Evidence: {v.evidence}
                    </div>
                  </div>
                  <div className="flex sm:flex-col items-center sm:items-end gap-2 shrink-0">
                    <select
                      value={v.status || 'open'}
                      onChange={(e) => handleStatusChange(v.id, e.target.value)}
                      className="px-2 py-1 rounded bg-navy-950 border border-navy-700 text-[11px] text-white"
                    >
                      <option value="open">Open</option>
                      <option value="in_review">In Review</option>
                      <option value="remediated">Remediated</option>
                      <option value="false_positive">False Positive</option>
                      <option value="accepted_risk">Accepted Risk</option>
                    </select>
                    <button
                      onClick={() => navigate('/remediation', { state: { vulnId: v.id } })}
                      className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[11px] font-medium flex items-center gap-1"
                    >
                      <Wrench className="w-3 h-3" /> Remediate
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  )
}

