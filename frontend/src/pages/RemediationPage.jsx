import React, { useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { AlertCircle, CheckCircle2, RefreshCw, Wrench } from 'lucide-react'
import { apiRequest } from '../api'
import {
  EmptyState,
  ErrorBanner,
  LoadingSpinner,
  PageHeader,
  Panel,
  SeverityBadge,
  SuccessBanner,
} from '../components/UI'

export default function RemediationPage() {
  const location = useLocation()
  const navigate = useNavigate()
  const [vulns, setVulns] = useState([])
  const [selectedId, setSelectedId] = useState(location.state?.vulnId || '')
  const [context, setContext] = useState('')
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  useEffect(() => {
    apiRequest('/api/vulnerabilities?limit=100')
      .then((res) => {
        const list = res.items || []
        setVulns(list)
        if (!selectedId && list.length > 0) {
          setSelectedId(list[0].id)
        }
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [])

  const selectedVuln = vulns.find((v) => v.id === selectedId)

  const handleGenerate = async () => {
    if (!selectedId) return
    setError('')
    setSuccess('')
    setGenerating(true)
    try {
      const res = await apiRequest('/api/ai/remediate', {
        method: 'POST',
        body: { vulnerability_id: selectedId, additional_context: context },
      })
      setResult(res)
    } catch (err) {
      setError(err.message)
    } finally {
      setGenerating(false)
    }
  }

  const handleMarkRemediated = async () => {
    if (!selectedId) return
    try {
      await apiRequest(`/api/vulnerabilities/${selectedId}`, {
        method: 'PATCH',
        body: { status: 'remediated' },
      })
      setVulns((prev) => prev.map((v) => (v.id === selectedId ? { ...v, status: 'remediated' } : v)))
      setSuccess('Finding marked as remediated. Re-run a scan in Vulnerability Hunter to verify.')
    } catch (err) {
      setError(err.message)
    }
  }

  if (loading) return <LoadingSpinner label="Loading vulnerabilities..." />

  return (
    <div>
      <PageHeader
        title="AI Remediation Assistant"
        subtitle="Generate proposed patches with before-and-after code for human review. Production code is never modified automatically."
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {vulns.length === 0 ? (
        <Panel>
          <EmptyState
            icon={Wrench}
            title="No Findings to Remediate"
            description="Run a security scan in Vulnerability Hunter first to review findings and generate remediation patches."
          />
        </Panel>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Vulnerability picker */}
          <Panel className="p-4 max-h-[75vh] overflow-y-auto space-y-2">
            <div className="text-xs uppercase tracking-wider text-slate-400 font-semibold px-1 mb-2">
              Select Vulnerability ({vulns.length})
            </div>
            {vulns.map((v) => (
              <button
                key={v.id}
                onClick={() => { setSelectedId(v.id); setResult(null) }}
                className={`w-full text-left p-3 rounded-lg border transition-colors ${
                  selectedId === v.id
                    ? 'bg-cyan-500/15 border-cyan-500/40'
                    : 'bg-navy-950 border-navy-800 hover:border-navy-600'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <SeverityBadge severity={v.severity} />
                  <span className="text-[10px] text-slate-500">{v.status}</span>
                </div>
                <div className="text-xs font-semibold text-white line-clamp-2">{v.title}</div>
                <div className="text-[11px] font-mono text-slate-400 truncate mt-1">{v.affected_component}</div>
              </button>
            ))}
          </Panel>

          {/* Remediation Workspace */}
          <div className="lg:col-span-2 space-y-5">
            {selectedVuln && (
              <Panel className="p-5">
                <div className="flex flex-wrap items-start justify-between gap-3 mb-3">
                  <div>
                    <div className="flex items-center gap-2 mb-1">
                      <SeverityBadge severity={selectedVuln.severity} />
                      <span className="text-xs text-cyan-400">{selectedVuln.scanner}</span>
                    </div>
                    <h2 className="text-lg font-bold text-white">{selectedVuln.title}</h2>
                    <div className="text-xs font-mono text-slate-400 mt-1">{selectedVuln.affected_component}</div>
                  </div>
                  <div className="flex gap-2">
                    <button
                      onClick={handleMarkRemediated}
                      className="px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 text-xs font-medium flex items-center gap-1"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Mark Fixed
                    </button>
                    <button
                      onClick={() => navigate('/hunter')}
                      className="px-3 py-1.5 rounded-lg bg-navy-800 border border-navy-600 text-slate-200 text-xs flex items-center gap-1"
                    >
                      <RefreshCw className="w-3.5 h-3.5" /> Rescan
                    </button>
                  </div>
                </div>

                <p className="text-sm text-slate-300 mb-3">{selectedVuln.description}</p>
                <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs font-mono text-slate-300 mb-4 break-all">
                  <strong>Evidence:</strong> {selectedVuln.evidence}
                </div>

                <textarea
                  rows={2}
                  value={context}
                  onChange={(e) => setContext(e.target.value)}
                  placeholder="Optional context (framework version, architecture notes, coding conventions)..."
                  className="w-full px-3 py-2 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white mb-3"
                />

                <button
                  onClick={handleGenerate}
                  disabled={generating}
                  className="px-4 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white text-sm font-semibold flex items-center gap-2 disabled:opacity-50"
                >
                  <Wrench className="w-4 h-4" />
                  {generating ? 'Generating Patch Proposal...' : 'Generate Secure Remediation Proposal'}
                </button>
              </Panel>
            )}

            {result && (
              <Panel className="p-5 space-y-4 border-cyan-500/30">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-white">
                    Proposed Fix {result.llm_used ? `(${result.provider} · ${result.model})` : '(Scanner Baseline)'}
                  </h3>
                  <span className="text-[11px] px-2 py-0.5 rounded bg-navy-800 text-slate-300">Review Required — Never Auto-Applied</span>
                </div>

                {!result.llm_used && result.error && (
                  <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex items-start gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{result.error} Showing scanner-grounded remediation baseline instead.</span>
                  </div>
                )}

                <div className="text-xs text-slate-300 space-y-2">
                  <p><strong className="text-white">Underlying Problem:</strong> {result.proposal?.problem_explanation}</p>
                  <p><strong className="text-white">Potential Impact:</strong> {result.proposal?.impact}</p>
                  <p><strong className="text-emerald-300">Why Safer:</strong> {result.proposal?.why_safer}</p>
                </div>

                {(result.proposal?.before_code || result.proposal?.after_code) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    <div>
                      <div className="text-[11px] font-semibold text-red-400 mb-1">Before (Observed Evidence)</div>
                      <pre className="p-3 rounded-lg bg-red-950/30 border border-red-500/30 text-[11px] font-mono text-red-200 overflow-x-auto whitespace-pre-wrap">
                        {result.proposal.before_code || '—'}
                      </pre>
                    </div>
                    <div>
                      <div className="text-[11px] font-semibold text-emerald-400 mb-1">After (Proposed Secure Patch)</div>
                      <pre className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-500/30 text-[11px] font-mono text-emerald-200 overflow-x-auto whitespace-pre-wrap">
                        {result.proposal.after_code || result.scanner_remediation || 'Configure an LLM API key in Settings to generate code-specific patches.'}
                      </pre>
                    </div>
                  </div>
                )}

                {Array.isArray(result.proposal?.verification_steps) && (
                  <div className="p-3 rounded-lg bg-navy-950 border border-navy-800 text-xs">
                    <div className="font-semibold text-cyan-300 mb-1">Verification Steps</div>
                    <ol className="list-decimal list-inside text-slate-300 space-y-0.5">
                      {result.proposal.verification_steps.map((s, i) => <li key={i}>{s}</li>)}
                    </ol>
                  </div>
                )}
              </Panel>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

