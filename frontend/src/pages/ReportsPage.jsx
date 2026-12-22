import React, { useEffect, useState } from 'react'
import { AlertCircle, Download, Eye, FileJson, FileText, Sparkles } from 'lucide-react'
import { apiRequest, downloadWithAuth, formatDateTime } from '../api'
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

export default function ReportsPage() {
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [selectedReport, setSelectedReport] = useState(null)

  // AI Plain-English Explainer state
  const [audience, setAudience] = useState('non_technical')
  const [explaining, setExplaining] = useState(false)
  const [plainResult, setPlainResult] = useState(null)
  const [viewMode, setViewMode] = useState('technical')

  const load = async () => {
    try {
      const res = await apiRequest('/api/reports')
      setReports(res.items || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const runExplain = async (scanId, chosenAudience = audience) => {
    setError('')
    setSuccess('')
    setExplaining(true)
    try {
      const res = await apiRequest(`/api/reports/${scanId}/explain`, {
        method: 'POST',
        body: { audience: chosenAudience },
      })
      setPlainResult(res)
      setViewMode('easy')
      setSuccess(
        res.llm_used
          ? 'Easy-to-understand AI explanation generated and saved to this report (included in PDF & JSON exports)!'
          : 'Plain-English summary generated and saved to this report (included in PDF & JSON exports).'
      )
    } catch (err) {
      setError(err.message)
    } finally {
      setExplaining(false)
    }
  }

  const viewReport = async (scanId, autoExplain = false) => {
    setError('')
    setSuccess('')
    try {
      const res = await apiRequest(`/api/reports/${scanId}`)
      setSelectedReport(res)
      if (res.plain_english_summary) {
        setPlainResult(res.plain_english_summary)
        setViewMode(autoExplain ? 'easy' : 'easy')
      } else {
        setPlainResult(null)
        setViewMode('technical')
      }
      if (autoExplain) {
        await runExplain(scanId, audience)
      }
    } catch (err) {
      setError(err.message)
    }
  }

  const exportFile = async (scanId, fmt) => {
    setError('')
    try {
      await downloadWithAuth(`/api/reports/${scanId}/export/${fmt}`, `ai-agent-hunter-${scanId}.${fmt}`)
    } catch (err) {
      setError(err.message)
    }
  }

  if (loading) return <LoadingSpinner label="Loading security reports..." />

  const exp = plainResult?.explanation

  return (
    <div>
      <PageHeader
        title="Security Assessment Reports"
        subtitle="Audit-ready reports generated automatically for every completed assessment. Convert any report into plain, easy-to-understand English and export as PDF or JSON."
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <Panel className="p-5">
        {reports.length === 0 ? (
          <EmptyState
            icon={FileText}
            title="No Reports Generated Yet"
            description="Complete a website, source-code, or AI security assessment in Vulnerability Hunter to generate downloadable PDF and JSON reports."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-navy-700">
                <tr>
                  <th className="py-2.5 pr-3 font-medium">Scan ID</th>
                  <th className="py-2.5 pr-3 font-medium">Target</th>
                  <th className="py-2.5 pr-3 font-medium">Type</th>
                  <th className="py-2.5 pr-3 font-medium">Severity Summary</th>
                  <th className="py-2.5 pr-3 font-medium">Status</th>
                  <th className="py-2.5 pr-3 font-medium">Generated</th>
                  <th className="py-2.5 text-right font-medium">Actions &amp; Export</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {reports.map((r) => {
                  const s = r.severity_summary || {}
                  return (
                    <tr key={r.scan_id} className="hover:bg-navy-850/60">
                      <td className="py-3 pr-3 font-mono text-cyan-400">{r.scan_id}</td>
                      <td className="py-3 pr-3 text-white max-w-xs truncate">{r.target}</td>
                      <td className="py-3 pr-3 text-slate-300">{r.scan_type}</td>
                      <td className="py-3 pr-3 whitespace-nowrap">
                        <span className="text-red-400 font-semibold mr-2">C:{s.Critical ?? 0}</span>
                        <span className="text-orange-400 font-semibold mr-2">H:{s.High ?? 0}</span>
                        <span className="text-amber-300 font-semibold mr-2">M:{s.Medium ?? 0}</span>
                        <span className="text-sky-300 font-semibold">L:{s.Low ?? 0}</span>
                      </td>
                      <td className="py-3 pr-3"><StatusBadge status={r.status} /></td>
                      <td className="py-3 pr-3 text-slate-400 whitespace-nowrap">{formatDateTime(r.generated_at)}</td>
                      <td className="py-3 text-right whitespace-nowrap">
                        <div className="inline-flex gap-1.5">
                          <button
                            onClick={() => viewReport(r.scan_id, true)}
                            className="px-2.5 py-1 rounded bg-gradient-to-r from-cyan-500/25 to-blue-500/25 border border-cyan-500/40 text-cyan-200 hover:from-cyan-500/35 hover:to-blue-500/35 inline-flex items-center gap-1 font-medium"
                          >
                            <Sparkles className="w-3 h-3" /> AI Explain
                          </button>
                          <button
                            onClick={() => viewReport(r.scan_id, false)}
                            className="px-2.5 py-1 rounded bg-navy-800 border border-navy-600 text-slate-200 hover:border-cyan-500/40 inline-flex items-center gap-1"
                          >
                            <Eye className="w-3 h-3" /> View
                          </button>
                          <button
                            onClick={() => exportFile(r.scan_id, 'pdf')}
                            className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/25 inline-flex items-center gap-1"
                          >
                            <Download className="w-3 h-3" /> PDF
                          </button>
                          <button
                            onClick={() => exportFile(r.scan_id, 'json')}
                            className="px-2.5 py-1 rounded bg-blue-500/15 border border-blue-500/30 text-blue-300 hover:bg-blue-500/25 inline-flex items-center gap-1"
                          >
                            <FileJson className="w-3 h-3" /> JSON
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Modal open={!!selectedReport} onClose={() => setSelectedReport(null)} title={`Report Preview: ${selectedReport?.scan_id || ''}`} maxWidth="max-w-4xl">
        {selectedReport && (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap justify-between gap-3 pb-3 border-b border-navy-700">
              <div>
                <div className="text-sm font-semibold text-white">{selectedReport.target}</div>
                <div className="text-slate-400 mt-0.5">Mode: {selectedReport.mode} · Findings: {selectedReport.total_findings}</div>
              </div>
              <div className="flex flex-wrap gap-2">
                <button onClick={() => exportFile(selectedReport.scan_id, 'pdf')} className="px-3 py-1.5 rounded bg-cyan-500 text-navy-950 font-semibold inline-flex items-center gap-1">
                  <Download className="w-3.5 h-3.5" /> Download PDF
                </button>
                <button onClick={() => exportFile(selectedReport.scan_id, 'json')} className="px-3 py-1.5 rounded bg-navy-800 border border-navy-600 text-white inline-flex items-center gap-1">
                  <FileJson className="w-3.5 h-3.5" /> Download JSON
                </button>
              </div>
            </div>

            {/* AI Plain-English Translator Bar */}
            <div className="p-3.5 rounded-xl bg-gradient-to-r from-cyan-500/10 via-blue-500/10 to-indigo-500/10 border border-cyan-500/30 space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-cyan-300 shrink-0" />
                  <div>
                    <div className="text-xs font-semibold text-white">AI Easy-English Report Explainer</div>
                    <div className="text-[11px] text-slate-400">Turn technical findings into clear, simple language anyone can understand.</div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={audience}
                    onChange={(e) => setAudience(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-navy-950 border border-navy-700 text-xs text-white"
                  >
                    <option value="non_technical">Simple / Non-Technical</option>
                    <option value="executive">Executive Summary</option>
                    <option value="developer">Developer Quick Guide</option>
                  </select>
                  <button
                    onClick={() => runExplain(selectedReport.scan_id, audience)}
                    disabled={explaining}
                    className="px-3.5 py-1.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold inline-flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    {explaining ? 'Translating...' : plainResult ? 'Regenerate' : 'Explain in Easy English'}
                  </button>
                </div>
              </div>

              {plainResult && (
                <div className="flex gap-1.5 pt-1">
                  <button
                    onClick={() => setViewMode('easy')}
                    className={`px-3 py-1 rounded-md text-[11px] font-medium border ${
                      viewMode === 'easy'
                        ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-200'
                        : 'bg-navy-950 border-navy-700 text-slate-400 hover:text-white'
                    }`}
                  >
                    Easy Human-Readable View
                  </button>
                  <button
                    onClick={() => setViewMode('technical')}
                    className={`px-3 py-1 rounded-md text-[11px] font-medium border ${
                      viewMode === 'technical'
                        ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-200'
                        : 'bg-navy-950 border-navy-700 text-slate-400 hover:text-white'
                    }`}
                  >
                    Technical Scanner Evidence
                  </button>
                </div>
              )}
            </div>

            {/* Easy Human-Readable View */}
            {viewMode === 'easy' && exp && (
              <div className="space-y-3 max-h-[50vh] overflow-y-auto pr-1">
                {!plainResult.llm_used && (
                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-200 flex items-start gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>
                      Using built-in rule-based plain-English translator (no LLM API key configured yet). Add <code>GEMINI_API_KEY</code>, <code>OPENAI_API_KEY</code>, or <code>ANTHROPIC_API_KEY</code> in <strong>Settings</strong> for custom AI-written explanations.
                    </span>
                  </div>
                )}

                <div className="p-4 rounded-xl bg-navy-950 border border-cyan-500/30 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="text-base font-bold text-white">{exp.headline}</h4>
                    {exp.risk_level_plain && (
                      <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[11px] font-semibold">
                        {exp.risk_level_plain}
                      </span>
                    )}
                  </div>
                  <p className="text-sm text-slate-200 leading-relaxed">{exp.overall_summary}</p>
                </div>

                {Array.isArray(exp.top_3_next_steps) && exp.top_3_next_steps.length > 0 && (
                  <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/25">
                    <div className="text-xs font-bold uppercase tracking-wider text-emerald-400 mb-2">
                      Top Things To Do First
                    </div>
                    <ol className="list-decimal list-inside space-y-1.5 text-slate-200 text-xs leading-relaxed">
                      {exp.top_3_next_steps.map((step, i) => <li key={i}>{step}</li>)}
                    </ol>
                  </div>
                )}

                {Array.isArray(exp.key_issues_explained) && exp.key_issues_explained.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300 px-0.5">Each Issue Explained Simply</div>
                    {exp.key_issues_explained.map((item, idx) => (
                      <div key={idx} className="p-3.5 rounded-lg bg-navy-950 border border-navy-800 space-y-1.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <SeverityBadge severity={item.severity} />
                          <span className="font-semibold text-white text-xs">{item.title}</span>
                        </div>
                        <p className="text-slate-200 leading-relaxed"><strong className="text-cyan-300">What this means:</strong> {item.in_plain_english}</p>
                        <p className="text-slate-300 leading-relaxed"><strong className="text-amber-300">Why it matters:</strong> {item.why_it_matters}</p>
                        <p className="text-emerald-300 leading-relaxed"><strong>What to do:</strong> {item.what_to_do}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Technical View */}
            {viewMode === 'technical' && (
              <div className="space-y-2 max-h-[50vh] overflow-y-auto pr-1">
                {(selectedReport.findings || []).length === 0 ? (
                  <p className="text-slate-400 text-center py-6">No vulnerabilities reported for this assessment.</p>
                ) : (
                  (selectedReport.findings || []).map((f, i) => (
                    <div key={i} className="p-3 rounded-lg bg-navy-950 border border-navy-800">
                      <div className="flex items-center gap-2 mb-1">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-semibold text-white">{f.title}</span>
                      </div>
                      <p className="text-slate-300">{f.description}</p>
                      <p className="font-mono text-slate-400 mt-1 break-all">{f.affected_component} — {f.evidence}</p>
                      <p className="text-emerald-300 mt-1"><strong>Remediation:</strong> {f.remediation}</p>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}

