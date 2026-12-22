import React from 'react'
import { Loader2, ShieldAlert, X } from 'lucide-react'

export function Panel({ children, className = '' }) {
  return (
    <div className={`bg-navy-900/90 border border-navy-700/80 rounded-xl shadow-lg ${className}`}>
      {children}
    </div>
  )
}

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="text-sm text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2.5 flex-wrap">{actions}</div>}
    </div>
  )
}

export function StatCard({ label, value, icon: Icon, accent = 'cyan', sublabel }) {
  const accentMap = {
    cyan: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20',
    blue: 'text-blue-400 bg-blue-500/10 border-blue-500/20',
    emerald: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/20',
    amber: 'text-amber-400 bg-amber-500/10 border-amber-500/20',
    orange: 'text-orange-400 bg-orange-500/10 border-orange-500/20',
    red: 'text-red-400 bg-red-500/10 border-red-500/20',
    slate: 'text-slate-300 bg-slate-500/10 border-slate-500/20',
  }
  return (
    <Panel className="p-4 flex items-start justify-between hover:border-cyan-500/40 transition-colors">
      <div className="min-w-0">
        <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
        <p className="text-2xl font-bold text-white mt-1.5 tabular-nums">{value}</p>
        {sublabel && <p className="text-xs text-slate-500 mt-1">{sublabel}</p>}
      </div>
      {Icon && (
        <div className={`p-2.5 rounded-lg border ${accentMap[accent] || accentMap.cyan}`}>
          <Icon className="w-5 h-5" />
        </div>
      )}
    </Panel>
  )
}

export function SeverityBadge({ severity }) {
  const map = {
    Critical: 'bg-red-500/15 text-red-400 border-red-500/30',
    High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    Low: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    Informational: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
  }
  const label = severity || 'Informational'
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium border ${map[label] || map.Informational}`}>
      {label}
    </span>
  )
}

export function StatusBadge({ status }) {
  const map = {
    Active: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    Connected: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    completed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    verified: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    Warning: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    running: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    queued: 'bg-blue-500/15 text-blue-300 border-blue-500/30',
    Unreachable: 'bg-red-500/15 text-red-400 border-red-500/30',
    failed: 'bg-red-500/15 text-red-400 border-red-500/30',
    'Connection failed': 'bg-red-500/15 text-red-400 border-red-500/30',
    Inactive: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    'Not monitored': 'bg-slate-500/15 text-slate-400 border-slate-500/30',
    'Not configured': 'bg-slate-500/15 text-slate-400 border-slate-500/30',
  }
  const s = status || 'Inactive'
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium border whitespace-nowrap ${map[s] || map.Inactive}`}>
      {s}
    </span>
  )
}

export function LoadingSpinner({ label = 'Loading...' }) {
  return (
    <div className="flex items-center justify-center py-12 text-slate-400 gap-2.5">
      <Loader2 className="w-5 h-5 animate-spin text-cyan-400" />
      <span className="text-sm">{label}</span>
    </div>
  )
}

export function EmptyState({ icon: Icon = ShieldAlert, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-12 px-4">
      <div className="w-12 h-12 rounded-full bg-navy-800 border border-navy-700 flex items-center justify-center text-cyan-400 mb-3">
        <Icon className="w-6 h-6" />
      </div>
      <h3 className="text-base font-semibold text-white">{title}</h3>
      <p className="text-sm text-slate-400 max-w-md mt-1">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function ErrorBanner({ message, onDismiss }) {
  if (!message) return null
  return (
    <div className="mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-start justify-between gap-3">
      <span>{message}</span>
      {onDismiss && (
        <button onClick={onDismiss} className="text-red-400 hover:text-red-200">
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  )
}

export function SuccessBanner({ message, onDismiss }) {
  if (!message) return null
  return (
    <div className="mb-4 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-start justify-between gap-3">
      <span>{message}</span>
      {onDismiss && (
        <button onClick={onDismiss} className="text-emerald-400 hover:text-emerald-200">
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  )
}

export function Modal({ open, onClose, title, children, maxWidth = 'max-w-2xl' }) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className={`w-full ${maxWidth} bg-navy-900 border border-navy-700 rounded-xl shadow-2xl max-h-[90vh] flex flex-col`}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-navy-700">
          <h3 className="text-base font-semibold text-white">{title}</h3>
          <button onClick={onClose} className="text-slate-400 hover:text-white p-1 rounded">
            <X className="w-5 h-5" />
          </button>
        </div>
        <div className="p-5 overflow-y-auto">{children}</div>
      </div>
    </div>
  )
}

