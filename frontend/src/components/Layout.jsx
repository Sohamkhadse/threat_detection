import React, { useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import {
  Activity,
  Bot,
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  Radio,
  Settings,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/threat-watch', label: '24/7 Threat Watch', icon: Radar },
  { to: '/discovery', label: 'Agent Discovery', icon: Radio },
  { to: '/monitoring', label: 'Agent Monitoring', icon: Activity },
  { to: '/hunter', label: 'Vulnerability Hunter', icon: ShieldCheck },
  { to: '/analysis', label: 'AI Security Analysis', icon: Sparkles },
  { to: '/remediation', label: 'Remediation Assistant', icon: Wrench },
  { to: '/reports', label: 'Security Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings, adminOnly: true },
]

export default function Layout({ wsStatus, unreadAlerts }) {
  const { user, isAdmin, logout } = useAuth()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const visibleNav = NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin)

  const sidebarContent = (
    <div className="flex flex-col h-full bg-navy-900 border-r border-navy-700/80">
      <div className="px-5 py-5 border-b border-navy-700/80 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-md shadow-cyan-500/20">
            <Bot className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-white leading-tight">
              AI AGENT HUNTER
            </div>
            <div className="text-[10px] text-cyan-400 tracking-wider uppercase mt-0.5">
              Discover. Monitor. Secure.
            </div>
          </div>
        </div>
        <button onClick={() => setSidebarOpen(false)} className="lg:hidden text-slate-400 hover:text-white">
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {visibleNav.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={() => setSidebarOpen(false)}
            className={({ isActive }) =>
              `flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  : 'text-slate-400 hover:text-white hover:bg-navy-800 border border-transparent'
              }`
            }
          >
            <span className="flex items-center gap-3">
              <Icon className="w-4 h-4 shrink-0" />
              {label}
            </span>
            {label === 'Agent Monitoring' && unreadAlerts > 0 && (
              <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-red-500 text-white">
                {unreadAlerts}
              </span>
            )}
          </NavLink>
        ))}
      </nav>

      <div className="p-4 border-t border-navy-700/80 space-y-3">
        <div className="flex items-center justify-between text-xs px-2.5 py-1.5 rounded-md bg-navy-850 border border-navy-700">
          <span className="text-slate-400">Live Stream</span>
          <span className="flex items-center gap-1.5 font-medium">
            <span className={`w-2 h-2 rounded-full ${wsStatus === 'connected' ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
            <span className={wsStatus === 'connected' ? 'text-emerald-400' : 'text-slate-500'}>
              {wsStatus === 'connected' ? 'Connected' : 'Offline'}
            </span>
          </span>
        </div>

        <div className="flex items-center justify-between gap-2 px-1">
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <div className="text-xs font-semibold text-white truncate">{user?.full_name || 'User'}</div>
              <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded uppercase ${isAdmin ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'bg-navy-800 text-slate-400'}`}>
                {isAdmin ? 'Admin' : 'User'}
              </span>
            </div>
            <div className="text-[11px] text-slate-400 truncate">{user?.email}</div>
          </div>
          <button
            onClick={logout}
            title="Sign out"
            className="p-2 rounded-lg text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen flex bg-navy-950 cyber-grid text-slate-100">
      {/* Desktop sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile sidebar */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full">{sidebarContent}</div>
          <div className="flex-1 bg-black/60" onClick={() => setSidebarOpen(false)} />
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="lg:hidden flex items-center justify-between px-4 py-3 bg-navy-900 border-b border-navy-700">
          <button onClick={() => setSidebarOpen(true)} className="text-slate-300">
            <Menu className="w-6 h-6" />
          </button>
          <span className="text-sm font-bold text-white">AI AGENT HUNTER</span>
          <span className={`w-2 h-2 rounded-full ${wsStatus === 'connected' ? 'bg-emerald-400' : 'bg-slate-500'}`} />
        </header>

        <main className="flex-1 p-5 sm:p-7 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

