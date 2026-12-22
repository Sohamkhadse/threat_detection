import React, { useEffect, useState } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { createLiveSocket } from './api'
import Layout from './components/Layout'
import { LoadingSpinner } from './components/UI'
import { AuthProvider, useAuth } from './context/AuthContext'
import AnalysisPage from './pages/AnalysisPage'
import AuthPage from './pages/AuthPage'
import DiscoveryPage from './pages/DiscoveryPage'
import MonitoringPage from './pages/MonitoringPage'
import OverviewPage from './pages/OverviewPage'
import RemediationPage from './pages/RemediationPage'
import ReportsPage from './pages/ReportsPage'
import SettingsPage from './pages/SettingsPage'
import ThreatWatchPage from './pages/ThreatWatchPage'
import VulnerabilityHunterPage from './pages/VulnerabilityHunterPage'

function AuthenticatedShell() {
  const { user, isAdmin, loading } = useAuth()
  const [wsStatus, setWsStatus] = useState('disconnected')
  const [liveTick, setLiveTick] = useState(0)
  const [liveScanEvent, setLiveScanEvent] = useState(null)
  const [unreadAlerts, setUnreadAlerts] = useState(0)

  useEffect(() => {
    if (!user) return
    const close = createLiveSocket(
      (msg) => {
        if (msg?.event === 'scan_update') {
          setLiveScanEvent({ ...msg.data, _ts: Date.now() })
          if (msg.data?.status === 'completed' || msg.data?.status === 'failed') {
            setLiveTick((t) => t + 1)
          }
        } else if (msg?.event === 'monitoring_update' || msg?.event === 'alert' || msg?.event === 'watchdog_update') {
          setLiveTick((t) => t + 1)
          if (msg?.event === 'alert') {
            setUnreadAlerts((c) => c + 1)
          }
        }
      },
      setWsStatus
    )
    return close
  }, [user])

  if (loading) {
    return (
      <div className="min-h-screen bg-navy-950 flex items-center justify-center">
        <LoadingSpinner label="Initializing AI Agent Hunter..." />
      </div>
    )
  }

  if (!user) {
    return <AuthPage />
  }

  return (
    <Routes>
      <Route element={<Layout wsStatus={wsStatus} unreadAlerts={unreadAlerts} />}>
        <Route path="/" element={<OverviewPage liveTick={liveTick} />} />
        <Route path="/threat-watch" element={<ThreatWatchPage liveTick={liveTick} />} />
        <Route path="/discovery" element={<DiscoveryPage />} />
        <Route path="/monitoring" element={<MonitoringPage liveTick={liveTick} onAlertsChange={setUnreadAlerts} />} />
        <Route path="/hunter" element={<VulnerabilityHunterPage liveScanEvent={liveScanEvent} />} />
        <Route path="/analysis" element={<AnalysisPage />} />
        <Route path="/remediation" element={<RemediationPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/settings" element={isAdmin ? <SettingsPage /> : <Navigate to="/" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AuthenticatedShell />
      </AuthProvider>
    </BrowserRouter>
  )
}

