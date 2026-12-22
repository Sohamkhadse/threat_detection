const TOKEN_KEY = 'aah_token'
const RAW_API_URL = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '')
const API_BASE = RAW_API_URL || (
  typeof window !== 'undefined' && window.location.hostname === 'ai-agent-hunter-web.onrender.com'
    ? 'https://ai-agent-hunter-api.onrender.com'
    : ''
)

export function apiUrl(path) {
  if (!path) return API_BASE
  if (/^https?:\/\//i.test(path)) return path
  return `${API_BASE}${path.startsWith('/') ? '' : '/'}${path}`
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) || ''
}

export function setToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_KEY)
  }
}

export async function apiRequest(path, options = {}) {
  const token = getToken()
  const headers = new Headers(options.headers || {})
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  const isFormData = options.body instanceof FormData
  if (options.body && !isFormData && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const resp = await fetch(apiUrl(path), {
    ...options,
    headers,
    body: options.body && !isFormData && typeof options.body !== 'string'
      ? JSON.stringify(options.body)
      : options.body,
  })

  if (resp.status === 401) {
    // Let callers handle auth errors
    const err = await resp.json().catch(() => ({ detail: 'Unauthorized' }))
    throw Object.assign(new Error(err.detail || 'Unauthorized'), { status: 401 })
  }

  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: `HTTP ${resp.status}` }))
    throw new Error(err.detail || err.message || `Request failed (${resp.status})`)
  }

  const ct = resp.headers.get('content-type') || ''
  if (ct.includes('application/json')) {
    return resp.json()
  }
  return resp
}

export async function downloadWithAuth(path, filename) {
  const token = getToken()
  const resp = await fetch(apiUrl(path), {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: `Export failed (${resp.status})` }))
    throw new Error(err.detail || 'Export failed')
  }
  const blob = await resp.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export function createLiveSocket(onMessage, onStatusChange) {
  let url
  if (API_BASE) {
    const parsed = new URL(API_BASE)
    const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:'
    url = `${wsProto}//${parsed.host}/ws/live`
  } else {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    url = `${protocol}//${window.location.host}/ws/live`
  }
  let ws = null
  let closed = false
  let reconnectTimer = null
  let pingTimer = null

  function connect() {
    if (closed) return
    try {
      ws = new WebSocket(url)
      ws.onopen = () => {
        onStatusChange?.('connected')
        pingTimer = setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            ws.send('ping')
          }
        }, 25000)
      }
      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data)
          onMessage?.(parsed)
        } catch {
          // ignore malformed event
        }
      }
      ws.onclose = () => {
        onStatusChange?.('disconnected')
        clearInterval(pingTimer)
        if (!closed) {
          reconnectTimer = setTimeout(connect, 4000)
        }
      }
      ws.onerror = () => {
        ws?.close()
      }
    } catch {
      onStatusChange?.('disconnected')
    }
  }

  connect()

  return () => {
    closed = true
    clearTimeout(reconnectTimer)
    clearInterval(pingTimer)
    ws?.close()
  }
}

export function formatDateTime(iso) {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString()
  } catch {
    return String(iso)
  }
}

