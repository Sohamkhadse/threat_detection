import React, { createContext, useContext, useEffect, useState } from 'react'
import { apiRequest, getToken, setToken } from '../api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const token = getToken()
    if (!token) {
      setLoading(false)
      return
    }
    apiRequest('/api/auth/me')
      .then((res) => setUser(res.user))
      .catch(() => {
        setToken('')
        setUser(null)
      })
      .finally(() => setLoading(false))
  }, [])

  const login = async (email, password) => {
    const res = await apiRequest('/api/auth/login', {
      method: 'POST',
      body: { email, password },
    })
    setToken(res.access_token)
    setUser(res.user)
    return res.user
  }

  const adminLogin = async (email, password) => {
    const res = await apiRequest('/api/auth/admin-login', {
      method: 'POST',
      body: { email, password },
    })
    setToken(res.access_token)
    setUser(res.user)
    return res.user
  }

  const register = async (full_name, email, password, organization = '') => {
    const res = await apiRequest('/api/auth/register', {
      method: 'POST',
      body: { full_name, email, password, organization },
    })
    setToken(res.access_token)
    setUser(res.user)
    return res.user
  }

  const logout = () => {
    setToken('')
    setUser(null)
  }

  const isAdmin = user?.role === 'admin'

  return (
    <AuthContext.Provider value={{ user, isAdmin, loading, login, adminLogin, register, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}

