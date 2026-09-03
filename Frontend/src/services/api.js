// API service for IntelliRadar

const API_BASE_URL = process.env.REACT_APP_API_URL || '/api'
let authToken = null

export const setAuthToken = (token) => {
  authToken = token
}

export const clearAuthToken = () => {
  authToken = null
}

// Helper function to build query string
const buildQueryString = (params) => {
  const searchParams = new URLSearchParams()
  
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      searchParams.append(key, value)
    }
  })
  
  return searchParams.toString()
}

// Request timeout (30 seconds)
const REQUEST_TIMEOUT = 30000

// Token expiry event - components can listen for this
let onTokenExpired = null
export const setOnTokenExpired = (callback) => {
  onTokenExpired = callback
}

// Generic API call function
const apiCall = async (endpoint, options = {}) => {
  let normalizedEndpoint = endpoint

  if (API_BASE_URL.endsWith('/api') && endpoint.startsWith('/api/')) {
    normalizedEndpoint = endpoint.substring(4)
  }

  const url = `${API_BASE_URL}${normalizedEndpoint}`

  const controller = new AbortController()
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT)

  try {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers,
    }

    if (authToken) {
      headers.Authorization = `Bearer ${authToken}`
    }

    const response = await fetch(url, {
      headers: {
        ...headers,
      },
      ...options,
      signal: controller.signal,
    })

    clearTimeout(timeoutId)

    if (!response.ok) {
      const errorText = await response.text()

      // Handle token expiry - auto logout
      if (response.status === 401 && onTokenExpired) {
        onTokenExpired()
      }

      const error = new Error(`HTTP error! status: ${response.status}, message: ${errorText}`)
      error.status = response.status
      error.body = errorText
      throw error
    }

    const data = await response.json()
    return data
  } catch (error) {
    clearTimeout(timeoutId)
    if (error.name === 'AbortError') {
      const timeoutError = new Error('Request timeout')
      timeoutError.status = 408
      throw timeoutError
    }
    throw error
  }
}

// Get threats list with filters and pagination
export const getThreats = async (params = {}) => {
  const queryString = buildQueryString(params)
  const endpoint = queryString ? `/api/threats?${queryString}` : '/api/threats'
  return apiCall(endpoint)
}

// Get threat details by ID
export const getThreatDetail = async (threatId) => {
  if (!threatId) {
    throw new Error('Threat ID is required')
  }
  return apiCall(`/api/threats/${encodeURIComponent(threatId)}`)
}

// Search threats
export const searchThreats = async (searchQuery) => {
  return apiCall('/api/threats/search', {
    method: 'POST',
    body: JSON.stringify(searchQuery),
  })
}

// Get IntelliRadar statistics
export const getStatistics = async () => {
  return apiCall('/api/statistics')
}

// Get PkgGuard statistics
export const getPkgGuardStatistics = async () => {
  return apiCall('/api/pkgguard/statistics')
}

// Get latest threats for homepage
export const getLatestThreats = async () => {
  return apiCall('/api/threats/latest')
}

// Health check
export const healthCheck = async () => {
  return apiCall('/api/health')
}

export const registerUser = async ({ email, password, fullName }) => {
  return apiCall('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({
      email,
      password,
      full_name: fullName,
    }),
  })
}

export const loginUser = async ({ email, password }) => {
  const body = new URLSearchParams()
  body.append('username', email)
  body.append('password', password)

  return apiCall('/api/auth/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  })
}

export const getCurrentUser = async () => {
  return apiCall('/api/auth/me')
}

export const refreshAuthToken = async () => {
  return apiCall('/api/auth/refresh', {
    method: 'POST',
  })
}

export const googleLogin = async (credential) => {
  return apiCall('/api/auth/google', {
    method: 'POST',
    body: JSON.stringify({ credential }),
  })
}

// IntelliRadar task monitor endpoints
export const getTaskDashboardSummary = async () => {
  return apiCall('/api/intelliradar/tasks/dashboard/summary')
}

export const getLatestPipelineTasks = async (limit = 10) => {
  const query = limit ? `?limit=${encodeURIComponent(limit)}` : ''
  return apiCall(`/api/intelliradar/tasks/latest${query}`)
}

export const getRunningPipelineTasks = async () => {
  return apiCall('/api/intelliradar/tasks/running/current')
}

export const getSourcePerformanceStats = async (days = 30) => {
  const query = days ? `?days=${encodeURIComponent(days)}` : ''
  return apiCall(`/api/intelliradar/tasks/statistics/sources${query}`)
}

export const getPipelineTaskDetail = async (taskId) => {
  if (!taskId) {
    throw new Error('Task ID is required')
  }
  return apiCall(`/api/intelliradar/tasks/${encodeURIComponent(taskId)}`)
}

// PkgMonitor task endpoints
export const getPkgMonitorDashboardSummary = async () => {
  return apiCall('/api/pkgmonitor/tasks/dashboard/summary')
}

export const getLatestPkgMonitorTasks = async (limit = 10) => {
  const query = limit ? `?limit=${encodeURIComponent(limit)}` : ''
  return apiCall(`/api/pkgmonitor/tasks/latest${query}`)
}

export const getRunningPkgMonitorTasks = async () => {
  return apiCall('/api/pkgmonitor/tasks/running/current')
}

export const getPkgMonitorTaskDetail = async (taskId) => {
  if (!taskId) {
    throw new Error('Task ID is required')
  }
  return apiCall(`/api/pkgmonitor/tasks/${encodeURIComponent(taskId)}`)
}

export const getPkgMonitorToolStatistics = async (days = 7) => {
  const query = days ? `?days=${encodeURIComponent(days)}` : ''
  return apiCall(`/api/pkgmonitor/tasks/statistics/tools${query}`)
}

// Vulnerability pipeline (OSV + Snyk) task endpoints
export const getVulnDashboardSummary = async () => {
  return apiCall('/api/vuln/tasks/dashboard/summary')
}

export const getLatestVulnTasks = async (limit = 10) => {
  const query = limit ? `?limit=${encodeURIComponent(limit)}` : ''
  return apiCall(`/api/vuln/tasks/latest${query}`)
}

export const getRunningVulnTasks = async () => {
  return apiCall('/api/vuln/tasks/running/current')
}

export const getVulnTaskDetail = async (taskId) => {
  if (!taskId) {
    throw new Error('Task ID is required')
  }
  return apiCall(`/api/vuln/tasks/${encodeURIComponent(taskId)}`)
}

// Vulnerability advisories (browse) endpoints
export const getVulnAdvisories = async (params = {}) => {
  const queryString = buildQueryString(params)
  const endpoint = queryString ? `/api/vuln/advisories?${queryString}` : '/api/vuln/advisories'
  return apiCall(endpoint)
}

export const getVulnStatistics = async () => {
  return apiCall('/api/vuln/statistics')
}

export const getVulnAdvisoryDetail = async (vulnId) => {
  if (!vulnId) {
    throw new Error('Vuln ID is required')
  }
  return apiCall(`/api/vuln/advisories/${encodeURIComponent(vulnId)}`)
}

// SkillMonitor task endpoints
export const getSkillMonitorDashboardSummary = async () => {
  return apiCall('/api/skillmonitor/tasks/dashboard/summary')
}

export const getLatestSkillMonitorTasks = async (limit = 10) => {
  const query = limit ? `?limit=${encodeURIComponent(limit)}` : ''
  return apiCall(`/api/skillmonitor/tasks/latest${query}`)
}

export const getRunningSkillMonitorTasks = async () => {
  return apiCall('/api/skillmonitor/tasks/running/current')
}

export const getSkillMonitorTaskDetail = async (taskId) => {
  if (!taskId) {
    throw new Error('Task ID is required')
  }
  return apiCall(`/api/skillmonitor/tasks/${encodeURIComponent(taskId)}`)
}

// SkillGuard statistics (for Statistics page)
export const getSkillGuardStatistics = async () => {
  return apiCall('/api/skillguard/statistics')
}

export const getPackageDetectionLogs = async (taskId) => {
  if (!taskId) {
    throw new Error('Task ID is required')
  }
  return apiCall(`/api/pkgmonitor/tasks/package-logs/${encodeURIComponent(taskId)}`)
}

export default {
  getThreats,
  getThreatDetail,
  searchThreats,
  getStatistics,
  getPkgGuardStatistics,
  getLatestThreats,
  healthCheck,
  getTaskDashboardSummary,
  getLatestPipelineTasks,
  getRunningPipelineTasks,
  getSourcePerformanceStats,
  getPipelineTaskDetail,
  getPkgMonitorDashboardSummary,
  getLatestPkgMonitorTasks,
  getRunningPkgMonitorTasks,
  getPkgMonitorTaskDetail,
  getPkgMonitorToolStatistics,
  getPackageDetectionLogs,
  getSkillMonitorDashboardSummary,
  getLatestSkillMonitorTasks,
  getRunningSkillMonitorTasks,
  getSkillMonitorTaskDetail,
  getSkillGuardStatistics,
  registerUser,
  loginUser,
  googleLogin,
  getCurrentUser,
  setAuthToken,
  clearAuthToken,
  setOnTokenExpired,
}
