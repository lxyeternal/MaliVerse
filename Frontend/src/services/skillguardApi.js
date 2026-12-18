// API service for SkillGuard Skill Detection

const SKILLGUARD_API_BASE_URL = process.env.REACT_APP_SKILLGUARD_API_URL || '/api/skillguard'

// Request timeout (30 seconds)
const REQUEST_TIMEOUT = 30000

// Generic API call function for SkillGuard
const skillguardApiCall = async (endpoint, options = {}) => {
  const url = `${SKILLGUARD_API_BASE_URL}${endpoint}`

  const controller = new AbortController()
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT)

  try {
    const response = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...options.headers,
      },
      ...options,
      signal: controller.signal,
    })

    clearTimeout(timeoutId)

    if (!response.ok) {
      const errorText = await response.text()
      const error = new Error(`HTTP error! status: ${response.status}`)
      error.status = response.status
      error.body = errorText
      throw error
    }

    return await response.json()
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

// Get SkillGuard statistics
export const getSkillGuardStatistics = async () => {
  return skillguardApiCall('/statistics')
}

// Get skills list with filters
export const getSkillGuardSkills = async (params = {}) => {
  const queryString = buildQueryString(params)
  const endpoint = queryString ? `/skills?${queryString}` : '/skills'
  return skillguardApiCall(endpoint)
}

// Total rows for the same filters (server-side paging)
export const getSkillGuardSkillsCount = async (params = {}) => {
  const queryString = buildQueryString(params)
  return skillguardApiCall(queryString ? `/skills_count?${queryString}` : '/skills_count')
}

// Get skill detail report
export const getSkillGuardSkillDetail = async (sgId) => {
  if (!sgId) {
    throw new Error('Skill ID is required')
  }
  return skillguardApiCall(`/skills/${encodeURIComponent(sgId)}`)
}

// Search skills
export const searchSkillGuardSkills = async (query, params = {}) => {
  if (!query) {
    throw new Error('Search query is required')
  }
  const queryString = buildQueryString({ q: query, ...params })
  return skillguardApiCall(`/search?${queryString}`)
}

// Get malicious skills sorted by risk score
export const getMaliciousSkills = async (limit = 100) => {
  return skillguardApiCall(`/malicious?limit=${limit}`)
}

// Get recent detections
export const getRecentSkillDetections = async (hours = 24) => {
  return skillguardApiCall(`/recent?hours=${hours}`)
}

// Get ClawHub-specific analytics
export const getClawHubStatistics = async () => {
  return skillguardApiCall('/clawhub/statistics')
}

export default {
  getSkillGuardStatistics,
  getSkillGuardSkills,
  getSkillGuardSkillsCount,
  getSkillGuardSkillDetail,
  searchSkillGuardSkills,
  getMaliciousSkills,
  getRecentSkillDetections,
  getClawHubStatistics,
}
