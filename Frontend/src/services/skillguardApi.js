// API service for SkillGuard Skill Detection

const SKILLGUARD_API_BASE_URL = process.env.REACT_APP_SKILLGUARD_API_URL || '/api/skillguard'

// Generic API call function for SkillGuard
const skillguardApiCall = async (endpoint, options = {}) => {
  const url = `${SKILLGUARD_API_BASE_URL}${endpoint}`

  try {
    console.log('SkillGuard API Call:', url, options)

    const response = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...options.headers,
      },
      ...options,
    })

    console.log('SkillGuard API Response Status:', response.status)

    if (!response.ok) {
      const errorText = await response.text()
      console.error('SkillGuard API Error Response:', errorText)
      const error = new Error(`HTTP error! status: ${response.status}`)
      error.status = response.status
      error.body = errorText
      throw error
    }

    const data = await response.json()
    console.log('SkillGuard API Response Data:', data)
    return data
  } catch (error) {
    console.error('SkillGuard API call failed:', error)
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

export default {
  getSkillGuardStatistics,
  getSkillGuardSkills,
  getSkillGuardSkillDetail,
  searchSkillGuardSkills,
  getMaliciousSkills,
  getRecentSkillDetections,
}
