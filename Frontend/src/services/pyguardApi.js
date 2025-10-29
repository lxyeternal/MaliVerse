// API service for PyGuard Package Detection

const PYGUARD_API_BASE_URL = process.env.REACT_APP_PYGUARD_API_URL || '/api/pyguard'

// Generic API call function for PyGuard
const pyguardApiCall = async (endpoint, options = {}) => {
  const url = `${PYGUARD_API_BASE_URL}${endpoint}`
  
  try {
    console.log('PyGuard API Call:', url, options)
    
    const response = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...options.headers,
      },
      ...options,
    })

    console.log('PyGuard API Response Status:', response.status)

    if (!response.ok) {
      const errorText = await response.text()
      console.error('PyGuard API Error Response:', errorText)
      const error = new Error(`HTTP error! status: ${response.status}`)
      error.status = response.status
      error.body = errorText
      throw error
    }

    const data = await response.json()
    console.log('PyGuard API Response Data:', data)
    return data
  } catch (error) {
    console.error('PyGuard API call failed:', error)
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

// Get PyGuard statistics
export const getPyGuardStatistics = async () => {
  return pyguardApiCall('/statistics')
}

// Get packages list with filters
export const getPyGuardPackages = async (params = {}) => {
  const queryString = buildQueryString(params)
  const endpoint = queryString ? `/packages?${queryString}` : '/packages'
  return pyguardApiCall(endpoint)
}

// Get package detail report
export const getPyGuardPackageDetail = async (packageName, version, packageManager = 'pypi') => {
  if (!packageName || !version) {
    throw new Error('Package name and version are required')
  }
  const queryString = buildQueryString({ package_manager: packageManager })
  return pyguardApiCall(`/packages/${encodeURIComponent(packageName)}/${encodeURIComponent(version)}?${queryString}`)
}

// Get all versions of a package
export const getPyGuardPackageVersions = async (packageName, packageManager = 'pypi') => {
  if (!packageName) {
    throw new Error('Package name is required')
  }
  const queryString = buildQueryString({ package_manager: packageManager })
  return pyguardApiCall(`/packages/${encodeURIComponent(packageName)}?${queryString}`)
}

// Search packages
export const searchPyGuardPackages = async (query, params = {}) => {
  if (!query) {
    throw new Error('Search query is required')
  }
  const queryString = buildQueryString({ q: query, ...params })
  return pyguardApiCall(`/search?${queryString}`)
}

// Get malicious packages sorted by risk score
export const getMaliciousPackages = async (limit = 100) => {
  return pyguardApiCall(`/malicious?limit=${limit}`)
}

// Get high risk packages (score >= 50)
export const getHighRiskPackages = async (limit = 100) => {
  return pyguardApiCall(`/high-risk?limit=${limit}`)
}

// Get detections by tool
export const getToolDetections = async (toolName) => {
  if (!toolName) {
    throw new Error('Tool name is required')
  }
  return pyguardApiCall(`/tools/${encodeURIComponent(toolName)}/detections`)
}

// Get recent detections
export const getRecentDetections = async (hours = 24) => {
  return pyguardApiCall(`/recent?hours=${hours}`)
}

export default {
  getPyGuardStatistics,
  getPyGuardPackages,
  getPyGuardPackageDetail,
  getPyGuardPackageVersions,
  searchPyGuardPackages,
  getMaliciousPackages,
  getHighRiskPackages,
  getToolDetections,
  getRecentDetections,
}

