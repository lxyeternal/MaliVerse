// API service for PyGuard Package Detection

const PKGGUARD_API_BASE_URL = process.env.REACT_APP_PKGGUARD_API_URL || '/api/pkgguard'

// Request timeout (30 seconds)
const REQUEST_TIMEOUT = 30000

// Generic API call function for PyGuard
const pkgguardApiCall = async (endpoint, options = {}) => {
  const url = `${PKGGUARD_API_BASE_URL}${endpoint}`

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

// Get PkgGuard statistics
export const getPkgGuardStatistics = async () => {
  return pkgguardApiCall('/statistics')
}

// Get packages list with filters
export const getPkgGuardPackages = async (params = {}) => {
  const queryString = buildQueryString(params)
  const endpoint = queryString ? `/packages?${queryString}` : '/packages'
  return pkgguardApiCall(endpoint)
}

// Total rows for the same filters (server-side paging)
export const getPkgGuardPackagesCount = async (params = {}) => {
  const queryString = buildQueryString(params)
  return pkgguardApiCall(queryString ? `/packages_count?${queryString}` : '/packages_count')
}

// Get package detail report
export const getPkgGuardPackageDetail = async (packageName, version, packageManager = 'pypi') => {
  if (!packageName || !version) {
    throw new Error('Package name and version are required')
  }
  const queryString = buildQueryString({ package_manager: packageManager })
  return pkgguardApiCall(`/packages/${encodeURIComponent(packageName)}/${encodeURIComponent(version)}?${queryString}`)
}

// Get all versions of a package
export const getPkgGuardPackageVersions = async (packageName, packageManager = 'pypi') => {
  if (!packageName) {
    throw new Error('Package name is required')
  }
  const queryString = buildQueryString({ package_manager: packageManager })
  return pkgguardApiCall(`/packages/${encodeURIComponent(packageName)}?${queryString}`)
}

// Search packages
export const searchPkgGuardPackages = async (query, params = {}) => {
  if (!query) {
    throw new Error('Search query is required')
  }
  const queryString = buildQueryString({ q: query, ...params })
  return pkgguardApiCall(`/search?${queryString}`)
}

// Get malicious packages sorted by risk score
export const getMaliciousPackages = async (limit = 100) => {
  return pkgguardApiCall(`/malicious?limit=${limit}`)
}

// Get high risk packages (score >= 50)
export const getHighRiskPackages = async (limit = 100) => {
  return pkgguardApiCall(`/high-risk?limit=${limit}`)
}

// Get detections by tool
export const getToolDetections = async (toolName) => {
  if (!toolName) {
    throw new Error('Tool name is required')
  }
  return pkgguardApiCall(`/tools/${encodeURIComponent(toolName)}/detections`)
}

// Get recent detections
export const getRecentDetections = async (hours = 24) => {
  return pkgguardApiCall(`/recent?hours=${hours}`)
}

export default {
  getPkgGuardStatistics,
  getPkgGuardPackages,
  getPkgGuardPackagesCount,
  getPkgGuardPackageDetail,
  getPkgGuardPackageVersions,
  searchPkgGuardPackages,
  getMaliciousPackages,
  getHighRiskPackages,
  getToolDetections,
  getRecentDetections,
}

