/**
 * Admin API Service
 * For verification system
 */

const API_BASE_URL = '/api/admin'
const STORAGE_KEY = 'intelliradar_auth_token'

const getAuthToken = () => {
  return localStorage.getItem(STORAGE_KEY)
}

const getHeaders = () => {
  const token = getAuthToken()
  return {
    'Content-Type': 'application/json',
    ...(token ? { 'Authorization': `Bearer ${token}` } : {})
  }
}

/**
 * Get verifications list (supports filtering by verification status)
 */
export const getPendingVerifications = async ({ page = 1, pageSize = 20, detectionFlag, packageManager, toolName, verificationStatus = 'pending' } = {}) => {
  const params = new URLSearchParams({
    page: page.toString(),
    page_size: pageSize.toString()
  })

  if (detectionFlag) params.append('detection_flag', detectionFlag)
  if (packageManager) params.append('package_manager', packageManager)
  if (toolName) params.append('tool_name', toolName)
  if (verificationStatus) params.append('verification_status', verificationStatus)

  const response = await fetch(`${API_BASE_URL}/pending?${params}`, {
    headers: getHeaders()
  })

  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }

  return response.json()
}

/**
 * Get package details for verification
 */
export const getPackageDetails = async (packageId) => {
  const response = await fetch(`${API_BASE_URL}/package/${packageId}`, {
    headers: getHeaders()
  })

  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }

  return response.json()
}

/**
 * Submit verification for a package
 */
export const verifyPackage = async (packageId, { verificationStatus, actualLabel, verificationNote }) => {
  const response = await fetch(`${API_BASE_URL}/verify/${packageId}`, {
    method: 'POST',
    headers: getHeaders(),
    body: JSON.stringify({
      verification_status: verificationStatus,
      actual_label: actualLabel,
      verification_note: verificationNote
    })
  })

  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }

  return response.json()
}

/**
 * Get verification statistics
 */
export const getVerificationStats = async () => {
  const response = await fetch(`${API_BASE_URL}/statistics`, {
    headers: getHeaders()
  })

  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }

  return response.json()
}

/**
 * Export verified data
 */
export const exportVerifiedData = async (verificationStatus = null) => {
  const params = new URLSearchParams()
  if (verificationStatus) params.append('verification_status', verificationStatus)

  const response = await fetch(`${API_BASE_URL}/export?${params}`, {
    headers: getHeaders()
  })

  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }

  return response.json()
}

// ==================== User Management ====================

const handle = async (response) => {
  if (!response.ok) {
    const error = await response.json().catch(() => ({}))
    throw new Error(error.detail || `HTTP error! status: ${response.status}`)
  }
  return response.json()
}

/**
 * Platform-wide user + dataset overview statistics
 */
export const getUsersOverview = async () => {
  return handle(await fetch(`${API_BASE_URL}/users/overview`, { headers: getHeaders() }))
}

/**
 * List users (paginated, searchable) with detection-usage data
 */
export const listUsers = async ({ page = 1, pageSize = 20, search, role, isActive } = {}) => {
  const params = new URLSearchParams({ page: page.toString(), page_size: pageSize.toString() })
  if (search) params.append('search', search)
  if (role) params.append('role', role)
  if (isActive !== undefined && isActive !== null && isActive !== '') params.append('is_active', isActive)

  return handle(await fetch(`${API_BASE_URL}/users?${params}`, { headers: getHeaders() }))
}

/**
 * Get a single user's profile + login history
 */
export const getUserDetail = async (userId) => {
  return handle(await fetch(`${API_BASE_URL}/users/${userId}`, { headers: getHeaders() }))
}

/**
 * Update a user (view_limit, detection_quota, role, is_active, full_name)
 */
export const updateUser = async (userId, payload) => {
  return handle(await fetch(`${API_BASE_URL}/users/${userId}`, {
    method: 'PATCH',
    headers: getHeaders(),
    body: JSON.stringify(payload)
  }))
}

/**
 * Add (or deduct, if negative) detection cases to a user's quota
 */
export const topupQuota = async (userId, add) => {
  return handle(await fetch(`${API_BASE_URL}/users/${userId}/topup`, {
    method: 'POST',
    headers: getHeaders(),
    body: JSON.stringify({ add })
  }))
}
