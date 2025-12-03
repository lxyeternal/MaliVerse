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
