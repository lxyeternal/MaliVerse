// API service for User Detection
import { setAuthToken } from './api'

const API_BASE_URL = process.env.REACT_APP_API_URL || '/api'

// Helper function to get auth token
const STORAGE_KEY = 'intelliradar_auth_token'
const getAuthToken = () => {
  const token = localStorage.getItem(STORAGE_KEY)
  return token
}

// Generic API call function with auth
const apiCallWithAuth = async (endpoint, options = {}) => {
  let normalizedEndpoint = endpoint
  if (API_BASE_URL.endsWith('/api') && endpoint.startsWith('/api/')) {
    normalizedEndpoint = endpoint.substring(4)
  }

  const url = `${API_BASE_URL}${normalizedEndpoint}`
  const token = getAuthToken()

  try {
    const headers = {
      ...options.headers,
    }

    if (token) {
      headers.Authorization = `Bearer ${token}`
    }

    // Don't set Content-Type for FormData
    if (!(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json'
    }

    const response = await fetch(url, {
      headers,
      ...options,
    })

    if (!response.ok) {
      const errorText = await response.text()
      const error = new Error(`HTTP error! status: ${response.status}`)
      error.status = response.status
      error.body = errorText
      throw error
    }

    return await response.json()
  } catch (error) {
    console.error('API call failed:', error)
    throw error
  }
}

// Upload file for detection
export const uploadFileForDetection = async (file, packageName, packageVersion, packageManager = 'pypi') => {
  const formData = new FormData()
  formData.append('file', file)
  if (packageName) {
    formData.append('package_name', packageName)
  }
  if (packageVersion) {
    formData.append('package_version', packageVersion)
  }
  formData.append('package_manager', packageManager)

  return apiCallWithAuth('/api/userdetect/upload', {
    method: 'POST',
    body: formData,
  })
}

// Get user's upload list
export const getUserUploads = async (options = {}) => {
  const { page = 1, pageSize = 20, limit, status } = options
  const actualPageSize = limit || pageSize
  let endpoint = `/api/userdetect/uploads?page=${page}&page_size=${actualPageSize}`
  if (status) {
    endpoint += `&status=${encodeURIComponent(status)}`
  }
  return apiCallWithAuth(endpoint)
}

// Get upload detail
export const getUploadDetail = async (uploadId) => {
  if (!uploadId) {
    throw new Error('Upload ID is required')
  }
  return apiCallWithAuth(`/api/userdetect/uploads/${encodeURIComponent(uploadId)}`)
}

// Delete upload
export const deleteUpload = async (uploadId) => {
  if (!uploadId) {
    throw new Error('Upload ID is required')
  }
  return apiCallWithAuth(`/api/userdetect/uploads/${encodeURIComponent(uploadId)}`, {
    method: 'DELETE',
  })
}

// Get user statistics
export const getUserDetectStatistics = async () => {
  return apiCallWithAuth('/api/userdetect/statistics')
}

// Check user-detect service health
export const checkUserDetectHealth = async () => {
  return apiCallWithAuth('/api/userdetect/health')
}

export default {
  uploadFileForDetection,
  getUserUploads,
  getUploadDetail,
  deleteUpload,
  getUserDetectStatistics,
  checkUserDetectHealth,
}
