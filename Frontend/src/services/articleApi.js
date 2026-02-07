// Article API service

const API_BASE_URL = process.env.REACT_APP_API_URL || '/api'

const getAuthHeaders = () => {
  const token = localStorage.getItem('intelliradar_auth_token')
  return token ? { Authorization: `Bearer ${token}` } : {}
}

const apiCall = async (endpoint, options = {}) => {
  let normalizedEndpoint = endpoint
  if (API_BASE_URL.endsWith('/api') && endpoint.startsWith('/api/')) {
    normalizedEndpoint = endpoint.substring(4)
  }

  const url = `${API_BASE_URL}${normalizedEndpoint}`
  const headers = {
    'Content-Type': 'application/json',
    ...getAuthHeaders(),
    ...options.headers,
  }

  const response = await fetch(url, { ...options, headers })

  if (!response.ok) {
    const errorText = await response.text()
    const error = new Error(`HTTP ${response.status}: ${errorText}`)
    error.status = response.status
    throw error
  }

  return response.json()
}

// Public
export const getArticles = (params = {}) => {
  const qs = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') qs.append(k, v)
  })
  const query = qs.toString()
  return apiCall(`/api/articles${query ? `?${query}` : ''}`)
}

export const getArticle = (slug) => apiCall(`/api/articles/slug/${encodeURIComponent(slug)}`)

// Admin
export const getAdminArticles = (params = {}) => {
  const qs = new URLSearchParams()
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') qs.append(k, v)
  })
  const query = qs.toString()
  return apiCall(`/api/articles/admin/list${query ? `?${query}` : ''}`)
}

export const getAdminArticle = (id) => apiCall(`/api/articles/admin/${id}`)

export const createArticle = (data) =>
  apiCall('/api/articles', { method: 'POST', body: JSON.stringify(data) })

export const updateArticle = (id, data) =>
  apiCall(`/api/articles/${id}`, { method: 'PUT', body: JSON.stringify(data) })

export const deleteArticle = (id) =>
  apiCall(`/api/articles/${id}`, { method: 'DELETE' })

// Image upload (FormData, no Content-Type header)
export const uploadArticleImage = async (file) => {
  const token = localStorage.getItem('intelliradar_auth_token')
  const formData = new FormData()
  formData.append('file', file)

  const response = await fetch(`${API_BASE_URL}/articles/upload-image`, {
    method: 'POST',
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: formData,
  })

  if (!response.ok) {
    const errorText = await response.text()
    throw new Error(`Upload failed: ${errorText}`)
  }

  return response.json()
}
