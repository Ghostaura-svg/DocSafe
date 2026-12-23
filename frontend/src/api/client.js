const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000').replace(
  /\/$/,
  '',
)

const TOKEN_STORAGE_KEY = 'docusafe_access_token'

export function getStoredToken() {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY)
}

export function setStoredToken(token) {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token)
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY)
  }
}

async function parseErrorMessage(response) {
  try {
    const data = await response.json()
    if (typeof data?.detail === 'string') {
      return data.detail
    }
    if (Array.isArray(data?.detail) && data.detail.length > 0) {
      return data.detail.map((item) => item.msg || 'Invalid input').join(' ')
    }
  } catch {
    // Ignore non-JSON error bodies
  }
  return `Request failed with status ${response.status}`
}

async function apiRequest(
  path,
  { token, method = 'GET', body, headers = {}, onUnauthorized } = {},
) {
  const requestHeaders = { ...headers }
  if (token) {
    requestHeaders.Authorization = `Bearer ${token}`
  }

  let response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: requestHeaders,
      body,
    })
  } catch {
    throw new Error('Unable to reach the DocuSafe API server. Verify the backend is running.')
  }

  if (response.status === 401 && onUnauthorized) {
    onUnauthorized()
  }

  if (!response.ok) {
    const error = new Error(await parseErrorMessage(response))
    if (response.status === 429) error.retryAfter = Number(response.headers.get('Retry-After'))
    throw error
  }

  if (response.status === 204) {
    return null
  }
  return response.json()
}

export function fetchHealthStatus() {
  return apiRequest('/health/database')
}

export function registerUser({ full_name, email, password }) {
  return apiRequest('/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ full_name, email, password }),
  })
}

export function loginUser({ email, password }) {
  return apiRequest('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
}

export function logoutUser(token) {
  if (!token) return Promise.resolve(null)
  return apiRequest('/api/auth/logout', {
    method: 'POST',
    token,
  }).catch(() => null)
}

export function fetchCurrentUser(token, onUnauthorized) {
  return apiRequest('/api/auth/me', { token, onUnauthorized })
}

export function fetchUploadPolicy(token, onUnauthorized) {
  return apiRequest('/api/documents/policy', { token, onUnauthorized })
}

export function listDocuments(token, onUnauthorized) {
  return apiRequest('/api/documents', { token, onUnauthorized })
}

export function deleteAccount(token, password, onUnauthorized) {
  return apiRequest('/api/auth/me', {
    token,
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current_password: password }),
    onUnauthorized,
  })
}

export function changePassword(token, current, next, onUnauthorized) {
  return apiRequest('/api/auth/password', {
    token,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ current_password: current, new_password: next }),
    onUnauthorized,
  })
}

export function uploadDocument(token, file, options = {}) {
  return sendFile('/api/documents', token, file, options)
}

function sendFile(path, token, file, { onProgress, onUnauthorized }) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', API_BASE_URL + path)
    if (token) {
      xhr.setRequestHeader('Authorization', `Bearer ${token}`)
    }

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && typeof onProgress === 'function') {
        const pct = Math.min(100, Math.round((event.loaded / event.total) * 100))
        onProgress(pct)
      }
    }

    xhr.onload = () => {
      if (xhr.status === 401 && onUnauthorized) {
        onUnauthorized()
      }
      let parsed = null
      try {
        parsed = xhr.responseText ? JSON.parse(xhr.responseText) : null
      } catch {
        parsed = null
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed)
        return
      }
      if (typeof parsed?.detail === 'string') {
        reject(new Error(parsed.detail))
      } else if (Array.isArray(parsed?.detail) && parsed.detail.length > 0) {
        reject(new Error(parsed.detail.map((item) => item.msg || 'Invalid input').join(' ')))
      } else {
        reject(new Error(`Upload failed with status ${xhr.status}`))
      }
    }

    xhr.onerror = () => {
      reject(new Error('Unable to reach the DocuSafe API server during upload.'))
    }

    const formData = new FormData()
    formData.append('file', file)
    xhr.send(formData)
  })
}

export async function downloadDocument(token, documentId, fallbackFilename, onUnauthorized) {
  let response
  try {
    response = await fetch(`${API_BASE_URL}/api/documents/${documentId}/download`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${token}`,
      },
    })
  } catch {
    throw new Error('Unable to reach the DocuSafe API server during download.')
  }

  if (response.status === 401 && onUnauthorized) {
    onUnauthorized()
  }

  if (!response.ok) {
    throw new Error(await parseErrorMessage(response))
  }

  const blob = await response.blob()
  const disposition = response.headers.get('Content-Disposition') || ''
  let filename = fallbackFilename || 'document'
  const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i)
  const asciiMatch = disposition.match(/filename="([^"]+)"/i)
  if (utf8Match?.[1]) {
    try {
      filename = decodeURIComponent(utf8Match[1])
    } catch {
      filename = fallbackFilename || 'document'
    }
  } else if (asciiMatch?.[1]) {
    filename = asciiMatch[1]
  }

  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

export function deleteDocument(token, documentId, onUnauthorized) {
  return apiRequest(`/api/documents/${documentId}`, {
    method: 'DELETE',
    token,
    onUnauthorized,
  })
}

export function listAuditLogs(token, limit = 50, onUnauthorized) {
  return apiRequest(`/api/audit-logs?limit=${limit}`, { token, onUnauthorized })
}

export function prepareVisualizeDocument(token, file, onUnauthorized, mode, onProgress) {
  const query = mode === 'gcm' ? 'gcm_demo=true' : 'block_demo=true'
  return sendFile('/api/documents/prepare-visualize?' + query, token, file, {
    onUnauthorized,
    onProgress,
  })
}

export function commitVisualizeDocument(token, previewId, onUnauthorized) {
  return apiRequest(`/api/documents/commit-visualize/${previewId}`, {
    method: 'POST',
    token,
    onUnauthorized,
  })
}

export function uploadAndVisualizeDocument(token, file, onUnauthorized) {
  const formData = new FormData()
  formData.append('file', file)
  return apiRequest('/api/documents/encrypt-visualize', {
    method: 'POST',
    token,
    body: formData,
    onUnauthorized,
  })
}

export function fetchCiphertextPreview(token, documentId, onUnauthorized) {
  return apiRequest(`/api/documents/${documentId}/ciphertext-preview`, {
    token,
    onUnauthorized,
  })
}

export function recoverPassword(action, data) {
  return apiRequest('/api/auth/recovery/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  })
}
