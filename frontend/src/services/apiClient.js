const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080'

export function extractErrorMessage(data, status) {
  const fallback = `Request failed with HTTP ${status}.`
  if (Array.isArray(data?.message)) {
    return data.message.join(' ')
  }
  if (typeof data?.message === 'string' && data.message.trim()) {
    return data.message
  }
  if (typeof data?.error === 'string' && data.error.trim()) {
    return data.error
  }
  return fallback
}

export async function parseErrorResponse(response) {
  try {
    const data = await response.json()
    return extractErrorMessage(data, response.status)
  } catch {
    return `Request failed with HTTP ${response.status}.`
  }
}

export function describeRequestError(context, err) {
  if (err?.isNetworkError) {
    return `${context}: network or CORS error communicating with ${API_BASE_URL}.`
  }
  if (typeof err?.status === 'number') {
    return `${context} (HTTP ${err.status}): ${err.message}`
  }
  return `${context}: ${err?.message || 'Unexpected request failure.'}`
}

async function performFetch(path, options) {
  try {
    return await fetch(`${API_BASE_URL}${path}`, options)
  } catch (cause) {
    const error = new Error(
      `Network error: unable to reach backend at ${API_BASE_URL}. Verify the backend server is running and CORS allows this origin.`,
      { cause },
    )
    error.isNetworkError = true
    throw error
  }
}

async function createHttpError(response) {
  const message = await parseErrorResponse(response)
  const error = new Error(message)
  error.status = response.status
  error.isApiError = true
  return error
}

export function getApiBaseUrl() {
  return API_BASE_URL
}

export async function requestJson(path, options = {}) {
  const response = await performFetch(path, {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...options,
  })

  if (!response.ok) {
    throw await createHttpError(response)
  }

  if (response.status === 204) {
    return null
  }

  return response.json()
}

export async function downloadBlob(path, fallbackFilename) {
  const response = await performFetch(path)
  if (!response.ok) {
    throw await createHttpError(response)
  }

  const blob = await response.blob()
  const objectUrl = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = objectUrl
    link.download = fallbackFilename
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    URL.revokeObjectURL(objectUrl)
  }
}
