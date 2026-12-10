import { getApiBaseUrl, requestJson } from './apiClient'

export { getApiBaseUrl }

export function fetchBackendHealth() {
  return requestJson('/api/health')
}

export function fetchTargets() {
  return requestJson('/api/targets')
}

export function fetchTargetById(id) {
  return requestJson(`/api/targets/${id}`)
}

export function createTarget(targetData) {
  return requestJson('/api/targets', {
    method: 'POST',
    body: JSON.stringify(targetData),
  })
}

export function updateTarget(id, targetData) {
  return requestJson(`/api/targets/${id}`, {
    method: 'PUT',
    body: JSON.stringify(targetData),
  })
}

export function deleteTarget(id) {
  return requestJson(`/api/targets/${id}`, {
    method: 'DELETE',
  })
}
