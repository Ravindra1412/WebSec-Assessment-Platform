import { requestJson } from './apiClient'

export function fetchFindings(filters = {}) {
  const params = new URLSearchParams()
  if (filters.assessmentId) params.set('assessmentId', filters.assessmentId)
  if (filters.reportId) params.set('reportId', filters.reportId)
  if (filters.severity) params.set('severity', filters.severity)
  if (filters.status) params.set('status', filters.status)
  if (filters.sourceType) params.set('sourceType', filters.sourceType)
  if (filters.category) params.set('category', filters.category)
  if (filters.search && filters.search.trim()) params.set('search', filters.search.trim())

  const query = params.toString()
  return requestJson(query ? `/api/findings?${query}` : '/api/findings')
}

export function fetchFindingById(id) {
  return requestJson(`/api/findings/${id}`)
}

export function fetchFindingsForAssessment(assessmentId) {
  return requestJson(`/api/assessments/${assessmentId}/findings`)
}

export function fetchFindingsForReport(reportId) {
  return requestJson(`/api/reports/${reportId}/findings`)
}

export function createFinding(payload) {
  return requestJson('/api/findings', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export function updateFinding(id, payload) {
  return requestJson(`/api/findings/${id}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  })
}

export function updateFindingStatus(id, status) {
  return requestJson(`/api/findings/${id}/status`, {
    method: 'PATCH',
    body: JSON.stringify({ status }),
  })
}

export function deleteFinding(id) {
  return requestJson(`/api/findings/${id}`, {
    method: 'DELETE',
  })
}
