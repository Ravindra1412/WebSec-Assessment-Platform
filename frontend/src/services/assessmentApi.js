import { downloadBlob, requestJson } from './apiClient'

export function fetchAssessments(filters = {}) {
  const params = new URLSearchParams()
  if (filters.targetId) params.set('targetId', filters.targetId)
  if (filters.tool) params.set('tool', filters.tool)
  if (filters.status) params.set('status', filters.status)

  const query = params.toString()
  return requestJson(query ? `/api/assessments?${query}` : '/api/assessments')
}

export function fetchAssessmentById(id) {
  return requestJson(`/api/assessments/${id}`)
}

export function createAssessment(assessmentData) {
  return requestJson('/api/assessments', {
    method: 'POST',
    body: JSON.stringify(assessmentData),
  })
}

export function updateAssessment(id, assessmentData) {
  return requestJson(`/api/assessments/${id}`, {
    method: 'PUT',
    body: JSON.stringify(assessmentData),
  })
}

export function deleteAssessment(id) {
  return requestJson(`/api/assessments/${id}`, {
    method: 'DELETE',
  })
}

export function fetchAssessmentSummary(assessmentId) {
  return requestJson(`/api/assessments/${assessmentId}/summary`)
}

export function downloadAssessmentPdf(assessmentId) {
  return downloadBlob(
    `/api/assessments/${assessmentId}/export/pdf`,
    `websec-assessment-${assessmentId}-report.pdf`,
  )
}

export function downloadAssessmentCsv(assessmentId) {
  return downloadBlob(
    `/api/assessments/${assessmentId}/export/csv`,
    `websec-assessment-${assessmentId}-findings.csv`,
  )
}

export function downloadAssessmentSummaryCsv(assessmentId) {
  return downloadBlob(
    `/api/assessments/${assessmentId}/export/summary/csv`,
    `websec-assessment-${assessmentId}-summary.csv`,
  )
}
