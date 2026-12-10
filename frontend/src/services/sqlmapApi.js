import { requestJson } from './apiClient'

export async function fetchSqlmapStatus() {
  return requestJson('/api/tools/sqlmap/status')
}

export async function startSqlmapExecution(assessmentId, authorizationConfirmed) {
  return requestJson(`/api/assessments/${assessmentId}/sqlmap-executions`, {
    method: 'POST',
    body: JSON.stringify({ authorizationConfirmed: Boolean(authorizationConfirmed) }),
  })
}

export async function fetchSqlmapExecutions(assessmentId) {
  return requestJson(`/api/assessments/${assessmentId}/sqlmap-executions`)
}

export async function fetchSqlmapExecution(executionId) {
  return requestJson(`/api/sqlmap-executions/${executionId}`)
}

export async function cancelSqlmapExecution(executionId) {
  return requestJson(`/api/sqlmap-executions/${executionId}/cancel`, {
    method: 'POST',
  })
}
