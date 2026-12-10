import { requestJson } from './apiClient'

export async function fetchNmapStatus() {
  return requestJson('/api/tools/nmap/status')
}

export async function startNmapExecution(assessmentId, authorizationConfirmed) {
  return requestJson(`/api/assessments/${assessmentId}/nmap-executions`, {
    method: 'POST',
    body: JSON.stringify({ authorizationConfirmed: Boolean(authorizationConfirmed) }),
  })
}

export async function fetchNmapExecutions(assessmentId) {
  return requestJson(`/api/assessments/${assessmentId}/nmap-executions`)
}

export async function fetchNmapExecution(executionId) {
  return requestJson(`/api/nmap-executions/${executionId}`)
}

export async function cancelNmapExecution(executionId) {
  return requestJson(`/api/nmap-executions/${executionId}/cancel`, {
    method: 'POST',
  })
}
