import { downloadBlob, extractErrorMessage, getApiBaseUrl, requestJson } from './apiClient'

export function fetchReportsForAssessment(assessmentId) {
  return requestJson(`/api/assessments/${assessmentId}/reports`)
}

export function fetchReportMetadata(reportId) {
  return requestJson(`/api/reports/${reportId}`)
}

export function deleteReport(reportId) {
  return requestJson(`/api/reports/${reportId}`, {
    method: 'DELETE',
  })
}

export function uploadReport(assessmentId, file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', `${getApiBaseUrl()}/api/assessments/${assessmentId}/reports`)

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && typeof onProgress === 'function') {
        const percent = Math.round((event.loaded / event.total) * 100)
        onProgress(percent)
      }
    }

    xhr.onload = () => {
      let parsed = null
      try {
        parsed = xhr.responseText ? JSON.parse(xhr.responseText) : null
      } catch {
        parsed = null
      }

      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed)
      } else {
        reject(new Error(extractErrorMessage(parsed, xhr.status)))
      }
    }

    xhr.onerror = () => {
      reject(new Error('Network error while uploading report.'))
    }

    const formData = new FormData()
    formData.append('file', file)
    xhr.send(formData)
  })
}

export function downloadReportFile(reportId, originalFilename) {
  return downloadBlob(`/api/reports/${reportId}/download`, originalFilename || `report-${reportId}`)
}
