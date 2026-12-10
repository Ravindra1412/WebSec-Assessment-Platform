import { useCallback, useEffect, useRef, useState } from 'react'
import {
  deleteReport,
  downloadReportFile,
  fetchReportsForAssessment,
  uploadReport,
} from '../services/reportApi'
import {
  formatFileSize,
  MAX_REPORT_SIZE_BYTES,
  REPORT_FORMAT_RULES,
} from '../utils/assessmentConstants'
import { PARSING_STATUS_BADGE_STYLES } from '../utils/findingConstants'
import DeleteConfirmModal from './DeleteConfirmModal'

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function ReportManager({ assessment, onFindingsChanged }) {
  const [reports, setReports] = useState([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [selectedFile, setSelectedFile] = useState(null)
  const [uploading, setUploading] = useState(false)
  const [uploadProgress, setUploadProgress] = useState(0)
  const [downloadingId, setDownloadingId] = useState(null)
  const [reportToDelete, setReportToDelete] = useState(null)
  const [deleting, setDeleting] = useState(false)
  const [feedback, setFeedback] = useState({ type: '', message: '' })

  const fileInputRef = useRef(null)
  const formatRule = REPORT_FORMAT_RULES[assessment.assessmentTool] || {
    extensions: [],
    accept: '',
    guidance: 'Select a supported report file (max 10 MB).',
  }

  const reloadReports = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await fetchReportsForAssessment(assessment.id)
      setReports(Array.isArray(data) ? data : [])
    } catch (err) {
      setLoadError(`Unable to load reports (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }, [assessment.id])

  useEffect(() => {
    let active = true

    async function loadInitial() {
      try {
        const data = await fetchReportsForAssessment(assessment.id)
        if (!active) return
        setReports(Array.isArray(data) ? data : [])
        setLoadError('')
      } catch (err) {
        if (!active) return
        setLoadError(`Unable to load reports (${err.message}).`)
      } finally {
        if (active) {
          setLoading(false)
        }
      }
    }

    loadInitial()
    return () => {
      active = false
    }
  }, [assessment.id])

  function handleFileChange(event) {
    const file = event.target.files?.[0] || null
    setSelectedFile(file)
    setUploadProgress(0)
    setFeedback({ type: '', message: '' })
  }

  function validateSelectedFile(file) {
    if (!file) {
      return 'Please select a report file to upload.'
    }
    if (file.size <= 0) {
      return 'Selected file is empty.'
    }
    if (file.size > MAX_REPORT_SIZE_BYTES) {
      return 'Selected file exceeds the 10 MB maximum upload limit.'
    }
    const nameParts = file.name.split('.')
    const ext = nameParts.length > 1 ? nameParts.pop().toLowerCase() : ''
    if (!formatRule.extensions.includes(ext)) {
      return `Unsupported extension ".${ext || 'none'}" for ${assessment.assessmentTool}. ${formatRule.guidance}`
    }
    return ''
  }

  async function handleUpload(event) {
    event.preventDefault()
    const validationMessage = validateSelectedFile(selectedFile)
    if (validationMessage) {
      setFeedback({ type: 'error', message: validationMessage })
      return
    }

    setUploading(true)
    setUploadProgress(0)
    setFeedback({ type: '', message: '' })

    try {
      const created = await uploadReport(assessment.id, selectedFile, setUploadProgress)
      setReports((prev) => [created, ...prev])
      setSelectedFile(null)
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
      setFeedback({
        type: 'success',
        message: `Uploaded "${created.originalFilename}" (${formatFileSize(created.fileSize)}). Parsing status: ${created.parsingStatus} (${created.extractedFindingCount ?? 0} findings). Assessment status remains ${assessment.status}.`,
      })
      if (typeof onFindingsChanged === 'function') {
        onFindingsChanged()
      }
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
    } finally {
      setUploading(false)
    }
  }

  async function handleDownload(report) {
    setDownloadingId(report.id)
    setFeedback({ type: '', message: '' })
    try {
      await downloadReportFile(report.id, report.originalFilename)
    } catch (err) {
      setFeedback({ type: 'error', message: `Download failed: ${err.message}` })
    } finally {
      setDownloadingId(null)
    }
  }

  async function handleConfirmDelete() {
    if (!reportToDelete) return
    setDeleting(true)
    setFeedback({ type: '', message: '' })
    try {
      await deleteReport(reportToDelete.id)
      setReports((prev) => prev.filter((item) => item.id !== reportToDelete.id))
      setFeedback({
        type: 'success',
        message: `Deleted report "${reportToDelete.originalFilename}".`,
      })
      setReportToDelete(null)
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
    } finally {
      setDeleting(false)
    }
  }

  return (
    <section className="mt-5 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-sm font-semibold text-white">Report Management</h4>
          <p className="mt-0.5 text-xs text-slate-400">{formatRule.guidance}</p>
        </div>
        <button
          type="button"
          onClick={reloadReports}
          disabled={loading}
          className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-60 cursor-pointer"
        >
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>
      </div>

      <p className="mt-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-[11px] text-slate-300">
        {assessment.assessmentTool === 'Wireshark'
          ? 'Wireshark PCAP/PCAPNG captures are stored as evidence and are not automatically parsed into vulnerabilities. Log manual findings in Findings Management.'
          : 'Supported scanner reports are parsed safely after upload to extract findings. Uploading does not mark the assessment Completed.'}
      </p>

      <form onSubmit={handleUpload} className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center">
        <input
          ref={fileInputRef}
          type="file"
          accept={formatRule.accept}
          onChange={handleFileChange}
          disabled={uploading}
          className="block w-full text-xs text-slate-300 file:mr-3 file:rounded-lg file:border file:border-slate-700 file:bg-slate-800 file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-slate-200 hover:file:bg-slate-700 cursor-pointer"
        />
        <button
          type="submit"
          disabled={uploading || !selectedFile}
          className="shrink-0 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-60 cursor-pointer"
        >
          {uploading ? `Uploading (${uploadProgress}%)` : 'Upload Report'}
        </button>
      </form>

      {selectedFile && !uploading && (
        <p className="mt-2 text-xs text-slate-400">
          Selected: <span className="text-slate-200">{selectedFile.name}</span> (
          {formatFileSize(selectedFile.size)})
        </p>
      )}

      {uploading && (
        <div className="mt-3">
          <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-sky-500 transition-all"
              style={{ width: `${uploadProgress}%` }}
            />
          </div>
        </div>
      )}

      {feedback.message && (
        <div
          role="status"
          className={`mt-3 rounded-lg border px-3 py-2 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
          }`}
        >
          {feedback.message}
        </div>
      )}

      {loadError && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          {loadError}
        </div>
      )}

      <div className="mt-4">
        {loading ? (
          <div className="space-y-2" aria-busy="true">
            <div className="h-10 animate-pulse rounded-lg bg-slate-800/70" />
            <div className="h-10 animate-pulse rounded-lg bg-slate-800/50" />
          </div>
        ) : reports.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 bg-slate-900/40 p-4 text-center text-xs text-slate-400">
            No reports uploaded for this assessment yet.
          </div>
        ) : (
          <ul className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-900/40">
            {reports.map((report) => {
              const parseStyle =
                PARSING_STATUS_BADGE_STYLES[report.parsingStatus] ||
                'border-slate-700 bg-slate-800 text-slate-300'

              return (
                <li
                  key={report.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="truncate font-medium text-white">{report.originalFilename}</p>
                      <span
                        className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-medium ${parseStyle}`}
                      >
                        {report.parsingStatus || 'Not Applicable'} ({report.extractedFindingCount ?? 0})
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-slate-400">
                      .{report.fileExtension} &middot; {formatFileSize(report.fileSize)} &middot;{' '}
                      {report.contentType} &middot; Uploaded {formatDateTime(report.uploadedAt)}
                    </p>
                    {report.parsingMessage && (
                      <p className="mt-1 text-[11px] text-slate-300">{report.parsingMessage}</p>
                    )}
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleDownload(report)}
                      disabled={downloadingId === report.id}
                      className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-sky-500/20 disabled:opacity-60 cursor-pointer"
                    >
                      {downloadingId === report.id ? 'Downloading...' : 'Download'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setReportToDelete(report)}
                      className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                    >
                      Delete
                    </button>
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </div>

      <DeleteConfirmModal
        title="Delete Uploaded Report"
        itemName={reportToDelete?.originalFilename}
        itemDetail={
          reportToDelete
            ? `${reportToDelete.tool} (.${reportToDelete.fileExtension}, ${formatFileSize(reportToDelete.fileSize)})`
            : ''
        }
        warningText="Deletes this report metadata and stored file. The linked assessment and target remain intact."
        deleting={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setReportToDelete(null)}
      />
    </section>
  )
}

export default ReportManager
