import { useState } from 'react'
import {
  FINDING_STATUSES,
  SEVERITY_BADGE_STYLES,
} from '../utils/findingConstants'

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function FindingDetails({ finding, onClose, onStatusChange }) {
  const [updatingStatus, setUpdatingStatus] = useState(false)
  const [statusError, setStatusError] = useState('')

  if (!finding) return null

  const sevStyle =
    SEVERITY_BADGE_STYLES[finding.severity] || 'border-slate-700 bg-slate-800 text-slate-300'

  async function handleStatusSelect(event) {
    const nextStatus = event.target.value
    if (nextStatus === finding.status) return

    setUpdatingStatus(true)
    setStatusError('')
    try {
      await onStatusChange(finding.id, nextStatus)
    } catch (err) {
      setStatusError(err.message)
    } finally {
      setUpdatingStatus(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-details-title"
    >
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-slate-400">Finding #{finding.id}</span>
              <span
                className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${sevStyle}`}
              >
                {finding.severity}
              </span>
              <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-800 px-2.5 py-0.5 text-xs text-slate-200">
                {finding.sourceType}
              </span>
            </div>
            <h3 id="finding-details-title" className="mt-2 text-lg font-semibold text-white">
              {finding.title}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            Close
          </button>
        </div>

        <div className="mt-5 grid gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs sm:grid-cols-2">
          <div>
            <p className="text-slate-400">Assessment</p>
            <p className="mt-1 font-medium text-white">
              #{finding.assessmentId} &middot; {finding.assessmentName} ({finding.assessmentTool})
            </p>
          </div>
          <div>
            <p className="text-slate-400">Source Report</p>
            <p className="mt-1 text-slate-200">
              {finding.reportFilename
                ? `#${finding.reportId} · ${finding.reportFilename}`
                : 'Manual entry (no attached report)'}
            </p>
          </div>
          <div>
            <p className="text-slate-400">Category</p>
            <p className="mt-1 text-slate-200">{finding.category || 'Not specified'}</p>
          </div>
          <div>
            <p className="text-slate-400">CVE ID</p>
            <p className="mt-1 font-mono text-slate-200">{finding.cveId || 'Not provided'}</p>
          </div>
          <div className="sm:col-span-2">
            <p className="text-slate-400">Affected Asset</p>
            <code className="mt-1 block break-all rounded bg-slate-900 px-2.5 py-1 text-sky-300">
              {finding.affectedAsset || 'Not specified'}
            </code>
          </div>
          <div>
            <p className="text-slate-400">Triage Status</p>
            <select
              aria-label="Update finding status"
              value={finding.status}
              onChange={handleStatusSelect}
              disabled={updatingStatus}
              className="mt-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white focus:border-sky-500 focus:outline-none"
            >
              {FINDING_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </div>
          <div>
            <p className="text-slate-400">Timestamps</p>
            <p className="mt-1 text-slate-300">Created: {formatDateTime(finding.createdAt)}</p>
            <p className="text-slate-400">Updated: {formatDateTime(finding.updatedAt)}</p>
          </div>
        </div>

        {statusError && (
          <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {statusError}
          </div>
        )}

        <div className="mt-4 space-y-3 text-xs">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="font-semibold text-slate-300">Description</p>
            <p className="mt-1.5 whitespace-pre-wrap break-words leading-relaxed text-slate-200">
              {finding.description}
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="font-semibold text-slate-300">Supporting Evidence</p>
            <pre className="mt-1.5 max-h-60 overflow-y-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-slate-300">
              {finding.evidence || 'No supporting evidence recorded.'}
            </pre>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="font-semibold text-slate-300">Recommendation</p>
            <p className="mt-1.5 whitespace-pre-wrap break-words leading-relaxed text-slate-200">
              {finding.recommendation || 'No remediation recommendation provided.'}
            </p>
          </div>
        </div>

        <p className="mt-4 text-[11px] text-slate-400">
          Note: Imported findings reflect parsed tool output and require manual analyst verification.
        </p>
      </div>
    </div>
  )
}

export default FindingDetails
