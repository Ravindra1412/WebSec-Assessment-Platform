import { useState } from 'react'
import { describeRequestError } from '../services/apiClient'
import { startSqlmapExecution } from '../services/sqlmapApi'
import {
  formatUrlWithoutQuery,
  SQLMAP_FIXED_SCAN_PROFILE,
} from '../utils/assessmentConstants'

function SqlmapExecutionModal({
  assessment,
  sqlmapStatus,
  onClose,
  onStarted,
}) {
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')

  if (!assessment) {
    return null
  }

  const isSqlmapTool = assessment.assessmentTool === 'SQLmap'
  const isLocalLab = assessment.targetEnvironment === 'Local Lab'
  const isToolAvailable = Boolean(sqlmapStatus?.available)
  const safeDisplayUrl = formatUrlWithoutQuery(assessment.targetUrl)
  const canSubmit =
    isSqlmapTool && isLocalLab && isToolAvailable && authorizationConfirmed && !submitting

  async function handleConfirmSubmit(event) {
    event.preventDefault()
    if (!canSubmit) {
      return
    }
    setSubmitting(true)
    setErrorMessage('')
    try {
      const created = await startSqlmapExecution(assessment.id, authorizationConfirmed)
      if (onStarted) {
        await onStarted(created)
      }
      onClose()
    } catch (err) {
      setErrorMessage(describeRequestError('Unable to start SQLmap execution', err))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sqlmap-exec-modal-title"
    >
      <div className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-teal-400">
              Controlled SQLmap Direct Execution (WSL)
            </p>
            <h3 id="sqlmap-exec-modal-title" className="mt-1 text-lg font-semibold text-white">
              Confirm Authorized Local Lab SQLmap Scan
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer disabled:opacity-50"
          >
            Close
          </button>
        </div>

        <form onSubmit={handleConfirmSubmit} className="mt-4 space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Assessment</span>
              <span className="font-medium text-white">
                #{assessment.id} &mdash; {assessment.assessmentName}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Target</span>
              <span className="font-medium text-slate-200">{assessment.targetName}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Target Endpoint</span>
              <code className="break-all rounded bg-slate-900 px-2 py-0.5 text-sky-300">
                {safeDisplayUrl}
              </code>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Environment</span>
              <span
                className={`rounded-full border px-2 py-0.5 font-medium ${
                  isLocalLab
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                    : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                }`}
              >
                {assessment.targetEnvironment}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Fixed Conservative Profile</span>
              <code className="rounded bg-slate-900 px-2 py-0.5 text-teal-300">
                {SQLMAP_FIXED_SCAN_PROFILE}
              </code>
            </div>
          </div>

          {!isLocalLab && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              Execution blocked: Direct SQLmap execution is strictly limited to{' '}
              <strong>Local Lab</strong> targets.
            </div>
          )}

          {!isToolAvailable && (
            <div
              className={`rounded-lg border px-3.5 py-2.5 text-xs ${
                sqlmapStatus?.queryFailed
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              {sqlmapStatus?.message ||
                'SQLmap in Ubuntu-D WSL is not currently detected. Verify WSL distro Ubuntu-D and SQLMAP_SCRIPT_PATH.'}
            </div>
          )}

          <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-[11px] leading-relaxed text-slate-300">
            <strong className="text-white">Scan Limitations:</strong> Executes non-interactively
            with risk 1 / level 1 inside <code className="text-slate-200">Ubuntu-D</code> WSL,
            ignores external redirects, disables data dumping / database enumeration / OS shells,
            and records findings as <strong>Open</strong> (potential vectors requiring manual
            confirmation).
          </div>

          <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3.5 py-3 text-xs text-amber-100 leading-relaxed">
            Authorization confirmation is a <strong>user declaration</strong>, not independently
            verified authorization. Only test applications inside your authorized Local Lab.
          </div>

          <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={authorizationConfirmed}
              onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 text-teal-500 focus:ring-teal-500"
            />
            <span>
              I confirm explicit authorization to run this controlled SQLmap test against{' '}
              <strong className="text-white">{safeDisplayUrl}</strong> and understand this
              declaration is logged with the execution record.
            </span>
          </label>

          {errorMessage && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              {errorMessage}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={!canSubmit}
              className="rounded-lg border border-teal-500/40 bg-teal-600 px-4 py-2 text-xs font-semibold text-white hover:bg-teal-500 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50"
            >
              {submitting ? 'Starting SQLmap...' : 'Run SQLmap'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

export default SqlmapExecutionModal
