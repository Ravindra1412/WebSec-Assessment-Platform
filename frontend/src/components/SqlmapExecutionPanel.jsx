import { useCallback, useEffect, useState } from 'react'
import { describeRequestError } from '../services/apiClient'
import {
  cancelSqlmapExecution,
  fetchSqlmapExecution,
  fetchSqlmapExecutions,
  fetchSqlmapStatus,
} from '../services/sqlmapApi'
import {
  EXECUTION_STATUS_BADGE_STYLES,
  SQLMAP_FIXED_SCAN_PROFILE,
} from '../utils/assessmentConstants'
import SqlmapExecutionModal from './SqlmapExecutionModal'

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function SqlmapExecutionPanel({
  assessment,
  onExecutionCompleted,
  onOpenFindings,
  onOpenReportPreview,
}) {
  const [sqlmapStatus, setSqlmapStatus] = useState(null)
  const [executions, setExecutions] = useState([])
  const [loading, setLoading] = useState(true)
  const [errorMessage, setErrorMessage] = useState('')
  const [cancellingId, setCancellingId] = useState(null)
  const [showRunModal, setShowRunModal] = useState(false)

  const isSqlmapTool = assessment?.assessmentTool === 'SQLmap'
  const isLocalLab = assessment?.targetEnvironment === 'Local Lab'

  const loadPanelData = useCallback(async () => {
    if (!assessment || !isSqlmapTool) {
      setLoading(false)
      return
    }
    setErrorMessage('')
    try {
      const [statusData, historyData] = await Promise.all([
        fetchSqlmapStatus(),
        fetchSqlmapExecutions(assessment.id),
      ])
      setSqlmapStatus(statusData)
      setExecutions(Array.isArray(historyData) ? historyData : [])
    } catch (err) {
      setErrorMessage(describeRequestError('Unable to load SQLmap execution status', err))
    } finally {
      setLoading(false)
    }
  }, [assessment, isSqlmapTool])

  useEffect(() => {
    let active = true

    async function initLoad() {
      if (!assessment || !isSqlmapTool) {
        if (active) setLoading(false)
        return
      }
      try {
        const [statusData, historyData] = await Promise.all([
          fetchSqlmapStatus(),
          fetchSqlmapExecutions(assessment.id),
        ])
        if (!active) return
        setSqlmapStatus(statusData)
        setExecutions(Array.isArray(historyData) ? historyData : [])
        setErrorMessage('')
      } catch (err) {
        if (!active) return
        setErrorMessage(describeRequestError('Unable to load SQLmap execution status', err))
      } finally {
        if (active) setLoading(false)
      }
    }

    initLoad()
    return () => {
      active = false
    }
  }, [assessment, isSqlmapTool])

  const activeExecution = executions.find(
    (item) => item.status === 'Pending' || item.status === 'Running'
  )

  useEffect(() => {
    if (!activeExecution) {
      return undefined
    }

    const timer = setInterval(async () => {
      try {
        const latest = await fetchSqlmapExecution(activeExecution.id)
        setExecutions((prev) =>
          prev.map((row) => (row.id === latest.id ? latest : row))
        )
        if (latest.status !== 'Pending' && latest.status !== 'Running') {
          if (onExecutionCompleted) {
            await onExecutionCompleted(latest)
          }
        }
      } catch (err) {
        setErrorMessage(describeRequestError('Unable to poll SQLmap execution status', err))
      }
    }, 2500)

    return () => clearInterval(timer)
  }, [activeExecution, onExecutionCompleted])

  async function handleCancelExecution(executionId) {
    setCancellingId(executionId)
    setErrorMessage('')
    try {
      const updated = await cancelSqlmapExecution(executionId)
      setExecutions((prev) =>
        prev.map((row) => (row.id === updated.id ? updated : row))
      )
      if (onExecutionCompleted) {
        await onExecutionCompleted(updated)
      }
    } catch (err) {
      setErrorMessage(describeRequestError('Unable to cancel SQLmap execution', err))
    } finally {
      setCancellingId(null)
    }
  }

  async function handleStartedExecution() {
    await loadPanelData()
    if (onExecutionCompleted) {
      await onExecutionCompleted(null)
    }
  }

  if (!isSqlmapTool) {
    return null
  }

  const latestCompleted = executions.find((item) => item.status === 'Completed')
  const latestFailed = executions.find((item) => item.status === 'Failed')

  return (
    <section className="mt-6 border-t border-slate-800 pt-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h4 className="text-sm font-semibold text-white">
            Direct SQLmap Execution (Local Lab Only &middot; Ubuntu-D WSL)
          </h4>
          <p className="mt-0.5 text-xs text-slate-400">
            Fixed conservative profile:{' '}
            <code className="rounded bg-slate-950 px-1.5 py-0.5 text-teal-300">
              {SQLMAP_FIXED_SCAN_PROFILE}
            </code>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {sqlmapStatus && (
            <span
              className={`rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                sqlmapStatus.available
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              {sqlmapStatus.available
                ? sqlmapStatus.version || 'SQLmap Available'
                : 'SQLmap Unavailable'}
            </span>
          )}

          <button
            type="button"
            onClick={loadPanelData}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            Refresh Status
          </button>

          {isLocalLab && (
            <button
              type="button"
              disabled={!sqlmapStatus?.available || Boolean(activeExecution)}
              onClick={() => setShowRunModal(true)}
              className="rounded-lg border border-teal-500/40 bg-teal-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-500 cursor-pointer disabled:cursor-not-allowed disabled:opacity-50"
            >
              {activeExecution ? 'Scan Running...' : 'Run SQLmap'}
            </button>
          )}
        </div>
      </div>

      {!loading && sqlmapStatus && !sqlmapStatus.available && (
        <div className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
          {sqlmapStatus.message}
        </div>
      )}

      {!isLocalLab && (
        <div className="mt-3 rounded-lg border border-slate-700 bg-slate-950/60 px-3.5 py-2.5 text-xs text-slate-300">
          Direct SQLmap execution is unavailable because this target&apos;s environment is{' '}
          <strong className="text-white">{assessment.targetEnvironment}</strong>. Only{' '}
          <strong className="text-emerald-300">Local Lab</strong> targets may run SQLmap directly;
          use Report Import or Manual Findings instead.
        </div>
      )}

      {errorMessage && (
        <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
          {errorMessage}
        </div>
      )}

      {activeExecution && (
        <div className="mt-4 rounded-xl border border-sky-500/30 bg-sky-500/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-sky-400" />
              <div>
                <p className="text-xs font-semibold text-white">
                  Execution #{activeExecution.id} &mdash; {activeExecution.status}
                </p>
                <p className="mt-0.5 text-[11px] text-sky-200">
                  Started: {formatDateTime(activeExecution.startedAt)} | Host:{' '}
                  <code>{activeExecution.targetHost}</code>
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={cancellingId === activeExecution.id}
              onClick={() => handleCancelExecution(activeExecution.id)}
              className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/25 cursor-pointer disabled:opacity-50"
            >
              {cancellingId === activeExecution.id ? 'Cancelling...' : 'Cancel Scan'}
            </button>
          </div>
          {activeExecution.summaryMessage && (
            <p className="mt-2 text-xs text-slate-200">{activeExecution.summaryMessage}</p>
          )}
        </div>
      )}

      {!activeExecution && latestCompleted && (
        <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-xs font-semibold text-emerald-300">
                Latest SQLmap Execution Completed (#{latestCompleted.id})
              </p>
              <p className="mt-1 text-xs text-slate-200">
                {latestCompleted.summaryMessage}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                Report #{latestCompleted.generatedReportId ?? '—'} &middot;{' '}
                {latestCompleted.extractedFindingCount ?? 0} potential finding(s) extracted &middot;
                Finished {formatDateTime(latestCompleted.completedAt)}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {onOpenFindings && (
                <button
                  type="button"
                  onClick={() => onOpenFindings(assessment.id)}
                  className="rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-600/30 cursor-pointer"
                >
                  Open Findings
                </button>
              )}
              {onOpenReportPreview && (
                <button
                  type="button"
                  onClick={() => onOpenReportPreview(assessment)}
                  className="rounded-lg border border-sky-500/40 bg-sky-600/20 px-3 py-1.5 text-xs font-medium text-sky-200 hover:bg-sky-600/30 cursor-pointer"
                >
                  Open Report Preview
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {!activeExecution && !latestCompleted && latestFailed && (
        <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          <p className="font-semibold">Latest Execution #{latestFailed.id} Failed</p>
          <p className="mt-1">{latestFailed.summaryMessage}</p>
        </div>
      )}

      <div className="mt-4">
        <h5 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          SQLmap Execution History ({executions.length})
        </h5>

        {loading ? (
          <p className="mt-2 text-xs text-slate-400">Loading execution history...</p>
        ) : executions.length === 0 ? (
          <div className="mt-2 rounded-lg border border-dashed border-slate-800 bg-slate-950/50 px-4 py-4 text-center text-xs text-slate-400">
            No SQLmap executions have been triggered for this assessment yet.
          </div>
        ) : (
          <div className="mt-2 space-y-2">
            {executions.map((item) => {
              const badgeStyle =
                EXECUTION_STATUS_BADGE_STYLES[item.status] ||
                'border-slate-700 bg-slate-800 text-slate-300'
              return (
                <div
                  key={item.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-slate-400">#{item.id}</span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${badgeStyle}`}
                      >
                        {item.status}
                      </span>
                      <code className="text-[11px] text-slate-300">{item.targetHost}</code>
                      {item.exitCode !== null && item.exitCode !== undefined && (
                        <span className="text-[11px] text-slate-400">
                          Exit: {item.exitCode}
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-slate-400">
                      Started {formatDateTime(item.startedAt)}
                    </span>
                  </div>
                  {item.summaryMessage && (
                    <p className="mt-1.5 text-[11px] text-slate-300">{item.summaryMessage}</p>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      {showRunModal && (
        <SqlmapExecutionModal
          assessment={assessment}
          sqlmapStatus={sqlmapStatus}
          onClose={() => setShowRunModal(false)}
          onStarted={handleStartedExecution}
        />
      )}
    </section>
  )
}

export default SqlmapExecutionPanel
