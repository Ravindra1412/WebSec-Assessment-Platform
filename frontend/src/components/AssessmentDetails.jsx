import { useState } from 'react'
import { formatUrlWithoutQuery } from '../utils/assessmentConstants'
import NmapExecutionPanel from './NmapExecutionPanel'
import ReportManager from './ReportManager'
import SqlmapExecutionPanel from './SqlmapExecutionPanel'

function formatDateTime(value) {
  if (!value) return 'Not yet recorded'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function AssessmentDetails({
  assessment,
  onClose,
  onFindingsChanged,
  onRefreshAssessments,
  onOpenFindings,
  onOpenReportPreview,
}) {
  const [reportRefreshKey, setReportRefreshKey] = useState(0)

  if (!assessment) return null

  async function handleExecutionCompleted(execution) {
    if (onRefreshAssessments) {
      await onRefreshAssessments()
    }
    if (execution?.status === 'Completed' || execution?.status === 'Failed') {
      setReportRefreshKey((prev) => prev + 1)
    }
    if (execution?.status === 'Completed' && onFindingsChanged) {
      await onFindingsChanged()
    }
  }

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="assessment-details-title"
    >
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div>
            <span className="font-mono text-xs text-slate-400">Assessment #{assessment.id}</span>
            <h3 id="assessment-details-title" className="mt-1 text-lg font-semibold text-white">
              {assessment.assessmentName}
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
            <p className="text-slate-400">Target</p>
            <p className="mt-1 font-medium text-white">{assessment.targetName}</p>
            <code className="mt-1 block break-all text-[11px] text-sky-300">
              {assessment.assessmentTool === 'SQLmap'
                ? formatUrlWithoutQuery(assessment.targetUrl)
                : assessment.targetUrl}
            </code>
          </div>
          <div>
            <p className="text-slate-400">Environment</p>
            <p className="mt-1 font-medium text-white">{assessment.targetEnvironment}</p>
          </div>
          <div>
            <p className="text-slate-400">Security Tool</p>
            <p className="mt-1 font-medium text-white">{assessment.assessmentTool}</p>
          </div>
          <div>
            <p className="text-slate-400">Assessment Mode</p>
            <p className="mt-1 font-medium text-white">{assessment.assessmentMode}</p>
          </div>
          <div>
            <p className="text-slate-400">Current Status</p>
            <p className="mt-1 font-medium text-amber-300">{assessment.status}</p>
          </div>
          <div>
            <p className="text-slate-400">Authorization Declaration</p>
            <p className="mt-1 font-medium text-emerald-300">
              {assessment.authorizationConfirmed ? 'Declared Confirmed' : 'Not Confirmed'}
            </p>
          </div>
          <div>
            <p className="text-slate-400">Created At</p>
            <p className="mt-1 text-slate-200">{formatDateTime(assessment.createdAt)}</p>
          </div>
          <div>
            <p className="text-slate-400">Updated At</p>
            <p className="mt-1 text-slate-200">{formatDateTime(assessment.updatedAt)}</p>
          </div>
          <div>
            <p className="text-slate-400">Started At</p>
            <p className="mt-1 text-slate-400">{formatDateTime(assessment.startedAt)}</p>
          </div>
          <div>
            <p className="text-slate-400">Completed At</p>
            <p className="mt-1 text-slate-400">{formatDateTime(assessment.completedAt)}</p>
          </div>
        </div>

        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs">
          <p className="text-slate-400">Description</p>
          <p className="mt-1 leading-relaxed text-slate-200">
            {assessment.description || 'No description provided.'}
          </p>
        </div>

        <NmapExecutionPanel
          key={`nmap-${assessment.id}`}
          assessment={assessment}
          onExecutionCompleted={handleExecutionCompleted}
          onOpenFindings={(assessmentId) => {
            onClose()
            if (onOpenFindings) {
              onOpenFindings(assessmentId)
            }
          }}
          onOpenReportPreview={(targetAssessment) => {
            onClose()
            if (onOpenReportPreview) {
              onOpenReportPreview(targetAssessment)
            }
          }}
        />

        <SqlmapExecutionPanel
          key={`sqlmap-${assessment.id}`}
          assessment={assessment}
          onExecutionCompleted={handleExecutionCompleted}
          onOpenFindings={(assessmentId) => {
            onClose()
            if (onOpenFindings) {
              onOpenFindings(assessmentId)
            }
          }}
          onOpenReportPreview={(targetAssessment) => {
            onClose()
            if (onOpenReportPreview) {
              onOpenReportPreview(targetAssessment)
            }
          }}
        />

        <ReportManager
          key={`${assessment.id}-${reportRefreshKey}`}
          assessment={assessment}
          onFindingsChanged={onFindingsChanged}
        />
      </div>
    </div>
  )
}

export default AssessmentDetails
