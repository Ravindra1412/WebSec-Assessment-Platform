import { useState } from 'react'
import AssessmentDetails from '../components/AssessmentDetails'
import AssessmentForm from '../components/AssessmentForm'
import AssessmentReportPreview from '../components/AssessmentReportPreview'
import AssessmentTable from '../components/AssessmentTable'
import DeleteConfirmModal from '../components/DeleteConfirmModal'
import NmapExecutionModal from '../components/NmapExecutionModal'
import SqlmapExecutionModal from '../components/SqlmapExecutionModal'
import { describeRequestError } from '../services/apiClient'
import { fetchNmapStatus } from '../services/nmapApi'
import { fetchSqlmapStatus } from '../services/sqlmapApi'

function AssessmentPage({
  targets,
  targetsLoading,
  assessments,
  loading,
  apiError,
  toolFilter,
  statusFilter,
  onToolFilterChange,
  onStatusFilterChange,
  onCreateAssessment,
  onUpdateAssessment,
  onDeleteAssessment,
  onRefreshAssessments,
  onFindingsChanged,
  onOpenFindings,
}) {
  const [editingAssessment, setEditingAssessment] = useState(null)
  const [selectedAssessment, setSelectedAssessment] = useState(null)
  const [reportPreviewAssessment, setReportPreviewAssessment] = useState(null)
  const [runNmapAssessment, setRunNmapAssessment] = useState(null)
  const [nmapStatus, setNmapStatus] = useState(null)
  const [runSqlmapAssessment, setRunSqlmapAssessment] = useState(null)
  const [sqlmapStatus, setSqlmapStatus] = useState(null)
  const [assessmentToDelete, setAssessmentToDelete] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [feedback, setFeedback] = useState({ type: '', message: '' })

  const activeSelectedAssessment = selectedAssessment
    ? assessments.find((item) => item.id === selectedAssessment.id) || selectedAssessment
    : null

  async function handleRequestRunNmap(assessment) {
    setFeedback({ type: '', message: '' })
    try {
      const status = await fetchNmapStatus()
      setNmapStatus(status)
    } catch (err) {
      setNmapStatus({
        available: false,
        version: null,
        queryFailed: true,
        message: describeRequestError('Unable to query Nmap availability', err),
      })
    }
    setRunNmapAssessment(assessment)
  }

  async function handleRequestRunSqlmap(assessment) {
    setFeedback({ type: '', message: '' })
    try {
      const status = await fetchSqlmapStatus()
      setSqlmapStatus(status)
    } catch (err) {
      setSqlmapStatus({
        available: false,
        version: null,
        queryFailed: true,
        message: describeRequestError('Unable to query SQLmap availability', err),
      })
    }
    setRunSqlmapAssessment(assessment)
  }

  async function handleFormSubmit(payload) {
    setSubmitting(true)
    setFeedback({ type: '', message: '' })
    try {
      if (editingAssessment) {
        await onUpdateAssessment(editingAssessment.id, payload)
        setEditingAssessment(null)
        setFeedback({ type: 'success', message: 'Assessment metadata updated successfully.' })
      } else {
        await onCreateAssessment(payload)
        setFeedback({
          type: 'success',
          message: 'Assessment record created with Pending status (no tool executed).',
        })
      }
      return true
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
      return false
    } finally {
      setSubmitting(false)
    }
  }

  async function handleConfirmDelete() {
    if (!assessmentToDelete) return
    setDeleting(true)
    setFeedback({ type: '', message: '' })
    try {
      await onDeleteAssessment(assessmentToDelete.id)
      if (editingAssessment?.id === assessmentToDelete.id) {
        setEditingAssessment(null)
      }
      if (selectedAssessment?.id === assessmentToDelete.id) {
        setSelectedAssessment(null)
      }
      setFeedback({
        type: 'success',
        message: `Assessment "${assessmentToDelete.assessmentName}" deleted (target preserved).`,
      })
      setAssessmentToDelete(null)
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className="space-y-6">
      {apiError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span>{apiError}</span>
          <button
            type="button"
            onClick={onRefreshAssessments}
            className="rounded-md border border-rose-400/40 px-3 py-1 font-medium text-rose-100 hover:bg-rose-500/20 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {feedback.message && (
        <div
          role="status"
          className={`rounded-xl border px-4 py-3 text-xs ${
            feedback.type === 'success'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
          }`}
        >
          {feedback.message}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <AssessmentForm
            key={editingAssessment ? `edit-${editingAssessment.id}` : 'create'}
            targets={targets}
            targetsLoading={targetsLoading}
            editingAssessment={editingAssessment}
            onSubmit={handleFormSubmit}
            onCancelEdit={() => setEditingAssessment(null)}
            submitting={submitting}
          />
        </div>
        <div className="lg:col-span-7">
          <AssessmentTable
            assessments={assessments}
            loading={loading}
            toolFilter={toolFilter}
            statusFilter={statusFilter}
            onToolFilterChange={onToolFilterChange}
            onStatusFilterChange={onStatusFilterChange}
            onRefresh={onRefreshAssessments}
            onViewDetails={(assessment) => setSelectedAssessment(assessment)}
            onViewReport={(assessment) => setReportPreviewAssessment(assessment)}
            onRunNmap={handleRequestRunNmap}
            onRunSqlmap={handleRequestRunSqlmap}
            onEdit={(assessment) => {
              setEditingAssessment(assessment)
              setFeedback({ type: '', message: '' })
            }}
            onRequestDelete={(assessment) => setAssessmentToDelete(assessment)}
          />
        </div>
      </div>

      <AssessmentDetails
        assessment={activeSelectedAssessment}
        onClose={() => setSelectedAssessment(null)}
        onFindingsChanged={onFindingsChanged}
        onRefreshAssessments={onRefreshAssessments}
        onOpenFindings={onOpenFindings}
        onOpenReportPreview={(assessment) => setReportPreviewAssessment(assessment)}
      />

      {runNmapAssessment && (
        <NmapExecutionModal
          assessment={runNmapAssessment}
          nmapStatus={nmapStatus}
          onClose={() => setRunNmapAssessment(null)}
          onStarted={async () => {
            const targetAssessment = runNmapAssessment
            if (onRefreshAssessments) {
              await onRefreshAssessments()
            }
            setSelectedAssessment(targetAssessment)
          }}
        />
      )}

      {runSqlmapAssessment && (
        <SqlmapExecutionModal
          assessment={runSqlmapAssessment}
          sqlmapStatus={sqlmapStatus}
          onClose={() => setRunSqlmapAssessment(null)}
          onStarted={async () => {
            const targetAssessment = runSqlmapAssessment
            if (onRefreshAssessments) {
              await onRefreshAssessments()
            }
            setSelectedAssessment(targetAssessment)
          }}
        />
      )}

      <AssessmentReportPreview
        key={reportPreviewAssessment ? `preview-${reportPreviewAssessment.id}` : 'preview-closed'}
        assessment={reportPreviewAssessment}
        onClose={() => setReportPreviewAssessment(null)}
      />

      <DeleteConfirmModal
        title="Delete Assessment Record"
        itemName={assessmentToDelete?.assessmentName}
        itemDetail={
          assessmentToDelete
            ? `${assessmentToDelete.assessmentTool} (${assessmentToDelete.assessmentMode}) — ${assessmentToDelete.targetName}`
            : ''
        }
        warningText="Only this assessment record will be removed. The linked target remains registered."
        deleting={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setAssessmentToDelete(null)}
      />
    </div>
  )
}

export default AssessmentPage
