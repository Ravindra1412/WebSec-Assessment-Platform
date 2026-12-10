import { useState } from 'react'
import DeleteConfirmModal from '../components/DeleteConfirmModal'
import FindingDetails from '../components/FindingDetails'
import FindingFilters from '../components/FindingFilters'
import FindingForm from '../components/FindingForm'
import FindingsTable from '../components/FindingsTable'

function FindingsPage({
  assessments,
  assessmentsLoading,
  findings,
  summaryCounts,
  loading,
  apiError,
  filters,
  onFilterChange,
  onClearFilters,
  onCreateFinding,
  onUpdateFinding,
  onUpdateStatus,
  onDeleteFinding,
  onRefreshFindings,
}) {
  const [editingFinding, setEditingFinding] = useState(null)
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [findingToDelete, setFindingToDelete] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [feedback, setFeedback] = useState({ type: '', message: '' })

  async function handleFormSubmit(payload) {
    setSubmitting(true)
    setFeedback({ type: '', message: '' })
    try {
      if (editingFinding) {
        await onUpdateFinding(editingFinding.id, payload)
        setEditingFinding(null)
        setFeedback({ type: 'success', message: 'Finding updated successfully.' })
      } else {
        await onCreateFinding(payload)
        setFeedback({ type: 'success', message: 'Manual finding recorded.' })
      }
      return true
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
      return false
    } finally {
      setSubmitting(false)
    }
  }

  async function handleStatusChange(findingId, nextStatus) {
    const updated = await onUpdateStatus(findingId, nextStatus)
    if (selectedFinding?.id === findingId) {
      setSelectedFinding(updated)
    }
    setFeedback({
      type: 'success',
      message: `Finding #${findingId} status updated to ${nextStatus}.`,
    })
  }

  async function handleConfirmDelete() {
    if (!findingToDelete) return
    setDeleting(true)
    setFeedback({ type: '', message: '' })
    try {
      await onDeleteFinding(findingToDelete.id)
      if (editingFinding?.id === findingToDelete.id) {
        setEditingFinding(null)
      }
      if (selectedFinding?.id === findingToDelete.id) {
        setSelectedFinding(null)
      }
      setFeedback({
        type: 'success',
        message: `Finding "${findingToDelete.title}" deleted.`,
      })
      setFindingToDelete(null)
    } catch (err) {
      setFeedback({ type: 'error', message: err.message })
    } finally {
      setDeleting(false)
    }
  }

  const statCards = [
    { label: 'Total Findings', value: summaryCounts.total, color: 'text-white' },
    { label: 'Critical', value: summaryCounts.critical, color: 'text-rose-400' },
    { label: 'High', value: summaryCounts.high, color: 'text-orange-400' },
    { label: 'Medium', value: summaryCounts.medium, color: 'text-amber-300' },
    { label: 'Low', value: summaryCounts.low, color: 'text-sky-300' },
    { label: 'Informational', value: summaryCounts.informational, color: 'text-slate-300' },
  ]

  return (
    <div className="space-y-6">
      <section className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {statCards.map((card) => (
          <div key={card.label} className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
            <p className="text-xs font-medium text-slate-400">{card.label}</p>
            <p className={`mt-1.5 text-2xl font-bold ${card.color}`}>
              {loading ? '—' : card.value}
            </p>
          </div>
        ))}
      </section>

      {apiError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span>{apiError}</span>
          <button
            type="button"
            onClick={onRefreshFindings}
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
        <div className="lg:col-span-4">
          <FindingForm
            key={editingFinding ? `edit-${editingFinding.id}` : 'create'}
            assessments={assessments}
            assessmentsLoading={assessmentsLoading}
            editingFinding={editingFinding}
            onSubmit={handleFormSubmit}
            onCancelEdit={() => setEditingFinding(null)}
            submitting={submitting}
          />
        </div>

        <div className="lg:col-span-8">
          <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
            <div className="mb-4">
              <h2 className="text-lg font-semibold text-white">Vulnerability Findings</h2>
              <p className="mt-1 text-xs text-slate-400">
                Imported findings are extracted from uploaded reports; all findings require analyst
                review.
              </p>
            </div>

            <FindingFilters
              filters={filters}
              assessments={assessments}
              loading={loading}
              onFilterChange={onFilterChange}
              onClearFilters={onClearFilters}
              onRefresh={onRefreshFindings}
            />

            <FindingsTable
              findings={findings}
              loading={loading}
              onViewDetails={(finding) => setSelectedFinding(finding)}
              onEdit={(finding) => {
                setEditingFinding(finding)
                setFeedback({ type: '', message: '' })
              }}
              onRequestDelete={(finding) => setFindingToDelete(finding)}
            />
          </section>
        </div>
      </div>

      <FindingDetails
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onStatusChange={handleStatusChange}
      />

      <DeleteConfirmModal
        title="Delete Vulnerability Finding"
        itemName={findingToDelete?.title}
        itemDetail={
          findingToDelete
            ? `${findingToDelete.severity} (${findingToDelete.sourceType}) — ${findingToDelete.assessmentName}`
            : ''
        }
        warningText="Deletes this finding record only. Linked assessments and uploaded reports remain preserved."
        deleting={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setFindingToDelete(null)}
      />
    </div>
  )
}

export default FindingsPage
