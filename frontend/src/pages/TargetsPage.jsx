import { useState } from 'react'
import DeleteConfirmModal from '../components/DeleteConfirmModal'
import TargetForm from '../components/TargetForm'
import TargetTable from '../components/TargetTable'

function TargetsPage({
  targets,
  loading,
  apiError,
  onCreateTarget,
  onUpdateTarget,
  onDeleteTarget,
  onRefreshTargets,
}) {
  const [editingTarget, setEditingTarget] = useState(null)
  const [targetToDelete, setTargetToDelete] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [feedback, setFeedback] = useState({ type: '', message: '' })

  async function handleFormSubmit(payload) {
    setSubmitting(true)
    setFeedback({ type: '', message: '' })
    try {
      if (editingTarget) {
        await onUpdateTarget(editingTarget.id, payload)
        setEditingTarget(null)
        setFeedback({ type: 'success', message: 'Target updated successfully.' })
      } else {
        await onCreateTarget(payload)
        setFeedback({ type: 'success', message: 'Target registered successfully.' })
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
    if (!targetToDelete) return
    setDeleting(true)
    setFeedback({ type: '', message: '' })
    try {
      await onDeleteTarget(targetToDelete.id)
      if (editingTarget?.id === targetToDelete.id) {
        setEditingTarget(null)
      }
      setFeedback({ type: 'success', message: `Target "${targetToDelete.targetName}" deleted.` })
      setTargetToDelete(null)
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
            onClick={onRefreshTargets}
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
          <TargetForm
            key={editingTarget ? `edit-${editingTarget.id}` : 'create'}
            editingTarget={editingTarget}
            onSubmit={handleFormSubmit}
            onCancelEdit={() => setEditingTarget(null)}
            submitting={submitting}
          />
        </div>
        <div className="lg:col-span-7">
          <TargetTable
            targets={targets}
            loading={loading}
            onEdit={(target) => {
              setEditingTarget(target)
              setFeedback({ type: '', message: '' })
            }}
            onRequestDelete={(target) => setTargetToDelete(target)}
          />
        </div>
      </div>

      <DeleteConfirmModal
        target={targetToDelete}
        deleting={deleting}
        onConfirm={handleConfirmDelete}
        onCancel={() => setTargetToDelete(null)}
      />
    </div>
  )
}

export default TargetsPage
