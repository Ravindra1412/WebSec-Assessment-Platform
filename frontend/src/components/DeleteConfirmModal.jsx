function DeleteConfirmModal({
  target,
  title = 'Delete Registered Target',
  itemName,
  itemDetail,
  warningText,
  deleting,
  onConfirm,
  onCancel,
}) {
  const displayName = itemName ?? target?.targetName
  const displayDetail = itemDetail ?? target?.targetUrl

  if (!displayName) return null

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-modal-title"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <h3 id="delete-modal-title" className="text-lg font-semibold text-white">
          {title}
        </h3>
        <p className="mt-2 text-sm text-slate-300">
          Are you sure you want to remove <strong className="text-white">{displayName}</strong>?
        </p>
        {displayDetail && (
          <code className="mt-2 block break-all rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">
            {displayDetail}
          </code>
        )}
        {warningText && (
          <p className="mt-2 text-xs text-slate-400">{warningText}</p>
        )}

        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={deleting}
            className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={deleting}
            className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-medium text-white hover:bg-rose-500 disabled:opacity-60 cursor-pointer"
          >
            {deleting ? 'Deleting...' : 'Confirm Delete'}
          </button>
        </div>
      </div>
    </div>
  )
}

export default DeleteConfirmModal
