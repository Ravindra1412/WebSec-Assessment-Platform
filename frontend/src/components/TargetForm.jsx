import { useState } from 'react'

const ENVIRONMENT_OPTIONS = ['Local Lab', 'Staging', 'Production']

const EMPTY_FORM = {
  targetName: '',
  targetUrl: '',
  environmentType: 'Local Lab',
  authorizationConfirmed: false,
  authorizationNotes: '',
}

function buildInitialForm(editingTarget) {
  if (!editingTarget) {
    return EMPTY_FORM
  }
  return {
    targetName: editingTarget.targetName || '',
    targetUrl: editingTarget.targetUrl || '',
    environmentType: editingTarget.environmentType || 'Local Lab',
    authorizationConfirmed: Boolean(editingTarget.authorizationConfirmed),
    authorizationNotes: editingTarget.authorizationNotes || '',
  }
}

function isValidHttpUrl(value) {
  try {
    const parsed = new URL(value.trim())
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && Boolean(parsed.hostname)
  } catch {
    return false
  }
}

function TargetForm({ editingTarget, onSubmit, onCancelEdit, submitting }) {
  const [formData, setFormData] = useState(() => buildInitialForm(editingTarget))
  const [validationError, setValidationError] = useState('')

  function handleChange(field, value) {
    setFormData((prev) => ({ ...prev, [field]: value }))
    if (validationError) {
      setValidationError('')
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()

    if (!formData.targetName.trim()) {
      setValidationError('Target name is required.')
      return
    }
    if (!formData.targetUrl.trim()) {
      setValidationError('Target URL is required.')
      return
    }
    if (!isValidHttpUrl(formData.targetUrl)) {
      setValidationError('Please enter a valid HTTP or HTTPS URL (for example, http://localhost:3000).')
      return
    }

    const payload = {
      targetName: formData.targetName.trim(),
      targetUrl: formData.targetUrl.trim(),
      environmentType: formData.environmentType,
      authorizationConfirmed: formData.authorizationConfirmed,
      authorizationNotes: formData.authorizationNotes.trim(),
    }

    const succeeded = await onSubmit(payload)
    if (succeeded && !editingTarget) {
      setFormData(EMPTY_FORM)
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            {editingTarget ? 'Edit Registered Target' : 'Register New Target'}
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Targets are stored in MySQL only. Registering a URL does not probe or scan it.
          </p>
        </div>
        {editingTarget && (
          <button
            type="button"
            onClick={onCancelEdit}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            Cancel Edit
          </button>
        )}
      </div>

      <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
        <div>
          <label htmlFor="targetName" className="block text-xs font-medium text-slate-300">
            Target Name <span className="text-rose-400">*</span>
          </label>
          <input
            id="targetName"
            type="text"
            value={formData.targetName}
            onChange={(e) => handleChange('targetName', e.target.value)}
            placeholder="e.g., OWASP Juice Shop (Local Lab)"
            maxLength={150}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="targetUrl" className="block text-xs font-medium text-slate-300">
            Target URL <span className="text-rose-400">*</span>
          </label>
          <input
            id="targetUrl"
            type="url"
            value={formData.targetUrl}
            onChange={(e) => handleChange('targetUrl', e.target.value)}
            placeholder="http://localhost:3000"
            maxLength={500}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
          <p className="mt-1 text-xs text-slate-500">Must start with http:// or https://</p>
        </div>

        <div>
          <label htmlFor="environmentType" className="block text-xs font-medium text-slate-300">
            Environment Type <span className="text-rose-400">*</span>
          </label>
          <select
            id="environmentType"
            value={formData.environmentType}
            onChange={(e) => handleChange('environmentType', e.target.value)}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
          >
            {ENVIRONMENT_OPTIONS.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </select>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={formData.authorizationConfirmed}
              onChange={(e) => handleChange('authorizationConfirmed', e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500"
            />
            <span className="text-xs leading-relaxed text-slate-200">
              <strong className="font-semibold text-white">Authorization Declaration:</strong> I confirm
              that this target is an intentionally vulnerable lab application or a system for which I hold
              explicit testing authorization.
              <span className="mt-1 block text-slate-400">
                Note: This records your declaration only and does not independently verify permission.
              </span>
            </span>
          </label>
        </div>

        <div>
          <label htmlFor="authorizationNotes" className="block text-xs font-medium text-slate-300">
            Authorization Notes <span className="text-slate-500">(optional)</span>
          </label>
          <textarea
            id="authorizationNotes"
            rows={3}
            value={formData.authorizationNotes}
            onChange={(e) => handleChange('authorizationNotes', e.target.value)}
            placeholder="e.g., Coursework lab VM, faculty approval reference, scope boundaries"
            maxLength={1000}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        {validationError && (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
          >
            {validationError}
          </div>
        )}

        <div className="flex items-center gap-3 pt-1">
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-60 cursor-pointer"
          >
            {submitting
              ? editingTarget
                ? 'Updating...'
                : 'Registering...'
              : editingTarget
                ? 'Update Target'
                : 'Register Target'}
          </button>
          {editingTarget && (
            <button
              type="button"
              onClick={onCancelEdit}
              disabled={submitting}
              className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
          )}
        </div>
      </form>
    </section>
  )
}

export default TargetForm
