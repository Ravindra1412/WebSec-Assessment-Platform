import { useState } from 'react'
import {
  APPROVED_TOOLS,
  ASSESSMENT_MODES,
  getSupportedModesForTool,
  TOOL_WORKFLOWS,
} from '../utils/assessmentConstants'

function buildInitialForm(editingAssessment, targets) {
  if (editingAssessment) {
    return {
      assessmentName: editingAssessment.assessmentName || '',
      targetId: String(editingAssessment.targetId || ''),
      assessmentTool: editingAssessment.assessmentTool || 'Nmap',
      assessmentMode: editingAssessment.assessmentMode || 'Direct Execution',
      description: editingAssessment.description || '',
      authorizationConfirmed: Boolean(editingAssessment.authorizationConfirmed),
    }
  }

  return {
    assessmentName: '',
    targetId: targets.length > 0 ? String(targets[0].id) : '',
    assessmentTool: 'Nmap',
    assessmentMode: 'Direct Execution',
    description: '',
    authorizationConfirmed: false,
  }
}

function AssessmentForm({
  targets,
  targetsLoading,
  editingAssessment,
  onSubmit,
  onCancelEdit,
  submitting,
}) {
  const [formData, setFormData] = useState(() => buildInitialForm(editingAssessment, targets))
  const [validationError, setValidationError] = useState('')

  const isEditing = Boolean(editingAssessment)
  const effectiveTargetId = formData.targetId || (targets.length > 0 ? String(targets[0].id) : '')
  const selectedTarget = targets.find((t) => String(t.id) === String(effectiveTargetId))
  const availableModes = isEditing
    ? ASSESSMENT_MODES
    : getSupportedModesForTool(formData.assessmentTool, selectedTarget?.environmentType)
  const effectiveMode = availableModes.some((m) => m.value === formData.assessmentMode)
    ? formData.assessmentMode
    : availableModes[0].value
  const selectedModeInfo = availableModes.find((m) => m.value === effectiveMode)
  const selectedToolWorkflow = TOOL_WORKFLOWS[formData.assessmentTool]

  function handleChange(field, value) {
    setFormData((prev) => {
      if (field === 'assessmentTool') {
        const nextModes = getSupportedModesForTool(value, selectedTarget?.environmentType)
        const nextMode = nextModes.some((m) => m.value === prev.assessmentMode)
          ? prev.assessmentMode
          : nextModes[0].value
        return { ...prev, assessmentTool: value, assessmentMode: nextMode }
      }
      if (field === 'targetId') {
        const nextTarget = targets.find((t) => String(t.id) === String(value))
        const nextModes = getSupportedModesForTool(prev.assessmentTool, nextTarget?.environmentType)
        const nextMode = nextModes.some((m) => m.value === prev.assessmentMode)
          ? prev.assessmentMode
          : nextModes[0].value
        return { ...prev, targetId: value, assessmentMode: nextMode }
      }
      return { ...prev, [field]: value }
    })
    if (validationError) {
      setValidationError('')
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()

    if (!formData.assessmentName.trim()) {
      setValidationError('Assessment name is required.')
      return
    }

    if (isEditing) {
      const succeeded = await onSubmit({
        assessmentName: formData.assessmentName.trim(),
        description: formData.description.trim(),
      })
      if (succeeded) {
        setValidationError('')
      }
      return
    }

    if (!effectiveTargetId || !selectedTarget) {
      setValidationError('Please select a registered target first.')
      return
    }

    if (!selectedTarget.authorizationConfirmed) {
      setValidationError(
        `Target "${selectedTarget.targetName}" is not marked authorized. Confirm target authorization in Target Management before creating an assessment.`,
      )
      return
    }

    const canRunDirectExecution =
      formData.assessmentTool === 'Nmap' ||
      (formData.assessmentTool === 'SQLmap' && selectedTarget.environmentType === 'Local Lab')

    if (!canRunDirectExecution && effectiveMode === 'Direct Execution') {
      setValidationError(
        `Direct Execution is only permitted for Nmap or Local Lab SQLmap assessments. Select Report Import for ${formData.assessmentTool}.`,
      )
      return
    }

    if (!formData.authorizationConfirmed) {
      setValidationError('You must confirm explicit authorization before creating an assessment.')
      return
    }

    const payload = {
      assessmentName: formData.assessmentName.trim(),
      targetId: Number(effectiveTargetId),
      assessmentTool: formData.assessmentTool,
      assessmentMode: effectiveMode,
      description: formData.description.trim(),
      authorizationConfirmed: true,
    }

    const succeeded = await onSubmit(payload)
    if (succeeded) {
      setFormData(buildInitialForm(null, targets))
      setValidationError('')
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            {isEditing ? 'Edit Assessment Metadata' : 'Create Assessment'}
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {isEditing
              ? 'Only assessment name and description can be edited. Target, tool, mode, and status remain locked.'
              : 'Link a registered authorized target with a faculty-approved security tool.'}
          </p>
        </div>
        {isEditing && (
          <button
            type="button"
            onClick={onCancelEdit}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
          >
            Cancel Edit
          </button>
        )}
      </div>

      <div className="mt-4 rounded-xl border border-sky-500/30 bg-sky-500/10 p-3 text-xs leading-relaxed text-sky-200">
        <strong>Current Capabilities:</strong> Controlled <strong>Nmap</strong> (
        <code className="rounded bg-slate-900 px-1 py-0.5 text-indigo-300">
          -sV -T3 --top-ports 100
        </code>
        ) and <strong>SQLmap</strong> (Ubuntu-D WSL,{' '}
        <code className="rounded bg-slate-900 px-1 py-0.5 text-teal-300">
          --batch --risk=1 --level=1 --ignore-redirects
        </code>
        ) direct executions are available for authorized <strong>Local Lab</strong> targets. Burp
        Suite Community, Wireshark, and OpenVAS remain import/manual workflows only.
      </div>

      <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
        <div>
          <label htmlFor="assessmentName" className="block text-xs font-medium text-slate-300">
            Assessment Name <span className="text-rose-400">*</span>
          </label>
          <input
            id="assessmentName"
            type="text"
            value={formData.assessmentName}
            onChange={(e) => handleChange('assessmentName', e.target.value)}
            placeholder="e.g., Juice Shop Baseline Port Discovery"
            maxLength={150}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="assessmentTarget" className="block text-xs font-medium text-slate-300">
            Registered Target <span className="text-rose-400">*</span>
          </label>
          <select
            id="assessmentTarget"
            value={effectiveTargetId}
            onChange={(e) => handleChange('targetId', e.target.value)}
            disabled={isEditing || targetsLoading || targets.length === 0}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60 focus:border-sky-500 focus:outline-none"
          >
            {targetsLoading ? (
              <option value="">Loading targets...</option>
            ) : targets.length === 0 ? (
              <option value="">No registered targets available</option>
            ) : (
              targets.map((target) => (
                <option key={target.id} value={String(target.id)}>
                  {target.targetName} ({target.environmentType})
                </option>
              ))
            )}
          </select>

          {!isEditing && selectedTarget && (
            <div
              className={`mt-2 rounded-lg border px-3 py-2 text-xs ${
                selectedTarget.authorizationConfirmed
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              <span className="font-medium">
                {selectedTarget.authorizationConfirmed
                  ? 'Target authorization declared.'
                  : 'Target authorization unconfirmed — assessment creation is blocked until confirmed in Target Management.'}
              </span>
              <code className="mt-1 block break-all text-[11px] text-slate-300">
                {selectedTarget.targetUrl}
              </code>
            </div>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="assessmentTool" className="block text-xs font-medium text-slate-300">
              Security Tool <span className="text-rose-400">*</span>
            </label>
            <select
              id="assessmentTool"
              value={formData.assessmentTool}
              onChange={(e) => handleChange('assessmentTool', e.target.value)}
              disabled={isEditing}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60 focus:border-sky-500 focus:outline-none"
            >
              {APPROVED_TOOLS.map((tool) => (
                <option key={tool.value} value={tool.value}>
                  {tool.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="assessmentMode" className="block text-xs font-medium text-slate-300">
              Assessment Mode <span className="text-rose-400">*</span>
            </label>
            <select
              id="assessmentMode"
              value={effectiveMode}
              onChange={(e) => handleChange('assessmentMode', e.target.value)}
              disabled={isEditing || availableModes.length === 1}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-75 focus:border-sky-500 focus:outline-none"
            >
              {availableModes.map((mode) => (
                <option key={mode.value} value={mode.value}>
                  {mode.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {!isEditing && (selectedToolWorkflow || selectedModeInfo) && (
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs leading-relaxed text-slate-300 space-y-1">
            {selectedToolWorkflow && (
              <p>
                <strong className="text-white">{formData.assessmentTool} Workflow:</strong>{' '}
                {selectedToolWorkflow.summary}
              </p>
            )}
            {selectedModeInfo && <p className="text-slate-400">{selectedModeInfo.hint}</p>}
            {formData.assessmentTool === 'Nmap' &&
              effectiveMode === 'Direct Execution' &&
              selectedTarget &&
              selectedTarget.environmentType !== 'Local Lab' && (
                <p className="text-amber-300">
                  Note: Target environment is {selectedTarget.environmentType}. Controlled Nmap
                  Direct Execution only runs against Local Lab targets.
                </p>
              )}
          </div>
        )}

        <div>
          <label htmlFor="assessmentDescription" className="block text-xs font-medium text-slate-300">
            Description <span className="text-slate-500">(optional)</span>
          </label>
          <textarea
            id="assessmentDescription"
            rows={3}
            value={formData.description}
            onChange={(e) => handleChange('description', e.target.value)}
            placeholder="e.g., Coursework lab assessment scope, expected test coverage, or report notes"
            maxLength={1000}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        {!isEditing && (
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={formData.authorizationConfirmed}
                onChange={(e) => handleChange('authorizationConfirmed', e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-900 text-sky-500 focus:ring-sky-500"
              />
              <span className="text-xs leading-relaxed text-slate-200">
                <strong className="font-semibold text-white">Authorization Declaration:</strong> I
                confirm explicit permission to plan and record this assessment for the selected target.
                <span className="mt-1 block text-slate-400">
                  Records your declaration only; does not independently verify permission or execute any tool.
                </span>
              </span>
            </label>
          </div>
        )}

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
            disabled={submitting || (!isEditing && targets.length === 0)}
            className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-60 cursor-pointer"
          >
            {submitting
              ? isEditing
                ? 'Updating...'
                : 'Creating...'
              : isEditing
                ? 'Update Metadata'
                : 'Create Assessment'}
          </button>
          {isEditing && (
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

export default AssessmentForm
