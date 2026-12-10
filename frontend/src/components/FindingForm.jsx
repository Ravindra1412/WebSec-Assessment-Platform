import { useEffect, useState } from 'react'
import { fetchReportsForAssessment } from '../services/reportApi'
import { FINDING_SEVERITIES, FINDING_STATUSES } from '../utils/findingConstants'

const CVE_REGEX = /^CVE-\d{4}-\d{4,}$/i

function buildInitialForm(editingFinding, assessments) {
  if (editingFinding) {
    return {
      assessmentId: String(editingFinding.assessmentId || ''),
      reportId: editingFinding.reportId ? String(editingFinding.reportId) : '',
      title: editingFinding.title || '',
      severity: editingFinding.severity || 'Medium',
      description: editingFinding.description || '',
      category: editingFinding.category || '',
      affectedAsset: editingFinding.affectedAsset || '',
      evidence: editingFinding.evidence || '',
      recommendation: editingFinding.recommendation || '',
      cveId: editingFinding.cveId || '',
      status: editingFinding.status || 'Open',
    }
  }

  return {
    assessmentId: assessments.length > 0 ? String(assessments[0].id) : '',
    reportId: '',
    title: '',
    severity: 'Medium',
    description: '',
    category: '',
    affectedAsset: '',
    evidence: '',
    recommendation: '',
    cveId: '',
    status: 'Open',
  }
}

function FindingForm({
  assessments,
  assessmentsLoading,
  editingFinding,
  onSubmit,
  onCancelEdit,
  submitting,
}) {
  const [formData, setFormData] = useState(() => buildInitialForm(editingFinding, assessments))
  const [availableReports, setAvailableReports] = useState([])
  const [validationError, setValidationError] = useState('')

  const isEditing = Boolean(editingFinding)
  const effectiveAssessmentId =
    formData.assessmentId || (assessments.length > 0 ? String(assessments[0].id) : '')

  useEffect(() => {
    if (isEditing || !effectiveAssessmentId) {
      return
    }
    let active = true
    fetchReportsForAssessment(effectiveAssessmentId)
      .then((data) => {
        if (active) {
          setAvailableReports(Array.isArray(data) ? data : [])
        }
      })
      .catch(() => {
        if (active) {
          setAvailableReports([])
        }
      })
    return () => {
      active = false
    }
  }, [effectiveAssessmentId, isEditing])

  function handleChange(field, value) {
    setFormData((prev) => ({
      ...prev,
      [field]: value,
      ...(field === 'assessmentId' ? { reportId: '' } : {}),
    }))
    if (validationError) {
      setValidationError('')
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()

    if (!isEditing && !effectiveAssessmentId) {
      setValidationError('Please create or select an assessment first.')
      return
    }
    if (!formData.title.trim()) {
      setValidationError('Finding title is required.')
      return
    }
    if (!formData.description.trim()) {
      setValidationError('Finding description is required.')
      return
    }
    if (formData.cveId.trim() && !CVE_REGEX.test(formData.cveId.trim())) {
      setValidationError('CVE ID must follow format CVE-YYYY-NNNN (for example, CVE-2024-1234).')
      return
    }

    const basePayload = {
      title: formData.title.trim(),
      severity: formData.severity,
      description: formData.description.trim(),
      category: formData.category.trim(),
      affectedAsset: formData.affectedAsset.trim(),
      evidence: formData.evidence.trim(),
      recommendation: formData.recommendation.trim(),
      cveId: formData.cveId.trim(),
      status: formData.status,
    }

    const payload = isEditing
      ? basePayload
      : {
          ...basePayload,
          assessmentId: Number(effectiveAssessmentId),
          reportId: formData.reportId ? Number(formData.reportId) : null,
        }

    const succeeded = await onSubmit(payload)
    if (succeeded) {
      setFormData(buildInitialForm(null, assessments))
      setValidationError('')
    }
  }

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            {isEditing ? 'Edit Finding' : 'Record Manual Finding'}
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            {isEditing
              ? 'Assessment, source report, and source type remain locked.'
              : 'Log manual observations (including Wireshark PCAP review findings).'}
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

      <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
        <div>
          <label htmlFor="findingAssessment" className="block text-xs font-medium text-slate-300">
            Assessment <span className="text-rose-400">*</span>
          </label>
          <select
            id="findingAssessment"
            value={effectiveAssessmentId}
            onChange={(e) => handleChange('assessmentId', e.target.value)}
            disabled={isEditing || assessmentsLoading || assessments.length === 0}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60 focus:border-sky-500 focus:outline-none"
          >
            {assessmentsLoading ? (
              <option value="">Loading assessments...</option>
            ) : assessments.length === 0 ? (
              <option value="">No assessments available</option>
            ) : (
              assessments.map((assessment) => (
                <option key={assessment.id} value={String(assessment.id)}>
                  #{assessment.id} {assessment.assessmentName} ({assessment.assessmentTool})
                </option>
              ))
            )}
          </select>
        </div>

        {!isEditing && availableReports.length > 0 && (
          <div>
            <label htmlFor="findingReport" className="block text-xs font-medium text-slate-300">
              Linked Evidence / Report <span className="text-slate-500">(optional)</span>
            </label>
            <select
              id="findingReport"
              value={formData.reportId}
              onChange={(e) => handleChange('reportId', e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
            >
              <option value="">None (Assessment-level manual finding)</option>
              {availableReports.map((rep) => (
                <option key={rep.id} value={String(rep.id)}>
                  #{rep.id} {rep.originalFilename} (.{rep.fileExtension})
                </option>
              ))}
            </select>
          </div>
        )}

        <div>
          <label htmlFor="findingTitle" className="block text-xs font-medium text-slate-300">
            Title <span className="text-rose-400">*</span>
          </label>
          <input
            id="findingTitle"
            type="text"
            value={formData.title}
            onChange={(e) => handleChange('title', e.target.value)}
            placeholder="e.g., Missing HttpOnly Flag on Session Cookie"
            maxLength={255}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="findingSeverity" className="block text-xs font-medium text-slate-300">
              Severity <span className="text-rose-400">*</span>
            </label>
            <select
              id="findingSeverity"
              value={formData.severity}
              onChange={(e) => handleChange('severity', e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
            >
              {FINDING_SEVERITIES.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="findingStatus" className="block text-xs font-medium text-slate-300">
              Status
            </label>
            <select
              id="findingStatus"
              value={formData.status}
              onChange={(e) => handleChange('status', e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-sky-500 focus:outline-none"
            >
              {FINDING_STATUSES.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="findingCategory" className="block text-xs font-medium text-slate-300">
              Category <span className="text-slate-500">(optional)</span>
            </label>
            <input
              id="findingCategory"
              type="text"
              value={formData.category}
              onChange={(e) => handleChange('category', e.target.value)}
              placeholder="e.g., Session Management"
              maxLength={120}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="findingCve" className="block text-xs font-medium text-slate-300">
              CVE ID <span className="text-slate-500">(optional)</span>
            </label>
            <input
              id="findingCve"
              type="text"
              value={formData.cveId}
              onChange={(e) => handleChange('cveId', e.target.value)}
              placeholder="CVE-2024-1234"
              maxLength={50}
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label htmlFor="findingAsset" className="block text-xs font-medium text-slate-300">
            Affected Asset <span className="text-slate-500">(optional)</span>
          </label>
          <input
            id="findingAsset"
            type="text"
            value={formData.affectedAsset}
            onChange={(e) => handleChange('affectedAsset', e.target.value)}
            placeholder="e.g., http://localhost:3000/login"
            maxLength={500}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="findingDescription" className="block text-xs font-medium text-slate-300">
            Description <span className="text-rose-400">*</span>
          </label>
          <textarea
            id="findingDescription"
            rows={3}
            value={formData.description}
            onChange={(e) => handleChange('description', e.target.value)}
            placeholder="Describe the observed security issue and context..."
            maxLength={4000}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="findingEvidence" className="block text-xs font-medium text-slate-300">
            Supporting Evidence <span className="text-slate-500">(optional)</span>
          </label>
          <textarea
            id="findingEvidence"
            rows={2}
            value={formData.evidence}
            onChange={(e) => handleChange('evidence', e.target.value)}
            placeholder="Packet frame number, request header, or parameter payload"
            maxLength={4000}
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div>
          <label htmlFor="findingRecommendation" className="block text-xs font-medium text-slate-300">
            Recommendation <span className="text-slate-500">(optional)</span>
          </label>
          <textarea
            id="findingRecommendation"
            rows={2}
            value={formData.recommendation}
            onChange={(e) => handleChange('recommendation', e.target.value)}
            placeholder="Remediation guidance..."
            maxLength={2000}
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
            disabled={submitting || (!isEditing && assessments.length === 0)}
            className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-60 cursor-pointer"
          >
            {submitting
              ? isEditing
                ? 'Updating...'
                : 'Saving...'
              : isEditing
                ? 'Update Finding'
                : 'Save Finding'}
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

export default FindingForm
