import { useCallback, useEffect, useState } from 'react'
import {
  downloadAssessmentCsv,
  downloadAssessmentPdf,
  downloadAssessmentSummaryCsv,
  fetchAssessmentSummary,
} from '../services/assessmentApi'
import { formatFileSize } from '../utils/assessmentConstants'
import {
  FINDING_STATUS_BADGE_STYLES,
  PARSING_STATUS_BADGE_STYLES,
  SEVERITY_BADGE_STYLES,
} from '../utils/findingConstants'

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function AssessmentReportPreview({ assessment, onClose }) {
  const [summary, setSummary] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [downloadingFormat, setDownloadingFormat] = useState('')
  const [exportError, setExportError] = useState('')
  const [expandedFindingId, setExpandedFindingId] = useState(null)

  const loadSummary = useCallback(async () => {
    if (!assessment) return
    setLoading(true)
    setError('')
    try {
      const data = await fetchAssessmentSummary(assessment.id)
      setSummary(data)
    } catch (err) {
      setSummary(null)
      setError(`Unable to load consolidated report (${err.message}).`)
    } finally {
      setLoading(false)
    }
  }, [assessment])

  useEffect(() => {
    if (!assessment) return
    let active = true

    fetchAssessmentSummary(assessment.id)
      .then((data) => {
        if (!active) return
        setSummary(data)
        setError('')
      })
      .catch((err) => {
        if (!active) return
        setSummary(null)
        setError(`Unable to load consolidated report (${err.message}).`)
      })
      .finally(() => {
        if (active) {
          setLoading(false)
        }
      })

    return () => {
      active = false
    }
  }, [assessment])

  if (!assessment) return null

  async function handleDownload(format) {
    setDownloadingFormat(format)
    setExportError('')
    try {
      if (format === 'pdf') {
        await downloadAssessmentPdf(assessment.id)
      } else if (format === 'summary-csv') {
        await downloadAssessmentSummaryCsv(assessment.id)
      } else {
        await downloadAssessmentCsv(assessment.id)
      }
    } catch (err) {
      setExportError(`Failed to export ${format.toUpperCase()}: ${err.message}`)
    } finally {
      setDownloadingFormat('')
    }
  }

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-slate-950/85 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="report-preview-title"
    >
      <div className="max-h-[92vh] w-full max-w-5xl overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 shadow-2xl">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div>
            <span className="font-mono text-xs text-sky-400">
              Consolidated Assessment Report &middot; #{assessment.id}
            </span>
            <h3 id="report-preview-title" className="mt-1 text-xl font-bold text-white">
              {assessment.assessmentName}
            </h3>
            {summary && (
              <p className="mt-1 text-xs text-slate-400">
                Generated: {formatDateTime(summary.generatedAt)}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleDownload('pdf')}
              disabled={loading || Boolean(error) || downloadingFormat !== ''}
              className="rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50 cursor-pointer"
            >
              {downloadingFormat === 'pdf' ? 'Generating PDF...' : 'Download PDF'}
            </button>
            <button
              type="button"
              onClick={() => handleDownload('summary-csv')}
              disabled={loading || Boolean(error) || downloadingFormat !== ''}
              className="rounded-lg border border-teal-500/40 bg-teal-500/15 px-3.5 py-2 text-xs font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-50 cursor-pointer"
            >
              {downloadingFormat === 'summary-csv'
                ? 'Generating Summary CSV...'
                : 'Download Assessment Summary CSV'}
            </button>
            <button
              type="button"
              onClick={() => handleDownload('findings-csv')}
              disabled={loading || Boolean(error) || downloadingFormat !== ''}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
            >
              {downloadingFormat === 'findings-csv'
                ? 'Generating Findings CSV...'
                : 'Download Findings CSV'}
            </button>
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
            >
              Close
            </button>
          </div>
        </div>

        {exportError && (
          <div
            role="alert"
            className="mt-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
          >
            {exportError}
          </div>
        )}

        {loading ? (
          <div className="mt-6 space-y-4" aria-busy="true">
            <div className="h-24 animate-pulse rounded-xl bg-slate-800/80" />
            <div className="h-24 animate-pulse rounded-xl bg-slate-800/60" />
            <div className="h-36 animate-pulse rounded-xl bg-slate-800/40" />
          </div>
        ) : error ? (
          <div
            role="alert"
            className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
          >
            <span>{error}</span>
            <button
              type="button"
              onClick={loadSummary}
              className="rounded-lg border border-rose-400/40 px-3 py-1.5 font-medium text-rose-100 hover:bg-rose-500/20 cursor-pointer"
            >
              Retry
            </button>
          </div>
        ) : summary ? (
          <div className="mt-5 space-y-6">
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs leading-relaxed text-amber-200">
              {summary.disclaimer}
            </div>

            {/* 1. Target & Assessment Information */}
            <section className="grid gap-4 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs">
                <h4 className="text-sm font-semibold text-white">Target Details</h4>
                <dl className="mt-3 space-y-2">
                  <div>
                    <dt className="text-slate-400">Target Name</dt>
                    <dd className="font-medium text-white">{summary.target.targetName}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Target URL</dt>
                    <dd>
                      <code className="break-all text-sky-300">{summary.target.targetUrl}</code>
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Environment</dt>
                    <dd className="text-slate-200">{summary.target.environmentType}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Authorization Declaration</dt>
                    <dd className="text-emerald-300">
                      {summary.target.authorizationConfirmed ? 'Declared Confirmed' : 'Unconfirmed'}
                      <span className="block text-[11px] text-slate-400">
                        {summary.target.authorizationDeclarationNote}
                      </span>
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-xs">
                <h4 className="text-sm font-semibold text-white">Assessment Details</h4>
                <dl className="mt-3 grid grid-cols-2 gap-3">
                  <div>
                    <dt className="text-slate-400">Tool</dt>
                    <dd className="font-medium text-white">{summary.assessment.assessmentTool}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Mode</dt>
                    <dd className="text-slate-200">{summary.assessment.assessmentMode}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Status</dt>
                    <dd className="text-amber-300">{summary.assessment.status}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Created</dt>
                    <dd className="text-slate-200">{formatDateTime(summary.assessment.createdAt)}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Started</dt>
                    <dd className="text-slate-200">{formatDateTime(summary.assessment.startedAt)}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Completed</dt>
                    <dd className="text-slate-200">{formatDateTime(summary.assessment.completedAt)}</dd>
                  </div>
                  <div className="col-span-2">
                    <dt className="text-slate-400">Description</dt>
                    <dd className="mt-0.5 whitespace-pre-wrap break-words text-slate-300">
                      {summary.assessment.description || 'No description provided.'}
                    </dd>
                  </div>
                </dl>
              </div>
            </section>

            {/* 2. Finding Statistics & Severity Distribution */}
            <section className="space-y-3">
              <h4 className="text-sm font-semibold text-white">
                Severity &amp; Finding Status Distribution
              </h4>
              <div className="grid gap-3 grid-cols-2 sm:grid-cols-3 lg:grid-cols-6">
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">Total Findings</p>
                  <p className="mt-1 text-xl font-bold text-white">{summary.statistics.totalFindings}</p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">Critical</p>
                  <p className="mt-1 text-xl font-bold text-rose-400">{summary.statistics.criticalCount}</p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">High</p>
                  <p className="mt-1 text-xl font-bold text-orange-400">{summary.statistics.highCount}</p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">Medium</p>
                  <p className="mt-1 text-xl font-bold text-amber-300">{summary.statistics.mediumCount}</p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">Low</p>
                  <p className="mt-1 text-xl font-bold text-sky-300">{summary.statistics.lowCount}</p>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <p className="text-[11px] text-slate-400">Informational</p>
                  <p className="mt-1 text-xl font-bold text-slate-300">{summary.statistics.informationalCount}</p>
                </div>
              </div>

              <div className="grid gap-3 grid-cols-2 sm:grid-cols-4 text-xs">
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 flex justify-between">
                  <span className="text-slate-400">Open</span>
                  <span className="font-semibold text-amber-300">{summary.statistics.openCount}</span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 flex justify-between">
                  <span className="text-slate-400">In Progress (Confirmed)</span>
                  <span className="font-semibold text-rose-300">{summary.statistics.inProgressCount}</span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 flex justify-between">
                  <span className="text-slate-400">Resolved</span>
                  <span className="font-semibold text-emerald-300">{summary.statistics.resolvedCount}</span>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 flex justify-between">
                  <span className="text-slate-400">False Positive</span>
                  <span className="font-semibold text-slate-300">{summary.statistics.falsePositiveCount}</span>
                </div>
              </div>
            </section>

            {/* 3. Report & Evidence Artifacts */}
            <section className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <h4 className="text-sm font-semibold text-white">
                Report &amp; Evidence Artifacts ({summary.uploadedReports.length})
              </h4>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Includes manually uploaded scanner reports, capture files, and XML reports
                automatically generated by controlled direct Nmap execution.
              </p>

              {summary.uploadedReports.length === 0 ? (
                <p className="mt-3 text-xs text-slate-400">
                  No manually uploaded reports, direct execution outputs, or capture files recorded
                  for this assessment.
                </p>
              ) : (
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-3 font-semibold">Filename</th>
                        <th className="py-2 pr-3 font-semibold">Type &amp; Size</th>
                        <th className="py-2 pr-3 font-semibold">Recorded</th>
                        <th className="py-2 pr-3 font-semibold">Parsing Status</th>
                        <th className="py-2 font-semibold">Extracted</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {summary.uploadedReports.map((rep) => {
                        const parseStyle =
                          PARSING_STATUS_BADGE_STYLES[rep.parsingStatus] ||
                          'border-slate-700 bg-slate-800 text-slate-300'
                        return (
                          <tr key={rep.id}>
                            <td className="py-2.5 pr-3 font-medium text-white">
                              #{rep.id} {rep.originalFilename}
                              {rep.parsingMessage && (
                                <p className="mt-0.5 text-[11px] font-normal text-slate-400">
                                  {rep.parsingMessage}
                                </p>
                              )}
                            </td>
                            <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">
                              .{rep.fileExtension} ({formatFileSize(rep.fileSize)})
                            </td>
                            <td className="py-2.5 pr-3 text-slate-400 whitespace-nowrap">
                              {formatDateTime(rep.uploadedAt)}
                            </td>
                            <td className="py-2.5 pr-3 whitespace-nowrap">
                              <span
                                className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${parseStyle}`}
                              >
                                {rep.parsingStatus}
                              </span>
                            </td>
                            <td className="py-2.5 text-slate-200">{rep.extractedFindingCount}</td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            {/* 4. Vulnerability Findings */}
            <section className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <h4 className="text-sm font-semibold text-white">
                Vulnerability Findings ({summary.findings.length})
              </h4>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Originates from imported scanner reports (manual uploads or direct execution
                outputs) and analyst-entered manual observations.
              </p>

              {summary.findings.length === 0 ? (
                <p className="mt-3 text-xs text-slate-400">
                  No vulnerability findings are currently recorded for this assessment.
                </p>
              ) : (
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-3 font-semibold">Finding</th>
                        <th className="py-2 pr-3 font-semibold">Severity</th>
                        <th className="py-2 pr-3 font-semibold">Status</th>
                        <th className="py-2 pr-3 font-semibold">Source</th>
                        <th className="py-2 text-right font-semibold">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {summary.findings.map((finding) => {
                        const sevStyle =
                          SEVERITY_BADGE_STYLES[finding.severity] ||
                          'border-slate-700 bg-slate-800 text-slate-300'
                        const statusStyle =
                          FINDING_STATUS_BADGE_STYLES[finding.status] ||
                          'border-slate-700 bg-slate-800 text-slate-300'
                        const isExpanded = expandedFindingId === finding.id

                        return (
                          <tr key={finding.id} className="align-top">
                            <td className="py-2.5 pr-3">
                              <p className="font-medium text-white">
                                #{finding.id} {finding.title}
                              </p>
                              <p className="mt-0.5 text-[11px] text-slate-400">
                                {finding.category || 'Uncategorized'}
                                {finding.cveId ? ` · ${finding.cveId}` : ''}
                              </p>
                              {isExpanded && (
                                <div className="mt-3 space-y-2 rounded-lg border border-slate-800 bg-slate-900/80 p-3 text-[11px]">
                                  <div>
                                    <span className="font-semibold text-slate-300">Description:</span>
                                    <p className="mt-0.5 max-h-40 overflow-y-auto whitespace-pre-wrap break-words text-slate-200">
                                      {finding.description}
                                    </p>
                                  </div>
                                  <div>
                                    <span className="font-semibold text-slate-300">Evidence:</span>
                                    <pre className="mt-0.5 max-h-40 overflow-y-auto whitespace-pre-wrap break-words font-mono text-slate-300">
                                      {finding.evidence || 'No evidence recorded.'}
                                    </pre>
                                  </div>
                                  <div>
                                    <span className="font-semibold text-slate-300">Remediation:</span>
                                    <p className="mt-0.5 max-h-40 overflow-y-auto whitespace-pre-wrap break-words text-slate-200">
                                      {finding.recommendation || 'No remediation guidance recorded.'}
                                    </p>
                                  </div>
                                </div>
                              )}
                            </td>
                            <td className="py-2.5 pr-3 whitespace-nowrap">
                              <span className={`inline-flex rounded-full border px-2 py-0.5 font-medium ${sevStyle}`}>
                                {finding.severity}
                              </span>
                            </td>
                            <td className="py-2.5 pr-3 whitespace-nowrap">
                              <span className={`inline-flex rounded-full border px-2 py-0.5 font-medium ${statusStyle}`}>
                                {finding.status}
                              </span>
                            </td>
                            <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">
                              {finding.sourceType}
                              {finding.reportId ? ` (Report #${finding.reportId})` : ' (Analyst entry)'}
                            </td>
                            <td className="py-2.5 text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => setExpandedFindingId(isExpanded ? null : finding.id)}
                                className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
                              >
                                {isExpanded ? 'Hide Details' : 'View Details'}
                              </button>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        ) : null}
      </div>
    </div>
  )
}

export default AssessmentReportPreview
