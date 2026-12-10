import {
  APPROVED_TOOLS,
  formatUrlWithoutQuery,
  STATUS_OPTIONS,
} from '../utils/assessmentConstants'

const STATUS_BADGE_STYLES = {
  Pending: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Running: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  Completed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  Failed: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  Cancelled: 'border-slate-600 bg-slate-800 text-slate-300',
}

const MODE_BADGE_STYLES = {
  'Direct Execution': 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
  'Report Import': 'border-teal-500/30 bg-teal-500/10 text-teal-300',
}

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function AssessmentTable({
  assessments,
  loading,
  toolFilter,
  statusFilter,
  onToolFilterChange,
  onStatusFilterChange,
  onRefresh,
  onViewDetails,
  onViewReport,
  onRunNmap,
  onRunSqlmap,
  onEdit,
  onRequestDelete,
}) {
  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Assessment History</h2>
          <p className="mt-1 text-xs text-slate-400">
            Stored in MySQL database (<code className="text-slate-300">websec_db.assessments</code>).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by security tool"
            value={toolFilter}
            onChange={(e) => onToolFilterChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All Tools</option>
            {APPROVED_TOOLS.map((tool) => (
              <option key={tool.value} value={tool.value}>
                {tool.label}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by assessment status"
            value={statusFilter}
            onChange={(e) => onStatusFilterChange(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All Statuses</option>
            {STATUS_OPTIONS.map((status) => (
              <option key={status} value={status}>
                {status}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-60 cursor-pointer"
          >
            {loading ? 'Loading...' : 'Refresh'}
          </button>
        </div>
      </div>

      {loading ? (
        <div className="mt-6 space-y-3" aria-busy="true">
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/80" />
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/60" />
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/40" />
        </div>
      ) : assessments.length === 0 ? (
        <div className="mt-6 rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-8 text-center">
          <p className="text-sm font-medium text-slate-200">No assessments found</p>
          <p className="mt-1 text-xs text-slate-400">
            Create an assessment record on the left or adjust the active filters.
          </p>
        </div>
      ) : (
        <div className="mt-5 overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="py-3 pr-3 font-semibold">ID</th>
                <th className="py-3 pr-4 font-semibold">Assessment &amp; Target</th>
                <th className="py-3 pr-4 font-semibold">Tool</th>
                <th className="py-3 pr-4 font-semibold">Mode</th>
                <th className="py-3 pr-4 font-semibold">Status</th>
                <th className="py-3 pr-4 font-semibold">Created</th>
                <th className="py-3 text-right font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {assessments.map((assessment) => {
                const statusStyle =
                  STATUS_BADGE_STYLES[assessment.status] ||
                  'border-slate-700 bg-slate-800 text-slate-300'
                const modeStyle =
                  MODE_BADGE_STYLES[assessment.assessmentMode] ||
                  'border-slate-700 bg-slate-800 text-slate-300'

                return (
                  <tr key={assessment.id} className="align-top hover:bg-slate-800/30">
                    <td className="py-3.5 pr-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                      #{assessment.id}
                    </td>
                    <td className="py-3.5 pr-4">
                      <p className="font-medium text-white">{assessment.assessmentName}</p>
                      <p className="mt-0.5 text-xs text-slate-300">{assessment.targetName}</p>
                      <code className="mt-1 inline-block break-all rounded bg-slate-950 px-2 py-0.5 text-[11px] text-sky-300">
                        {assessment.assessmentTool === 'SQLmap'
                          ? formatUrlWithoutQuery(assessment.targetUrl)
                          : assessment.targetUrl}
                      </code>
                    </td>
                    <td className="py-3.5 pr-4 whitespace-nowrap text-xs font-medium text-slate-200">
                      {assessment.assessmentTool}
                    </td>
                    <td className="py-3.5 pr-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${modeStyle}`}
                      >
                        {assessment.assessmentMode}
                      </span>
                    </td>
                    <td className="py-3.5 pr-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${statusStyle}`}
                      >
                        {assessment.status}
                      </span>
                    </td>
                    <td className="py-3.5 pr-4 text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(assessment.createdAt)}
                    </td>
                    <td className="py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {assessment.assessmentTool === 'Nmap' && onRunNmap && (
                          <button
                            type="button"
                            disabled={
                              assessment.targetEnvironment !== 'Local Lab' ||
                              assessment.status === 'Running'
                            }
                            title={
                              assessment.targetEnvironment !== 'Local Lab'
                                ? 'Direct Nmap execution is restricted to Local Lab targets'
                                : 'Run controlled Nmap Local Lab scan'
                            }
                            onClick={() => onRunNmap(assessment)}
                            className="rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/25 cursor-pointer disabled:cursor-not-allowed disabled:opacity-45"
                          >
                            Run Nmap
                          </button>
                        )}
                        {assessment.assessmentTool === 'SQLmap' &&
                          assessment.targetEnvironment === 'Local Lab' &&
                          onRunSqlmap && (
                            <button
                              type="button"
                              disabled={assessment.status === 'Running'}
                              title="Run controlled SQLmap Local Lab scan via Ubuntu-D WSL"
                              onClick={() => onRunSqlmap(assessment)}
                              className="rounded-md border border-teal-500/40 bg-teal-500/15 px-2.5 py-1 text-xs font-medium text-teal-300 hover:bg-teal-500/25 cursor-pointer disabled:cursor-not-allowed disabled:opacity-45"
                            >
                              Run SQLmap
                            </button>
                          )}
                        <button
                          type="button"
                          onClick={() => onViewDetails(assessment)}
                          className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-sky-500/20 cursor-pointer"
                        >
                          Details / Reports
                        </button>
                        <button
                          type="button"
                          onClick={() => onViewReport(assessment)}
                          className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
                        >
                          View Report
                        </button>
                        <button
                          type="button"
                          onClick={() => onEdit(assessment)}
                          className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => onRequestDelete(assessment)}
                          className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

export default AssessmentTable
