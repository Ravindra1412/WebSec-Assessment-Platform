import {
  FINDING_STATUS_BADGE_STYLES,
  SEVERITY_BADGE_STYLES,
} from '../utils/findingConstants'

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function FindingsTable({
  findings,
  loading,
  onViewDetails,
  onEdit,
  onRequestDelete,
}) {
  if (loading) {
    return (
      <div className="mt-5 space-y-3" aria-busy="true">
        <div className="h-12 animate-pulse rounded-lg bg-slate-800/80" />
        <div className="h-12 animate-pulse rounded-lg bg-slate-800/60" />
        <div className="h-12 animate-pulse rounded-lg bg-slate-800/40" />
      </div>
    )
  }

  if (findings.length === 0) {
    return (
      <div className="mt-5 rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-8 text-center">
        <p className="text-sm font-medium text-slate-200">No vulnerability findings recorded</p>
        <p className="mt-1 text-xs text-slate-400">
          Upload a supported scanner report in Assessment Management or add a manual finding.
        </p>
      </div>
    )
  }

  return (
    <div className="mt-5 overflow-x-auto">
      <table className="w-full border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
            <th className="py-3 pr-3 font-semibold">ID</th>
            <th className="py-3 pr-4 font-semibold">Finding</th>
            <th className="py-3 pr-3 font-semibold">Severity</th>
            <th className="py-3 pr-4 font-semibold">Affected Asset</th>
            <th className="py-3 pr-4 font-semibold">Assessment</th>
            <th className="py-3 pr-3 font-semibold">Source</th>
            <th className="py-3 pr-3 font-semibold">Status</th>
            <th className="py-3 pr-4 font-semibold">Created</th>
            <th className="py-3 text-right font-semibold">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {findings.map((finding) => {
            const sevStyle =
              SEVERITY_BADGE_STYLES[finding.severity] ||
              'border-slate-700 bg-slate-800 text-slate-300'
            const statusStyle =
              FINDING_STATUS_BADGE_STYLES[finding.status] ||
              'border-slate-700 bg-slate-800 text-slate-300'

            return (
              <tr key={finding.id} className="align-top hover:bg-slate-800/30">
                <td className="py-3.5 pr-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                  #{finding.id}
                </td>
                <td className="py-3.5 pr-4">
                  <p className="font-medium text-white">{finding.title}</p>
                  <p className="mt-0.5 text-xs text-slate-400">
                    {finding.category || 'Uncategorized'}
                    {finding.cveId ? ` · ${finding.cveId}` : ''}
                  </p>
                </td>
                <td className="py-3.5 pr-3 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${sevStyle}`}
                  >
                    {finding.severity}
                  </span>
                </td>
                <td className="py-3.5 pr-4 max-w-[200px]">
                  <code className="block truncate rounded bg-slate-950 px-2 py-0.5 text-[11px] text-sky-300">
                    {finding.affectedAsset || '—'}
                  </code>
                </td>
                <td className="py-3.5 pr-4 text-xs text-slate-200">
                  <p>{finding.assessmentName}</p>
                  <p className="text-[11px] text-slate-400">{finding.assessmentTool}</p>
                </td>
                <td className="py-3.5 pr-3 whitespace-nowrap">
                  <span className="inline-flex items-center rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs text-slate-200">
                    {finding.sourceType}
                  </span>
                </td>
                <td className="py-3.5 pr-3 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${statusStyle}`}
                  >
                    {finding.status}
                  </span>
                </td>
                <td className="py-3.5 pr-4 text-xs text-slate-400 whitespace-nowrap">
                  {formatDateTime(finding.createdAt)}
                </td>
                <td className="py-3.5 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => onViewDetails(finding)}
                      className="rounded-md border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-xs font-medium text-sky-300 hover:bg-sky-500/20 cursor-pointer"
                    >
                      Details
                    </button>
                    <button
                      type="button"
                      onClick={() => onEdit(finding)}
                      className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      onClick={() => onRequestDelete(finding)}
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
  )
}

export default FindingsTable
