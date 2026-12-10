const ENV_BADGE_STYLES = {
  'Local Lab': 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  Staging: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Production: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
}

function formatDateTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString()
}

function TargetTable({ targets, loading, onEdit, onRequestDelete }) {
  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold text-white">Registered Targets</h2>
          <p className="mt-1 text-xs text-slate-400">
            Stored in MySQL database (<code className="text-slate-300">websec_db.targets</code>).
          </p>
        </div>
        <span className="rounded-full border border-slate-700 bg-slate-800 px-3 py-1 text-xs text-slate-300">
          {targets.length} {targets.length === 1 ? 'Target' : 'Targets'}
        </span>
      </div>

      {loading ? (
        <div className="mt-6 space-y-3" aria-busy="true">
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/80" />
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/60" />
          <div className="h-12 animate-pulse rounded-lg bg-slate-800/40" />
        </div>
      ) : targets.length === 0 ? (
        <div className="mt-6 rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-8 text-center">
          <p className="text-sm font-medium text-slate-200">No targets registered yet</p>
          <p className="mt-1 text-xs text-slate-400">
            Use the registration form to add an authorized local lab or test web application target.
          </p>
        </div>
      ) : (
        <div className="mt-5 overflow-x-auto">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <th className="py-3 pr-4 font-semibold">Target</th>
                <th className="py-3 pr-4 font-semibold">Environment</th>
                <th className="py-3 pr-4 font-semibold">Authorization</th>
                <th className="py-3 pr-4 font-semibold">Updated</th>
                <th className="py-3 text-right font-semibold">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {targets.map((target) => {
                const envStyle =
                  ENV_BADGE_STYLES[target.environmentType] ||
                  'border-slate-700 bg-slate-800 text-slate-300'

                return (
                  <tr key={target.id} className="align-top hover:bg-slate-800/30">
                    <td className="py-3.5 pr-4">
                      <p className="font-medium text-white">{target.targetName}</p>
                      <code className="mt-1 inline-block break-all rounded bg-slate-950 px-2 py-0.5 text-xs text-sky-300">
                        {target.targetUrl}
                      </code>
                      {target.authorizationNotes && (
                        <p className="mt-1.5 text-xs text-slate-400">{target.authorizationNotes}</p>
                      )}
                    </td>
                    <td className="py-3.5 pr-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${envStyle}`}
                      >
                        {target.environmentType}
                      </span>
                    </td>
                    <td className="py-3.5 pr-4 whitespace-nowrap">
                      {target.authorizationConfirmed ? (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
                          <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                          Declared Confirmed
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-xs font-medium text-amber-300">
                          <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                          Unconfirmed
                        </span>
                      )}
                    </td>
                    <td className="py-3.5 pr-4 text-xs text-slate-400 whitespace-nowrap">
                      {formatDateTime(target.updatedAt)}
                    </td>
                    <td className="py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onEdit(target)}
                          className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => onRequestDelete(target)}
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

export default TargetTable
