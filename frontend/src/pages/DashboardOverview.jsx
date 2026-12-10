import { getApiBaseUrl } from '../services/targetApi'

function DashboardOverview({
  targets,
  targetsLoading,
  assessments,
  assessmentsLoading,
  findingSummary,
  findingsLoading,
  health,
  healthError,
  healthLoading,
  onRefreshHealth,
  onOpenTargets,
  onOpenAssessments,
  onOpenFindings,
}) {
  const confirmedCount = targets.filter((t) => t.authorizationConfirmed).length
  const localLabCount = targets.filter((t) => t.environmentType === 'Local Lab').length

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <h2 className="text-lg font-semibold text-white">Academic Security Assessment Workspace</h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-300">
              Manage authorized web application targets, assessment records, imported scanner
              reports, and triaged vulnerability findings stored in MySQL. Registering targets or
              uploading reports never executes tools or accesses target URLs.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={onOpenTargets}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
            >
              Manage Targets
            </button>
            <button
              type="button"
              onClick={onOpenAssessments}
              className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 cursor-pointer"
            >
              Assessments
            </button>
            <button
              type="button"
              onClick={onOpenFindings}
              className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 cursor-pointer"
            >
              Findings Management
            </button>
          </div>
        </div>

        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="text-xs font-medium text-slate-400">Registered Targets</p>
            <p className="mt-2 text-2xl font-bold text-white">
              {targetsLoading ? '—' : targets.length}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {targetsLoading ? '' : `${confirmedCount} authorized · ${localLabCount} local lab`}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="text-xs font-medium text-slate-400">Assessment Records</p>
            <p className="mt-2 text-2xl font-bold text-indigo-400">
              {assessmentsLoading ? '—' : assessments.length}
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
            <p className="text-xs font-medium text-slate-400">Vulnerability Findings</p>
            <p className="mt-2 text-2xl font-bold text-amber-300">
              {findingsLoading ? '—' : findingSummary.total}
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              {findingsLoading
                ? ''
                : `${findingSummary.critical} Critical · ${findingSummary.high} High · ${findingSummary.medium} Medium`}
            </p>
          </div>
        </div>
      </section>

      <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-lg">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white">Backend API Connection</h2>
            <p className="text-xs text-slate-400">Endpoint: GET {getApiBaseUrl()}/api/health</p>
          </div>
          <button
            type="button"
            onClick={onRefreshHealth}
            disabled={healthLoading}
            className="rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-60 cursor-pointer"
          >
            {healthLoading ? 'Checking...' : 'Check Backend Health'}
          </button>
        </div>

        {health && (
          <div className="mt-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-200">
            <p className="font-semibold">Status: {health.status}</p>
            <p className="mt-1">Application: {health.application}</p>
            <p className="mt-1">Message: {health.message}</p>
          </div>
        )}

        {healthError && (
          <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
            {healthError}
          </div>
        )}
      </section>
    </div>
  )
}

export default DashboardOverview
