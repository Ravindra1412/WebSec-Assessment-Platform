import {
  FINDING_SEVERITIES,
  FINDING_SOURCE_TYPES,
  FINDING_STATUSES,
} from '../utils/findingConstants'

function FindingFilters({
  filters,
  assessments,
  loading,
  onFilterChange,
  onClearFilters,
  onRefresh,
}) {
  const hasActiveFilters = Boolean(
    filters.search ||
      filters.severity ||
      filters.status ||
      filters.sourceType ||
      filters.assessmentId,
  )

  return (
    <div className="space-y-3">
      <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
        <input
          type="search"
          aria-label="Search findings"
          value={filters.search}
          onChange={(e) => onFilterChange('search', e.target.value)}
          placeholder="Search title, asset, CVE..."
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none sm:col-span-2 lg:col-span-1"
        />

        <select
          aria-label="Filter by severity"
          value={filters.severity}
          onChange={(e) => onFilterChange('severity', e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        >
          <option value="">All Severities</option>
          {FINDING_SEVERITIES.map((sev) => (
            <option key={sev} value={sev}>
              {sev}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by status"
          value={filters.status}
          onChange={(e) => onFilterChange('status', e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        >
          <option value="">All Statuses</option>
          {FINDING_STATUSES.map((status) => (
            <option key={status} value={status}>
              {status}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by source type"
          value={filters.sourceType}
          onChange={(e) => onFilterChange('sourceType', e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        >
          <option value="">All Sources</option>
          {FINDING_SOURCE_TYPES.map((source) => (
            <option key={source} value={source}>
              {source}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by assessment"
          value={filters.assessmentId}
          onChange={(e) => onFilterChange('assessmentId', e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        >
          <option value="">All Assessments</option>
          {assessments.map((assessment) => (
            <option key={assessment.id} value={String(assessment.id)}>
              #{assessment.id} {assessment.assessmentName}
            </option>
          ))}
        </select>
      </div>

      <div className="flex flex-wrap items-center justify-end gap-2">
        {hasActiveFilters && (
          <button
            type="button"
            onClick={onClearFilters}
            className="rounded-lg border border-slate-700 px-3 py-1 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
          >
            Clear Filters
          </button>
        )}
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-60 cursor-pointer"
        >
          {loading ? 'Refreshing...' : 'Refresh'}
        </button>
      </div>
    </div>
  )
}

export default FindingFilters
