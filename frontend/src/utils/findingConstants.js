export const FINDING_SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational']

export const FINDING_STATUSES = ['Open', 'Confirmed', 'False Positive', 'Fixed', 'Accepted Risk']

export const FINDING_SOURCE_TYPES = ['Imported', 'Manual']

export const SEVERITY_BADGE_STYLES = {
  Critical: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
  High: 'border-orange-500/40 bg-orange-500/15 text-orange-200',
  Medium: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  Low: 'border-sky-500/40 bg-sky-500/15 text-sky-200',
  Informational: 'border-slate-600 bg-slate-800 text-slate-300',
}

export const FINDING_STATUS_BADGE_STYLES = {
  Open: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  'False Positive': 'border-slate-600 bg-slate-800 text-slate-300',
  Fixed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  'Accepted Risk': 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
}

export const PARSING_STATUS_BADGE_STYLES = {
  Parsed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  Partial: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Failed: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  Pending: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  'Not Applicable': 'border-slate-600 bg-slate-800 text-slate-300',
}
