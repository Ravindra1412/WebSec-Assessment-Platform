export const APPROVED_TOOLS = [
  { value: 'Nmap', label: 'Nmap' },
  { value: 'Burp Suite', label: 'Burp Suite' },
  { value: 'OpenVAS', label: 'OpenVAS' },
  { value: 'SQLmap', label: 'SQLmap' },
  { value: 'Wireshark', label: 'Wireshark' },
]

export const ASSESSMENT_MODES = [
  {
    value: 'Direct Execution',
    label: 'Direct Execution',
    hint: 'Controlled Direct Execution is available for authorized Local Lab targets (Nmap or SQLmap).',
  },
  {
    value: 'Report Import',
    label: 'Report Import',
    hint: 'Upload externally generated scanner reports or evidence captures for storage, supported parsing, and findings tracking.',
  },
]

export const TOOL_WORKFLOWS = {
  Nmap: {
    supportedModes: ['Direct Execution', 'Report Import'],
    requiresLocalLabForDirectExecution: false,
    summary:
      'Direct Execution is supported for authorized Local Lab targets (-sV -T3 --top-ports 100). Nmap XML (-oX) Report Import and Manual Findings are also supported.',
  },
  'Burp Suite': {
    supportedModes: ['Report Import'],
    requiresLocalLabForDirectExecution: false,
    summary:
      'Burp Suite Community supports XML Report Import (<issues> exports) and Manual Findings only. Direct Execution is not supported.',
  },
  SQLmap: {
    supportedModes: ['Direct Execution', 'Report Import'],
    requiresLocalLabForDirectExecution: true,
    summary:
      'Direct Execution via Ubuntu-D WSL is supported for authorized Local Lab targets only (--batch --risk=1 --level=1 --ignore-redirects; no dumping or OS shell). JSON Report Import and Manual Findings are also supported.',
  },
  Wireshark: {
    supportedModes: ['Report Import'],
    requiresLocalLabForDirectExecution: false,
    modeLabels: { 'Report Import': 'Evidence Import (PCAP / PCAPNG)' },
    summary:
      'Wireshark supports Evidence Import (.pcap / .pcapng captures stored without auto-parsing) and Manual Findings only. Direct Execution is not supported.',
  },
  OpenVAS: {
    supportedModes: ['Report Import'],
    requiresLocalLabForDirectExecution: false,
    summary:
      'OpenVAS supports XML Report Import (<report> / <get_reports_response> exports) and Manual Findings only. Direct Execution is not supported.',
  },
}

export function getSupportedModesForTool(toolName, targetEnvironment) {
  const workflow = TOOL_WORKFLOWS[toolName]
  const baseValues = workflow?.supportedModes || ['Report Import']
  const allowedValues =
    workflow?.requiresLocalLabForDirectExecution && targetEnvironment !== 'Local Lab'
      ? baseValues.filter((mode) => mode !== 'Direct Execution')
      : baseValues
  return ASSESSMENT_MODES.filter((mode) => allowedValues.includes(mode.value)).map((mode) => ({
    ...mode,
    label: workflow?.modeLabels?.[mode.value] || mode.label,
  }))
}

export function formatUrlWithoutQuery(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return ''
  try {
    const parsed = new URL(rawUrl)
    const suffix = parsed.search ? ' [query parameters hidden]' : ''
    return `${parsed.origin}${parsed.pathname}${suffix}`
  } catch {
    const qIndex = rawUrl.indexOf('?')
    return qIndex >= 0 ? `${rawUrl.slice(0, qIndex)} [query parameters hidden]` : rawUrl
  }
}

export const STATUS_OPTIONS = ['Pending', 'Running', 'Completed', 'Failed', 'Cancelled']

export const EXECUTION_STATUS_BADGE_STYLES = {
  Pending: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Running: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  Completed: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  Failed: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  Cancelled: 'border-slate-600 bg-slate-800 text-slate-300',
}

export const NMAP_FIXED_SCAN_PROFILE = '-sV -T3 --top-ports 100'
export const SQLMAP_FIXED_SCAN_PROFILE = '--batch --risk=1 --level=1 --ignore-redirects'

export const MAX_REPORT_SIZE_BYTES = 10 * 1024 * 1024

export const REPORT_FORMAT_RULES = {
  Nmap: {
    extensions: ['xml'],
    accept: '.xml,application/xml,text/xml',
    guidance: 'Nmap XML output (-oX): .xml only (max 10 MB).',
  },
  'Burp Suite': {
    extensions: ['xml'],
    accept: '.xml,application/xml,text/xml',
    guidance: 'Burp Suite XML export: .xml only (max 10 MB).',
  },
  OpenVAS: {
    extensions: ['xml'],
    accept: '.xml,application/xml,text/xml',
    guidance: 'OpenVAS XML report export: .xml only (max 10 MB).',
  },
  SQLmap: {
    extensions: ['json'],
    accept: '.json,application/json',
    guidance: 'SQLmap JSON output where supported: .json only (max 10 MB).',
  },
  Wireshark: {
    extensions: ['pcap', 'pcapng'],
    accept: '.pcap,.pcapng',
    guidance: 'Wireshark packet captures: .pcap or .pcapng (max 10 MB).',
  },
}

export function formatFileSize(bytes) {
  if (typeof bytes !== 'number' || Number.isNaN(bytes) || bytes < 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}
