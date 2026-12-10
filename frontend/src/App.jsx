import { useCallback, useEffect, useMemo, useState } from 'react'
import Navbar from './components/Navbar'
import AssessmentPage from './pages/AssessmentPage'
import DashboardOverview from './pages/DashboardOverview'
import FindingsPage from './pages/FindingsPage'
import TargetsPage from './pages/TargetsPage'
import {
  createAssessment,
  deleteAssessment,
  fetchAssessments,
  updateAssessment,
} from './services/assessmentApi'
import {
  createFinding,
  deleteFinding,
  fetchFindings,
  updateFinding,
  updateFindingStatus,
} from './services/findingApi'
import {
  createTarget,
  deleteTarget,
  fetchBackendHealth,
  fetchTargets,
  getApiBaseUrl,
  updateTarget,
} from './services/targetApi'

const EMPTY_FINDING_FILTERS = {
  search: '',
  severity: '',
  status: '',
  sourceType: '',
  assessmentId: '',
}

function summarizeFindings(list) {
  const counts = {
    total: list.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    informational: 0,
  }
  for (const item of list) {
    switch (item.severity) {
      case 'Critical':
        counts.critical++
        break
      case 'High':
        counts.high++
        break
      case 'Medium':
        counts.medium++
        break
      case 'Low':
        counts.low++
        break
      default:
        counts.informational++
    }
  }
  return counts
}

function App() {
  const [activeTab, setActiveTab] = useState('targets')

  const [targets, setTargets] = useState([])
  const [targetsLoading, setTargetsLoading] = useState(true)
  const [targetsError, setTargetsError] = useState('')

  const [assessments, setAssessments] = useState([])
  const [assessmentsLoading, setAssessmentsLoading] = useState(true)
  const [assessmentsError, setAssessmentsError] = useState('')
  const [toolFilter, setToolFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')

  const [allFindings, setAllFindings] = useState([])
  const [findings, setFindings] = useState([])
  const [findingsLoading, setFindingsLoading] = useState(true)
  const [findingsError, setFindingsError] = useState('')
  const [findingFilters, setFindingFilters] = useState(EMPTY_FINDING_FILTERS)

  const [health, setHealth] = useState(null)
  const [healthLoading, setHealthLoading] = useState(true)
  const [healthError, setHealthError] = useState('')

  const findingSummary = useMemo(() => summarizeFindings(allFindings), [allFindings])

  const loadHealth = useCallback(async () => {
    setHealthLoading(true)
    setHealthError('')
    try {
      const data = await fetchBackendHealth()
      setHealth(data)
    } catch (err) {
      setHealth(null)
      setHealthError(
        `Could not reach backend (${err.message}). Make sure Spring Boot is running on ${getApiBaseUrl()}.`,
      )
    } finally {
      setHealthLoading(false)
    }
  }, [])

  const loadTargets = useCallback(async () => {
    setTargetsLoading(true)
    setTargetsError('')
    try {
      const data = await fetchTargets()
      setTargets(Array.isArray(data) ? data : [])
    } catch (err) {
      setTargetsError(`Unable to load registered targets (${err.message}).`)
    } finally {
      setTargetsLoading(false)
    }
  }, [])

  const loadAssessments = useCallback(
    async (nextTool = toolFilter, nextStatus = statusFilter) => {
      setAssessmentsLoading(true)
      setAssessmentsError('')
      try {
        const data = await fetchAssessments({ tool: nextTool, status: nextStatus })
        setAssessments(Array.isArray(data) ? data : [])
      } catch (err) {
        setAssessmentsError(`Unable to load assessments (${err.message}).`)
      } finally {
        setAssessmentsLoading(false)
      }
    },
    [toolFilter, statusFilter],
  )

  const loadFindings = useCallback(
    async (nextFilters = findingFilters) => {
      setFindingsLoading(true)
      setFindingsError('')
      try {
        const [allData, filteredData] = await Promise.all([
          fetchFindings(),
          fetchFindings(nextFilters),
        ])
        setAllFindings(Array.isArray(allData) ? allData : [])
        setFindings(Array.isArray(filteredData) ? filteredData : [])
      } catch (err) {
        setFindingsError(`Unable to load findings (${err.message}).`)
      } finally {
        setFindingsLoading(false)
      }
    },
    [findingFilters],
  )

  useEffect(() => {
    let active = true

    async function initialize() {
      const [healthResult, targetsResult, assessmentsResult, findingsResult] =
        await Promise.allSettled([
          fetchBackendHealth(),
          fetchTargets(),
          fetchAssessments(),
          fetchFindings(),
        ])

      if (!active) return

      if (healthResult.status === 'fulfilled') {
        setHealth(healthResult.value)
        setHealthError('')
      } else {
        setHealth(null)
        setHealthError(
          `Could not reach backend (${healthResult.reason.message}). Make sure Spring Boot is running on ${getApiBaseUrl()}.`,
        )
      }
      setHealthLoading(false)

      if (targetsResult.status === 'fulfilled') {
        setTargets(Array.isArray(targetsResult.value) ? targetsResult.value : [])
        setTargetsError('')
      } else {
        setTargetsError(`Unable to load registered targets (${targetsResult.reason.message}).`)
      }
      setTargetsLoading(false)

      if (assessmentsResult.status === 'fulfilled') {
        setAssessments(Array.isArray(assessmentsResult.value) ? assessmentsResult.value : [])
        setAssessmentsError('')
      } else {
        setAssessmentsError(`Unable to load assessments (${assessmentsResult.reason.message}).`)
      }
      setAssessmentsLoading(false)

      if (findingsResult.status === 'fulfilled') {
        const list = Array.isArray(findingsResult.value) ? findingsResult.value : []
        setAllFindings(list)
        setFindings(list)
        setFindingsError('')
      } else {
        setFindingsError(`Unable to load findings (${findingsResult.reason.message}).`)
      }
      setFindingsLoading(false)
    }

    initialize()

    return () => {
      active = false
    }
  }, [])

  async function handleCreateTarget(payload) {
    const created = await createTarget(payload)
    setTargets((prev) => [created, ...prev])
  }

  async function handleUpdateTarget(id, payload) {
    const updated = await updateTarget(id, payload)
    setTargets((prev) => prev.map((item) => (item.id === id ? updated : item)))
    await loadAssessments()
  }

  async function handleDeleteTarget(id) {
    await deleteTarget(id)
    setTargets((prev) => prev.filter((item) => item.id !== id))
  }

  async function handleCreateAssessment(payload) {
    await createAssessment(payload)
    await loadAssessments()
  }

  async function handleUpdateAssessment(id, payload) {
    const updated = await updateAssessment(id, payload)
    setAssessments((prev) => prev.map((item) => (item.id === id ? updated : item)))
    await loadFindings()
  }

  async function handleDeleteAssessment(id) {
    await deleteAssessment(id)
    setAssessments((prev) => prev.filter((item) => item.id !== id))
  }

  function handleToolFilterChange(nextTool) {
    setToolFilter(nextTool)
    loadAssessments(nextTool, statusFilter)
  }

  function handleStatusFilterChange(nextStatus) {
    setStatusFilter(nextStatus)
    loadAssessments(toolFilter, nextStatus)
  }

  async function handleCreateFinding(payload) {
    await createFinding(payload)
    await loadFindings()
  }

  async function handleUpdateFinding(id, payload) {
    await updateFinding(id, payload)
    await loadFindings()
  }

  async function handleUpdateFindingStatus(id, status) {
    const updated = await updateFindingStatus(id, status)
    setAllFindings((prev) => prev.map((item) => (item.id === id ? updated : item)))
    setFindings((prev) => prev.map((item) => (item.id === id ? updated : item)))
    return updated
  }

  async function handleDeleteFinding(id) {
    await deleteFinding(id)
    await loadFindings()
  }

  function handleFindingFilterChange(field, value) {
    const nextFilters = { ...findingFilters, [field]: value }
    setFindingFilters(nextFilters)
    loadFindings(nextFilters)
  }

  function handleClearFindingFilters() {
    setFindingFilters(EMPTY_FINDING_FILTERS)
    loadFindings(EMPTY_FINDING_FILTERS)
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <Navbar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        targetCount={targets.length}
        assessmentCount={assessments.length}
        findingCount={findingSummary.total}
        health={health}
        healthLoading={healthLoading}
      />

      <main className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
        {activeTab === 'overview' && (
          <DashboardOverview
            targets={targets}
            targetsLoading={targetsLoading}
            assessments={assessments}
            assessmentsLoading={assessmentsLoading}
            findingSummary={findingSummary}
            findingsLoading={findingsLoading}
            health={health}
            healthError={healthError}
            healthLoading={healthLoading}
            onRefreshHealth={loadHealth}
            onOpenTargets={() => setActiveTab('targets')}
            onOpenAssessments={() => setActiveTab('assessments')}
            onOpenFindings={() => setActiveTab('findings')}
          />
        )}

        {activeTab === 'targets' && (
          <TargetsPage
            targets={targets}
            loading={targetsLoading}
            apiError={targetsError}
            onCreateTarget={handleCreateTarget}
            onUpdateTarget={handleUpdateTarget}
            onDeleteTarget={handleDeleteTarget}
            onRefreshTargets={loadTargets}
          />
        )}

        {activeTab === 'assessments' && (
          <AssessmentPage
            targets={targets}
            targetsLoading={targetsLoading}
            assessments={assessments}
            loading={assessmentsLoading}
            apiError={assessmentsError}
            toolFilter={toolFilter}
            statusFilter={statusFilter}
            onToolFilterChange={handleToolFilterChange}
            onStatusFilterChange={handleStatusFilterChange}
            onCreateAssessment={handleCreateAssessment}
            onUpdateAssessment={handleUpdateAssessment}
            onDeleteAssessment={handleDeleteAssessment}
            onRefreshAssessments={() => loadAssessments()}
            onFindingsChanged={() => loadFindings()}
            onOpenFindings={(assessmentId) => {
              const nextFilters = {
                ...EMPTY_FINDING_FILTERS,
                assessmentId: assessmentId ? String(assessmentId) : '',
              }
              setFindingFilters(nextFilters)
              loadFindings(nextFilters)
              setActiveTab('findings')
            }}
          />
        )}

        {activeTab === 'findings' && (
          <FindingsPage
            assessments={assessments}
            assessmentsLoading={assessmentsLoading}
            findings={findings}
            summaryCounts={findingSummary}
            loading={findingsLoading}
            apiError={findingsError}
            filters={findingFilters}
            onFilterChange={handleFindingFilterChange}
            onClearFilters={handleClearFindingFilters}
            onCreateFinding={handleCreateFinding}
            onUpdateFinding={handleUpdateFinding}
            onUpdateStatus={handleUpdateFindingStatus}
            onDeleteFinding={handleDeleteFinding}
            onRefreshFindings={() => loadFindings()}
          />
        )}
      </main>
    </div>
  )
}

export default App
