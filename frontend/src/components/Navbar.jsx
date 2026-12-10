function Navbar({
  activeTab,
  onSelectTab,
  targetCount,
  assessmentCount,
  findingCount,
  health,
  healthLoading,
}) {
  const navItems = [
    { id: 'overview', label: 'Dashboard' },
    { id: 'targets', label: 'Target Management', badge: targetCount },
    { id: 'assessments', label: 'Assessment Management', badge: assessmentCount },
    { id: 'findings', label: 'Findings Management', badge: findingCount },
  ]

  return (
    <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur">
      <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-4 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
              Authorized Lab Scope Only
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-xs text-slate-300">
              <span
                className={`h-2 w-2 rounded-full ${
                  healthLoading
                    ? 'bg-amber-400 animate-pulse'
                    : health?.status === 'UP'
                      ? 'bg-emerald-400'
                      : 'bg-rose-400'
                }`}
              />
              {healthLoading ? 'Checking API...' : health?.status === 'UP' ? 'Backend Online' : 'Backend Offline'}
            </span>
          </div>
          <h1 className="mt-2 text-lg font-bold tracking-tight text-white sm:text-xl">
            Web Application Vulnerability Assessment and Penetration Testing Framework
          </h1>
        </div>

        <nav className="flex items-center gap-2" aria-label="Main navigation">
          {navItems.map((item) => {
            const isActive = activeTab === item.id
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition cursor-pointer ${
                  isActive
                    ? 'bg-sky-600 text-white shadow-sm'
                    : 'border border-slate-700 bg-slate-800/70 text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <span>{item.label}</span>
                {typeof item.badge === 'number' && (
                  <span
                    className={`rounded-full px-2 py-0.5 text-xs font-semibold ${
                      isActive ? 'bg-sky-500/40 text-white' : 'bg-slate-700 text-slate-200'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            )
          })}
        </nav>
      </div>
    </header>
  )
}

export default Navbar
