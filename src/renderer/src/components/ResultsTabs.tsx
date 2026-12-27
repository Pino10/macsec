import { useApp, type Page } from '../store'

const TABS: { page: Page; label: string }[] = [
  { page: 'overview', label: 'Priority' },
  { page: 'findings', label: 'Findings' },
  { page: 'coverage', label: 'Coverage' },
  { page: 'sessions', label: 'Runs' },
  { page: 'assets', label: 'Assets' },
  { page: 'cases', label: 'Scopes' }
]

/** One Results section, several views. Shared by every Results page so the rail can stay small. */
export default function ResultsTabs({ current }: { current: Page }): React.JSX.Element {
  const { setPage } = useApp()
  return (
    <nav className="results-tabs" aria-label="Results sections">
      <span className="results-tabs-kicker">Results</span>
      <div className="results-tabs-row">
        {TABS.map((t) => (
          <button key={t.page} className="results-tab" aria-current={current === t.page ? 'page' : undefined} onClick={() => setPage(t.page)}>
            {t.label}
          </button>
        ))}
      </div>
    </nav>
  )
}
