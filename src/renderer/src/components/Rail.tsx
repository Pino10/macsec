import Logo from './Logo'
import { ArrowDownToLine, Command, FlaskConical, FolderGit2, LayoutDashboard, PlusCircle, Settings, Wrench } from 'lucide-react'
import { Bell_ } from './Notifications'
import { useApp, type Page } from '../store'

type Item = { id: Page; label: string; icon: React.ReactNode }
const I = 16
export const GROUPS: { label: string | null; items: Item[] }[] = [
  {
    label: null,
    items: [
      { id: 'new', label: 'Start a test', icon: <PlusCircle size={I} /> },
      { id: 'overview', label: 'Results', icon: <LayoutDashboard size={I} /> },
      { id: 'projects', label: 'Projects', icon: <FolderGit2 size={I} /> }
    ]
  }
]
const FOOT: Item[] = [
  { id: 'lab', label: 'Lab', icon: <FlaskConical size={I} /> },
  { id: 'tools', label: 'Tools', icon: <Wrench size={I} /> },
  { id: 'updates', label: 'Updates', icon: <ArrowDownToLine size={I} /> },
  { id: 'settings', label: 'Settings', icon: <Settings size={I} /> }
]
export const PAGE_ORDER: Page[] = [...GROUPS.flatMap((g) => g.items), ...FOOT].map((i) => i.id)

export default function Rail(): React.JSX.Element {
  const { page, setPage, sessions, updates, appUpdate } = useApp()
  const running = sessions.filter((s) => s.status === 'running').length

  const resultsPage = page === 'overview' || page === 'findings' || page === 'coverage' || page === 'sessions' || page === 'assets' || page === 'cases'
  const isCurrent = (id: Page): boolean => (id === 'overview' ? resultsPage : page === id)

  const item = (it: Item): React.JSX.Element => (
    <button key={it.id} className="rail-item" aria-current={isCurrent(it.id) ? 'page' : undefined} onClick={() => setPage(it.id)}>
      <span className="ri">{it.icon}</span>
      {it.label}
      {it.id === 'overview' && (running ? <span className="live" aria-label={`${running} running`} /> : sessions.length ? <span className="count">{sessions.length}</span> : null)}
      {it.id === 'updates' && (appUpdate || updates.length > 0) && <span className="tag tag-ion" style={{ marginLeft: 'auto' }}>{appUpdate ? appUpdate.version : `${updates.length} new`}</span>}
    </button>
  )
  return (
    <aside className="rail glass">
      <div className="brand drag">
        <Logo size={40} running={running > 0} />
        <div>
          <strong>MacSec</strong>
          <small>{running ? `${running} ${running === 1 ? 'test' : 'tests'} running` : 'Private security lab'}</small>
        </div>
      </div>
      <nav aria-label="Main">
        {GROUPS.map((g, i) => (
          <div key={i} className="rail-group">
            {g.label && <span>{g.label}</span>}
            {g.items.map(item)}
          </div>
        ))}
      </nav>
      <div className="rail-foot">
        <button className="rail-item" onClick={() => window.dispatchEvent(new Event('macsec:palette'))} aria-label="Search everything">
          <span className="ri">
            <Command size={16} />
          </span>
          Search
          <span className="count">⌘K</span>
        </button>
        <Bell_ />
        {FOOT.map(item)}
      </div>
    </aside>
  )
}
