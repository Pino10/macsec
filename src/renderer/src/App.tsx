import { useEffect, useState } from 'react'
import { Download, Plus } from 'lucide-react'
import type { UpdateInfo } from '@shared/types'
import { AppProvider, useApp } from './store'
import { NotificationLayer } from './components/Notifications'
import ErrorBoundary from './components/ErrorBoundary'
import Rail, { PAGE_ORDER } from './components/Rail'
import ThisMac from './pages/ThisMac'
import NewTest from './pages/NewTest'
import CommandPalette from './components/CommandPalette'
import CaseSelector from './components/CaseSelector'
import JobsBar from './components/JobsBar'
import { overall } from './components/LiveRun'
import Workbench from './pages/Workbench'
import Findings from './pages/Findings'
import Coverage from './pages/Coverage'
import Cases from './pages/Cases'
import Lab from './pages/Lab'
import Projects from './pages/Projects'
import CodeReview from './pages/CodeReview'
import WebScan from './pages/WebScan'
import ApiSecurity from './pages/ApiSecurity'
import Audits from './pages/Audits'
import Impact from './pages/Impact'
import Mobile from './pages/Mobile'
import Recon from './pages/Recon'
import Assets from './pages/Assets'
import Sessions from './pages/Sessions'
import Tools from './pages/Tools'
import Plugins from './pages/Plugins'
import Ad from './pages/Ad'
import Mobsf from './pages/Mobsf'
import Safety from './pages/Safety'
import Logs from './pages/Logs'
import Settings from './pages/Settings'
import Updates from './pages/Updates'

function EngineBar(): React.JSX.Element {
  const { sessions, tools, updates, setPage, showSession } = useApp()
  const running = sessions.filter((s) => s.status === 'running')
  const ready = tools.filter((t) => t.installed && t.method !== 'app').length
  const total = tools.filter((t) => t.method !== 'app').length
  return (
    <header className="enginebar drag">
      <button className="engine-state glass" style={{ border: 0, cursor: 'pointer' }} onClick={() => (running[0] ? showSession(running[0].id) : setPage('tools'))}>
        <span className="dot" data-s={running.length ? 'busy' : ready < total ? 'warn' : 'ok'} />
        {running.length ? (
          <>
            <b>Scanning</b> {running[0].title}
            {running.length > 1 ? ` and ${running.length - 1} more` : ''}
            <span className="engine-step">
              {running[0].steps.find((x) => x.status === 'running')?.label ?? 'Starting'}, {overall(running[0])}%
            </span>
          </>
        ) : (
          <>
            {ready === 0 ? (
              <>
                <b>Scanners not installed</b> install them to start testing
              </>
            ) : (
              <>
                <b>{ready < total ? 'Ready' : 'Engine ready'}</b> {ready < total ? `${ready} of ${total} scanners installed` : `all ${total} scanners installed`}
                {updates.length ? `, ${updates.length} with updates` : ''}
              </>
            )}
          </>
        )}
      </button>
      <span style={{ flex: 1 }} />
      <CaseSelector />
      <button className="btn btn-primary" onClick={() => setPage('new')}>
        <Plus size={15} /> Start a test
      </button>
    </header>
  )
}

/** MacSec's own update: offered here, with its notes on the Updates page, installed in place, then MacSec restarts. */
function UpdateBar(): React.JSX.Element | null {
  const { act, busy, appUpdate: u, setPage, page, jobs } = useApp()
  const [later, setLater] = useState<string | null>(null)
  if (!u || later === u.version || page === 'updates') return null
  const job = jobs.find((j) => j.label === 'Updating MacSec' && j.status === 'running')
  return (
    <div className="update-bar glass">
      <Download size={16} style={{ color: 'var(--ion)' }} />
      <span className="grow">
        <b>MacSec {u.version}</b> is ready (you have {u.current}).{job ? ` ${job.label}${job.percent !== null ? `: ${Math.round(job.percent)}%` : '…'}` : ' Your sessions, tools and settings stay as they are.'}
      </span>
      <button className="link" onClick={() => setPage('updates')}>
        What’s new
      </button>
      {!job && (
        <button className="btn btn-sm" onClick={() => setLater(u.version)}>
          Later
        </button>
      )}
      <button className="btn btn-sm btn-primary" disabled={!!job || busy.has('app-update')} onClick={() => void act('app-update', () => window.macsec.invoke('app:install-update'))}>
        {job || busy.has('app-update') ? 'Updating…' : 'Update and restart'}
      </button>
    </div>
  )
}

function Shell(): React.JSX.Element {
  const { page, setPage, settings } = useApp()
  // The look, the accent colour and the text size, set on the page so the stylesheet can follow.
  useEffect(() => {
    const root = document.documentElement
    const mq = window.matchMedia('(prefers-color-scheme: light)')
    const apply = (): void => {
      const look = settings?.look ?? 'dark'
      root.dataset.tone = look === 'auto' ? (mq.matches ? 'light' : 'dark') : look
      root.dataset.accent = settings?.accent ?? 'ion'
      root.dataset.text = settings?.textSize ?? 'normal'
    }
    apply()
    mq.addEventListener('change', apply)
    return () => mq.removeEventListener('change', apply)
  }, [settings?.look, settings?.accent, settings?.textSize])
  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey) return
      const target = PAGE_ORDER[Number(e.key) - 1]
      if (/^[1-9]$/.test(e.key) && target) {
        e.preventDefault()
        setPage(target)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [setPage])

  return (
    <>
      <div className="space" aria-hidden />
      <div className="app">
        <Rail />
        <main className="main">
          <EngineBar />
          {/* A new page starts at its top, not where the last one was scrolled to. */}
          <div className="scroll" key={page}>
            <div className="page" data-page={page}>
              <UpdateBar />
              {page === 'new' && <NewTest />}
              {page === 'overview' && <Workbench />}
              {page === 'findings' && <Findings />}
              {page === 'coverage' && <Coverage />}
              {page === 'cases' && <Cases />}
              {page === 'lab' && <Lab />}
              {page === 'updates' && <Updates />}
              {page === 'projects' && <Projects />}
              {page === 'review' && <CodeReview />}
              {page === 'web' && <WebScan />}
              {page === 'api' && <ApiSecurity />}
              {page === 'mobile' && <Mobile />}
              {page === 'recon' && <Recon />}
              {page === 'audit' && <Audits />}
              {page === 'impact' && <Impact />}
              {page === 'mac' && <ThisMac />}
              {page === 'sessions' && <Sessions />}
              {page === 'assets' && <Assets />}
              {page === 'tools' && <Tools />}
              {page === 'plugins' && <Plugins />}
              {page === 'ad' && <Ad />}
              {page === 'mobsf' && <Mobsf />}
              {page === 'logs' && <Logs />}
              {page === 'safety' && <Safety />}
              {page === 'settings' && <Settings />}
            </div>
          </div>
        </main>
      </div>
      <JobsBar />
      <NotificationLayer />
      <CommandPalette />
    </>
  )
}

export default function App(): React.JSX.Element {
  return (
    <AppProvider>
      <ErrorBoundary>
        <Shell />
      </ErrorBoundary>
    </AppProvider>
  )
}
