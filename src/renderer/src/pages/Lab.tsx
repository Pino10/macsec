import { useEffect, useState } from 'react'
import { ArrowDownToLine, ChevronRight, FileText, FlaskConical, ShieldCheck, Wrench } from 'lucide-react'
import { useApp } from '../store'
import { PageHead } from '../ui'

export default function Lab(): React.JSX.Element {
  const { tools, updates, setPage } = useApp()
  const api = window.macsec
  const [skills, setSkills] = useState<number | null>(null)
  const [plugins, setPlugins] = useState<number | null>(null)

  useEffect(() => {
    void api.invoke('ai:skills').then((s) => setSkills(s.length)).catch(() => setSkills(null))
    void api.invoke('plugins:list').then((p) => setPlugins(p.length)).catch(() => setPlugins(null))
  }, [api])

  const scanners = tools.filter((t) => t.method !== 'app')
  const ready = scanners.filter((t) => t.installed).length
  const missing = scanners.filter((t) => !t.installed)
  const outdated = tools.filter((t) => t.updateAvailable).length

  return (
    <>
      <PageHead title="Lab" desc="The engine and workshop: scanners, skills, plugins and update state. Nothing here runs by itself; these are the tools every check draws on." />

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 12, marginBottom: 16 }}>
        <button className="panel" style={{ padding: 16, textAlign: 'left' }} onClick={() => setPage('tools')}>
          <div className="hint"><Wrench size={14} /> Scanners ready</div>
          <div style={{ fontSize: 28, fontWeight: 650 }}>{ready}<span style={{ fontSize: 14, color: 'var(--ink-3)' }}> / {scanners.length}</span></div>
        </button>
        <button className="panel" style={{ padding: 16, textAlign: 'left' }} onClick={() => setPage('updates')}>
          <div className="hint"><ArrowDownToLine size={14} /> Updates waiting</div>
          <div style={{ fontSize: 28, fontWeight: 650 }}>{updates.length + outdated}<span style={{ fontSize: 14, color: 'var(--ink-3)' }}> </span></div>
        </button>
        <button className="panel" style={{ padding: 16, textAlign: 'left' }} onClick={() => setPage('tools')}>
          <div className="hint"><FlaskConical size={14} /> Security skills</div>
          <div style={{ fontSize: 28, fontWeight: 650 }}>{skills ?? '—'}</div>
        </button>
        <button className="panel" style={{ padding: 16, textAlign: 'left' }} onClick={() => setPage('plugins')}>
          <div className="hint"><ShieldCheck size={14} /> Custom plugins</div>
          <div style={{ fontSize: 28, fontWeight: 650 }}>{plugins ?? '—'}</div>
        </button>
      </div>

      <div className="panel" style={{ padding: 8, marginBottom: 14 }}>
        {[
          ['Tools', 'Install scanners, choose the AI, manage skills and integrations.', 'tools' as const, <Wrench size={16} />],
          ['Plugins', 'Bring your own tools through the metered plugin runner.', 'plugins' as const, <FlaskConical size={16} />],
          ['Updates', 'Scanner and MacSec updates, with their notes.', 'updates' as const, <ArrowDownToLine size={16} />],
          ['Logs', 'Everything MacSec did, and what failed.', 'logs' as const, <FileText size={16} />],
          ['Safety', 'Scope, consent and the rules every check follows.', 'safety' as const, <ShieldCheck size={16} />]
        ].map(([title, text, page, icon]) => (
          <button key={title as string} className="row" onClick={() => setPage(page as 'tools')}>
            {icon}
            <span className="grow"><span className="row-title" style={{ display: 'block' }}>{title}</span><span className="row-sub">{text}</span></span>
            <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
          </button>
        ))}
      </div>

      {missing.length > 0 && (
        <div className="notice info">
          <Wrench size={16} style={{ color: 'var(--ion)' }} />
          <span className="grow">{missing.length} scanner{missing.length === 1 ? ' is' : 's are'} not installed: {missing.slice(0, 6).map((t) => t.name).join(', ')}{missing.length > 6 ? '…' : ''}. Open Tools to install them.</span>
          <button className="btn btn-sm" onClick={() => setPage('tools')}>Open Tools</button>
        </div>
      )}
    </>
  )
}
