import { useEffect, useMemo, useState } from 'react'
import { ArrowRight, Bot, ChevronRight, Search } from 'lucide-react'
import { VERIFICATION_TEXT, type Verification } from '@shared/verification'
import type { FindingInboxItem, Severity } from '@shared/types'
import type { Engagement } from '@shared/impact'
import { useApp } from '../store'
import { Empty, KindIcon, PageHead, Sev, ago, kindName } from '../ui'
import { openFindingInSession } from './Sessions'
import ResultsTabs from '../components/ResultsTabs'

const VER: Record<Verification, string> = {
  confirmed: 'Confirmed',
  likely: 'Likely',
  suspected: 'Suspected',
  unverified: 'Unverified',
  'ruled-out': 'Ruled out'
}
const VER_TAG: Record<Verification, string> = {
  confirmed: 'tag tag-ok',
  likely: 'tag tag-ion',
  suspected: 'tag tag-warn',
  unverified: 'tag',
  'ruled-out': 'tag'
}
const SEVS: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const isOpen = (r: FindingInboxItem): boolean => r.verification !== 'ruled-out' && !r.finding.triage

export default function Findings(): React.JSX.Element {
  const { sessions, setPage, showSession, act, busy } = useApp()
  const [rows, setRows] = useState<FindingInboxItem[] | null>(null)
  const reload = (): Promise<void> => window.macsec.invoke('findings:inbox').then(setRows).catch(() => undefined)
  const [view, setView] = useState<'open' | Verification | 'all'>('open')
  const [sev, setSev] = useState<Severity | 'all'>('all')
  const [q, setQ] = useState('')
  const [caseFilter, setCaseFilter] = useState<'all' | 'none' | string>('all')
  const [cases, setCases] = useState<Engagement[]>([])

  useEffect(() => {
    void window.macsec.invoke('impact:engagements').then(setCases).catch(() => setCases([]))
  }, [sessions])
  const caseName = useMemo(() => new Map(cases.map((e) => [e.id, e.client] as const)), [cases])

  useEffect(() => {
    let live = true
    void window.macsec
      .invoke('findings:inbox')
      .then((v) => { if (live) setRows(v) })
      .catch(() => { if (live) setRows([]) })
    return () => { live = false }
  }, [sessions])

  const all = rows ?? []
  const open = useMemo(() => all.filter(isOpen), [all])
  const counts = useMemo(() => {
    const by: Record<Verification, number> = { confirmed: 0, likely: 0, suspected: 0, unverified: 0, 'ruled-out': 0 }
    for (const r of all) by[r.verification]++
    return by
  }, [all])
  const list = useMemo(() => {
    const text = q.trim().toLowerCase()
    return all
      .filter((r) => {
        if (view === 'open' && !isOpen(r)) return false
        if (view !== 'open' && view !== 'all' && r.verification !== view) return false
        if (sev !== 'all' && r.finding.severity !== sev) return false
        if (caseFilter === 'none' && r.caseId) return false
        if (caseFilter !== 'all' && caseFilter !== 'none' && r.caseId !== caseFilter) return false
        if (!text) return true
        const f = r.finding
        return [f.title, f.tool, f.file ?? '', f.url ?? '', f.cwe ?? '', r.assetName, kindName(r.kind), r.caseId ? caseName.get(r.caseId) ?? '' : ''].some((x) => x.toLowerCase().includes(text))
      })
      .sort((a, b) => (['critical', 'high', 'medium', 'low', 'info'].indexOf(a.finding.severity) - ['critical', 'high', 'medium', 'low', 'info'].indexOf(b.finding.severity)) || b.at.localeCompare(a.at))
  }, [all, view, sev, q, caseFilter, caseName])

  const filters: { id: 'open' | Verification | 'all'; label: string; n: number }[] = [
    { id: 'open', label: 'Open', n: open.length },
    { id: 'confirmed', label: 'Confirmed', n: counts.confirmed },
    { id: 'likely', label: 'Likely', n: counts.likely },
    { id: 'suspected', label: 'Suspected', n: counts.suspected },
    { id: 'unverified', label: 'Unverified', n: counts.unverified },
    { id: 'ruled-out', label: 'Ruled out', n: counts['ruled-out'] },
    { id: 'all', label: 'All', n: all.length }
  ]

  return (
    <>
      <PageHead title="Findings" desc="The latest finding for every target and check. The state comes before the score: confirmed, likely, suspected or not checked yet. Open one to read the evidence in its run.">
        <button className="btn btn-primary" onClick={() => setPage('new')}>Start a test <ArrowRight size={14} /></button>
      </PageHead>
      <ResultsTabs current="findings" />

      {rows === null ? (
        <Empty title="Loading findings…">Reading the latest finished check of each target.</Empty>
      ) : all.length === 0 ? (
        <Empty title="No findings yet">Run a code review, web scan or another check first. Its findings will collect here.</Empty>
      ) : (
        <>
          <div className="panel" style={{ padding: 14, marginBottom: 14, display: 'grid', gap: 10 }}>
            <div className="chips" aria-label="Finding state">
              {filters.map((f) => (
                <button key={f.id} className="chip" aria-pressed={view === f.id} onClick={() => setView(f.id)}>
                  {f.label} <i>{f.n}</i>
                </button>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <div style={{ position: 'relative', flex: '1 1 250px' }}>
                <Search size={14} style={{ position: 'absolute', left: 12, top: 13, color: 'var(--ink-3)' }} />
                <input className="input" style={{ paddingLeft: 34 }} placeholder="Search title, asset, tool, file or CWE" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search findings" />
              </div>
              {cases.length > 0 && <select className="input" aria-label="Case filter" value={caseFilter} onChange={(e) => setCaseFilter(e.target.value)} style={{ maxWidth: 220 }}>
                <option value="all">Every case</option>
                <option value="none">No case</option>
                {cases.map((e) => <option key={e.id} value={e.id}>{e.client}</option>)}
              </select>}
              <div className="chips" aria-label="Severity">
                <button className="chip" aria-pressed={sev === 'all'} onClick={() => setSev('all')}>Any severity</button>
                {SEVS.map((s) => <button key={s} className={`chip sev-chip ${s}`} aria-pressed={sev === s} onClick={() => setSev(s)}>{s}</button>)}
              </div>
            </div>
            <div className="hint">
              Showing findings from the newest finished run of each target and kind. A lead stays visible here; an accepted or fixed finding stays in its run. Use <b>Open</b> to hide ruled-out and triaged findings.
            </div>
          </div>

          {list.length === 0 ? (
            <Empty title="Nothing matches these filters">Try another state or clear the search.</Empty>
          ) : (
            <div className="panel">
              {list.map((r) => {
                const f = r.finding
                const where = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : f.url ?? f.cwe ?? ''
                const retestKey = `find-retest:${r.sessionId}:${f.id}`
                const secondKey = `find-second:${r.sessionId}:${f.id}`
                return (
                  <div key={`${r.sessionId}:${f.id}`} className="row f-row">
                    <Sev s={f.severity} />
                    <KindIcon kind={r.kind} size={15} />
                    <button
                      type="button"
                      className="grow"
                      style={{ minWidth: 0, textAlign: 'left', background: 'transparent', border: 0, color: 'inherit', font: 'inherit', cursor: 'pointer' }}
                      onClick={() => { openFindingInSession(f.id); showSession(r.sessionId) }}
                      title={VERIFICATION_TEXT[r.verification]}
                    >
                      <span className="row-title" style={{ display: 'block' }}>{f.title}</span>
                      <span className="row-sub">
                        {r.assetName} · {f.tool}{where ? ` · ${where}` : ''} · {ago(r.at)}{r.caseId && caseName.get(r.caseId) ? ` · ${caseName.get(r.caseId)}` : ''}
                      </span>
                    </button>
                    {f.retest && <span className={`tag ${f.retest.state === 'gone' ? 'tag-ok' : f.retest.state === 'still' ? 'tag-warn' : ''}`} title={f.retest.detail}>{f.retest.state === 'gone' ? 'Retest: gone' : f.retest.state === 'still' ? 'Retest: still there' : f.retest.state === 'changed' ? 'Retest: changed' : 'Retest: ' + f.retest.state}</span>}
                    {f.secondOpinion && <span className={`tag ${f.secondOpinion.verdict === 'seconded' ? 'tag-ok' : 'tag-warn'}`} title={f.secondOpinion.reason}>Second AI: {f.secondOpinion.verdict}</span>}
                    <span className={VER_TAG[r.verification]}>{VER[r.verification]}</span>
                    {f.triage && <span className="tag">{f.triage}</span>}
                    {f.severity !== 'info' && !f.triage && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy.has(retestKey)}
                        title="Repeat the stored proof and show what the target answers now. It never marks the finding fixed by itself."
                        onClick={() => void act(retestKey, async () => { await window.macsec.invoke('findings:retest', r.sessionId, f.id); await reload() })}
                      >
                        {busy.has(retestKey) ? 'Checking…' : 'Re-test'}
                      </button>
                    )}
                    {!f.secondOpinion && f.severity !== 'info' && !f.triage && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy.has(secondKey)}
                        title="A fresh AI session tries to disprove this finding. It never changes the confidence."
                        onClick={() => void act(secondKey, async () => { await window.macsec.invoke('findings:second-opinion', r.sessionId, f.id); await reload() })}
                      >
                        <Bot size={13} /> {busy.has(secondKey) ? 'Asking…' : 'Second AI'}
                      </button>
                    )}
                    <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
                  </div>
                )
              })}
            </div>
          )}
        </>
      )}
    </>
  )
}
