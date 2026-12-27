import { useEffect, useMemo, useState } from 'react'
import { ChevronRight, Download, FileSearch, Globe, Plug, RefreshCw, ShieldCheck, ShieldAlert, Smartphone, TrendingDown, TrendingUp } from 'lucide-react'
import { coverage, coverageText, sparkPath, trends } from '@shared/insights'
import { latestPerTarget } from '@shared/latest'
import type { Engagement } from '@shared/impact'
import { SEVERITIES, type FindingInboxItem, type Severity } from '@shared/types'
import { useApp } from '../store'
import { Counts, KindIcon, PageHead, Sev, Spectrum, ago, kindName } from '../ui'
import ThreatCore, { postureOf, postureScore } from '../components/ThreatCore'
import Watch from '../components/Watch'
import { openFindingInSession } from './Sessions'
import ResultsTabs from '../components/ResultsTabs'

const LAUNCH: { page: 'review' | 'web' | 'api' | 'audit'; icon: React.ReactNode; g: string; title: string; text: string }[] = [
  { page: 'review', icon: <FileSearch size={20} />, g: '#85e6c1', title: 'Review code', text: 'Every scanner that fits, then an AI reviewer that checks their work.' },
  { page: 'web', icon: <Globe size={20} />, g: '#8fb3bf', title: 'Scan a website', text: 'Headers, exposed files and thousands of known problems, read-only.' },
  { page: 'api', icon: <Plug size={20} />, g: '#ff6575', title: 'Check an API', text: 'Load a Postman or OpenAPI file and see what it gives away.' },
  { page: 'audit', icon: <ShieldCheck size={20} />, g: '#7fe0b0', title: 'Special audits', text: 'Changes, cloud, servers or a whole project.' }
]
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const isOpen = (r: FindingInboxItem): boolean => r.verification !== 'ruled-out' && !r.finding.triage
const activeCase = (e: Engagement): boolean => !e.revokedAt && new Date(e.endsAt).getTime() > Date.now()

/** What to do next: the workbench is an action queue, not a vanity score. */
export default function Workbench(): React.JSX.Element {
  const { sessions, tools, setPage, showSession, act, busy, notify, settings, updateSettings } = useApp()
  const [inbox, setInbox] = useState<FindingInboxItem[] | null>(null)
  const [cases, setCases] = useState<Engagement[] | null>(null)
  const [macChecked, setMacChecked] = useState(false)
  const [withPacks, setWithPacks] = useState(true)
  const api = window.macsec

  useEffect(() => {
    let live = true
    void api.invoke('findings:inbox').then((v) => { if (live) setInbox(v) }).catch(() => { if (live) setInbox([]) })
    void api.invoke('impact:engagements').then((v) => { if (live) setCases(v) }).catch(() => { if (live) setCases([]) })
    void api.invoke('checkup:last').then((r) => { if (live) setMacChecked(!!r) }).catch(() => undefined)
    return () => { live = false }
  }, [api, sessions])

  const latest = useMemo(() => latestPerTarget(sessions), [sessions])
  const latestMap = useMemo(() => new Map(latest.map((s) => [`${s.kind}|${s.target}`, s] as const)), [latest])
  const running = sessions.filter((s) => s.status === 'running')
  const totals = SEVERITIES.reduce((acc, k) => ({ ...acc, [k]: [...latestMap.values()].reduce((n, s) => n + s.counts[k], 0) }), {} as Record<Severity, number>)
  const score = postureOf([...latestMap.values()].map((s) => s.counts))
  const has = latest.length > 0
  const missing = tools.filter((t) => !t.installed && t.method !== 'app')
  const welcome = !!settings && !settings.welcomed && sessions.length === 0 && tools.length > 0 && tools.every((t) => !t.installed || t.method === 'app')
  const cover = coverageText(coverage(sessions, macChecked))
  const trend = trends(sessions, postureScore, 4)

  const open = (inbox ?? []).filter(isOpen)
  const unverified = open.filter((r) => r.verification === 'unverified').length
  const confirmed = open.filter((r) => r.verification === 'confirmed').length
  const top = [...open].sort((a, b) => SEV_ORDER.indexOf(a.finding.severity) - SEV_ORDER.indexOf(b.finding.severity) || b.at.localeCompare(a.at)).slice(0, 4)
  const liveCases = (cases ?? []).filter(activeCase).sort((a, b) => a.endsAt.localeCompare(b.endsAt))

  const notice = (title: string, text: string, page: Parameters<typeof setPage>[0], n?: number): React.JSX.Element => (
    <button key={title} className="row" onClick={() => setPage(page)}>
      <ShieldAlert size={17} style={{ color: n ? 'var(--sev-high)' : 'var(--ion)' }} />
      <span className="grow">
        <span className="row-title" style={{ display: 'block' }}>{title}</span>
        <span className="row-sub">{text}</span>
      </span>
      <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
    </button>
  )

  return (
    <>
      <PageHead title="What needs attention" desc="What changed since the last check, and what has not been tested. Built from the newest finished check of each target.">
        <button className="btn btn-primary" onClick={() => setPage('new')}>Start a test</button>
      </PageHead>
      <ResultsTabs current="overview" />

      <div className="chips" style={{ marginBottom: 14 }} aria-label="Quick start">
        <span className="hint" style={{ alignSelf: 'center' }}>Jump straight in:</span>
        <button className="chip" onClick={() => setPage('web')}><Globe size={14} /> Web scan</button>
        <button className="chip" onClick={() => setPage('review')}><FileSearch size={14} /> Code review</button>
        <button className="chip" onClick={() => setPage('api')}><Plug size={14} /> API security</button>
        <button className="chip" onClick={() => setPage('mobile')}><Smartphone size={14} /> Mobile apps</button>
      </div>

      {welcome && (
        <section className="welcome glass">
          <h2>Welcome to MacSec</h2>
          <p className="page-desc" style={{ marginTop: 0 }}>
            MacSec tests your code, sites and APIs with free scanners, then an AI reviewer explains what matters. Everything only reads: nothing is attacked or changed.
          </p>
          <ol className="welcome-steps">
            <li>
              <b>Scanners</b> {missing.length} free scanners are downloaded into the MacSec folder only, each checked against its publisher’s checksum.
            </li>
            <li>
              <label className="check" style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
                <input type="checkbox" checked={withPacks} onChange={(e) => setWithPacks(e.target.checked)} />
                <span><b>Skill sets from security teams</b> Trail of Bits, Sentry, Cloudflare and Anthropic. Downloaded from GitHub. Untick to skip.</span>
              </label>
            </li>
          </ol>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
            <button
              className="btn btn-primary"
              disabled={busy.has('install-all')}
              onClick={async () => {
                await updateSettings({ welcomed: true })
                void api.invoke('packs:answer', withPacks)
                const r = await act('install-all', () => api.invoke('tools:install', ['uv', ...missing.map((t) => t.id)]))
                if (r) notify({ kind: 'info', text: 'Scanners are installing in Tools. Start a test when they are ready.' })
              }}
            >
              <Download size={15} /> {busy.has('install-all') ? 'Installing…' : 'Install and get started'}
            </button>
            <button className="btn" onClick={async () => { await updateSettings({ welcomed: true }); void api.invoke('packs:answer', false) }}>Not now</button>
            <span className="hint">You can add or remove any of these later on Tools.</span>
          </div>
        </section>
      )}

      {!welcome && missing.length > 0 && (
        <div className="notice info">
          <Download size={17} style={{ color: 'var(--ion)', flexShrink: 0 }} />
          <span className="grow">{missing.length} scanner{missing.length === 1 ? ' is' : 's are'} not installed yet. They go into the MacSec folder only, checked against their published checksums.</span>
          <button className="btn btn-sm btn-primary" disabled={busy.has('install-all')} onClick={async () => { const r = await act('install-all', () => api.invoke('tools:install', ['uv', ...missing.map((t) => t.id)])); if (r) notify({ kind: 'info', text: 'Scanners are installing in Tools.' }) }}>
            {busy.has('install-all') ? 'Installing…' : 'Install all'}
          </button>
        </div>
      )}

      {!has ? (
        <div className="panel" style={{ marginTop: 18 }}>
          <div className="row" style={{ cursor: 'default' }}>
            <span className="grow">
              <span className="row-title">Run your first check</span>
              <span className="row-sub">Pick a surface. Results gather here and the workbench starts telling you what to do next.</span>
            </span>
          </div>
          {LAUNCH.map((l) => (
            <button key={l.page} className="row launch" onClick={() => setPage(l.page)}>
              <span className="glyph" style={{ ['--g' as string]: l.g }}>{l.icon}</span>
              <span className="grow">
                <span className="row-title" style={{ display: 'block' }}>{l.title}</span>
                <span className="row-sub">{l.text}</span>
              </span>
              <ChevronRight size={16} style={{ color: 'var(--ink-3)' }} />
            </button>
          ))}
          <button className="row" onClick={() => setPage('new')}>
            <span className="grow"><span className="row-title" style={{ display: 'block' }}>All check types</span><span className="row-sub">Mobile, recon, AD, cloud, servers, controlled proofs and this Mac.</span></span>
            <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
          </button>
        </div>
      ) : (
        <>
          <section className="panel" aria-label="Next actions" style={{ padding: 12, margin: '16px 0', display: 'grid', gap: 2 }}>
            {open.length > 0 && notice(`Review ${open.length} open finding${open.length === 1 ? '' : 's'}`, `${confirmed} confirmed, ${unverified} not checked yet. Start with the evidence.`, 'findings', 1)}
            {cover.missing.length > 0 && notice('Check the untested surface', `Not tested yet: ${cover.missing.map((m) => m.name).join(', ')}.`, 'coverage', 1)}
            {liveCases.length > 0 && notice(`${liveCases.length} active case${liveCases.length === 1 ? '' : 's'}`, `${liveCases[0].client} · ${liveCases[0].caps.requests - liveCases[0].used.requests} of ${liveCases[0].caps.requests} requests left, until ${liveCases[0].endsAt.slice(0, 10)}.`, 'cases')}
            {running.length > 0 && notice(`${running.length} check${running.length === 1 ? '' : 's'} running`, running[0].steps.find((s) => s.status === 'running')?.label ?? 'Starting', 'sessions')}
            {open.length === 0 && cover.missing.length === 0 && liveCases.length === 0 && running.length === 0 && notice('No open work on the workbench', 'Start another check, or review your coverage.', 'coverage')}
          </section>

          <section className="hero glass" style={{ gridTemplateColumns: 'minmax(180px, 230px) 1fr' }}>
            <div style={{ display: 'grid', gap: 10, justifyItems: 'center' }}>
              <ThreatCore counts={totals} size={220} running={running.length > 0} hasData={has} score={score} />
              <button className="btn btn-sm" disabled={busy.has('retest') || running.length > 0} title="Runs the newest test of each target again" onClick={async () => { const r = await act('retest', () => api.invoke('sessions:rerun-latest')); if (r) notify({ kind: 'info', text: `${r.length} ${r.length === 1 ? 'check' : 'checks'} started again.` }) }}>
                <RefreshCw size={13} /> {running.length ? 'Checking…' : busy.has('retest') ? 'Starting…' : 'Test everything again'}
              </button>
            </div>
            <div style={{ display: 'grid', gap: 14 }}>
              <div>
                <h2>{open.length ? `${confirmed} confirmed and ${unverified} not checked yet` : 'Nothing open in the latest checks'}</h2>
                <p className="page-desc" style={{ marginTop: 0 }}>
                  Evidence first: “confirmed” means the problem itself was seen. “Not checked yet” is a lead, not a verdict. {has ? `This covers ${latest.length} latest ${latest.length === 1 ? 'check' : 'checks'}.` : ''}
                </p>
              </div>
              <Spectrum counts={totals} />
              <p className="coverage">
                {cover.basedOn}{' '}
                {cover.missing.length > 0 ? <button className="link" onClick={() => setPage('coverage')}>See what has not been tested</button> : <button className="link" onClick={() => setPage('coverage')}>Open Coverage</button>}
              </p>
            </div>
          </section>

          <div className="two" style={{ marginTop: 6 }}>
            <div>
              <h2 className="section-title">What to look at first</h2>
              <div className="panel inner-well">
                {top.length === 0 ? (
                  <div className="row"><ShieldCheck size={17} style={{ color: 'var(--ok)' }} /><span className="hint">No open findings in the latest checks.</span></div>
                ) : top.map((r) => (
                  <button key={`${r.sessionId}:${r.finding.id}`} className="row fix-row" onClick={() => { openFindingInSession(r.finding.id); showSession(r.sessionId) }}>
                    <Sev s={r.finding.severity} />
                    <span style={{ minWidth: 0 }}>
                      <span className="row-title" style={{ display: 'block' }}>{r.finding.title}</span>
                      <span className="row-sub">{r.assetName} · {r.verification} · {r.finding.tool}</span>
                    </span>
                    <ChevronRight size={16} style={{ color: 'var(--ink-3)' }} />
                  </button>
                ))}
                {top.length > 0 && <button className="link" style={{ margin: '8px 12px' }} onClick={() => setPage('findings')}>Open all findings <ChevronRight size={13} /></button>}
              </div>
            </div>
            <div>
              <h2 className="section-title">Recent runs</h2>
              <div className="panel">
                {sessions.slice(0, 6).map((s) => (
                  <button key={s.id} className="row" onClick={() => showSession(s.id)}>
                    <KindIcon kind={s.kind} size={15} />
                    <span className="grow">
                      <span className="row-title" style={{ display: 'block' }}>{s.title}</span>
                      <span className="row-sub">{s.status === 'running' ? s.steps.find((x) => x.status === 'running')?.label ?? 'Starting' : `${kindName(s.kind)}, ${ago(s.createdAt)}`}</span>
                    </span>
                    {s.status === 'running' ? <span className="dot" data-s="busy" /> : s.status === 'done' ? <Counts counts={s.counts} /> : <span className="hint">{s.status}</span>}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {trend.length > 0 && (
            <>
              <h2 className="section-title">Getting safer?</h2>
              <div className="trend-grid">
                {trend.map((t) => {
                  const now = t.points[t.points.length - 1].score
                  return (
                    <div key={t.key} className="panel trend">
                      <div><span className="row-title" style={{ display: 'block' }}>{t.title}</span><span className="row-sub">{now} out of 100, {t.points.length} checks</span></div>
                      <svg viewBox="0 0 120 36" width="120" height="36" aria-hidden><path d={sparkPath(t.points.map((p) => p.score), 120, 34)} fill="none" stroke={t.change < 0 ? 'var(--sev-high)' : 'var(--ok)'} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" transform="translate(0 1)" /></svg>
                      <span className="trend-change" data-dir={t.change > 0 ? 'up' : t.change < 0 ? 'down' : 'same'}>{t.change > 0 ? <TrendingUp size={14} /> : t.change < 0 ? <TrendingDown size={14} /> : null}{t.change > 0 ? `Up ${t.change}` : t.change < 0 ? `Down ${-t.change}` : 'No change'}</span>
                    </div>
                  )
                })}
              </div>
            </>
          )}
        </>
      )}
      <Watch />
    </>
  )
}
