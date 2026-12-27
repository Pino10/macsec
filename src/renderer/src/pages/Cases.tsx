import { useEffect, useMemo, useState } from 'react'
import { ArrowLeft, CalendarDays, ChevronRight, Plus, ShieldCheck } from 'lucide-react'
import type { Engagement, ImpactClass, ImpactRun } from '@shared/impact'
import { latestPerTarget } from '@shared/latest'
import type { SessionInfo } from '@shared/types'
import { useApp } from '../store'
import { Counts, Empty, KindIcon, PageHead, ago, kindName } from '../ui'
import { EngagementForm } from './Impact'
import ResultsTabs from '../components/ResultsTabs'

const CLASS_NAME: Record<ImpactClass, string> = { confidentiality: 'Confidentiality', integrity: 'Integrity', availability: 'Availability' }
const PROFILE: Record<string, string> = { pentest: 'Pentest', bounty: 'Bug bounty', 'red-team': 'Red team', internal: 'Internal audit', lab: 'Lab' }

function stateOf(e: Engagement): 'active' | 'expired' | 'revoked' {
  if (e.revokedAt) return 'revoked'
  return new Date(e.endsAt).getTime() > Date.now() ? 'active' : 'expired'
}

function hostOf(target: string): string {
  try {
    return new URL(/^https?:\/\//i.test(target) ? target : `https://${target}`).hostname.toLowerCase()
  } catch {
    return ''
  }
}

/** A host is inside a scope when it is named, or is a subdomain of a leading wildcard. */
function hostInScope(hosts: string[], host: string): boolean {
  if (!host) return false
  return hosts.some((entry) => {
    const h = entry.trim().toLowerCase()
    if (h.startsWith('*.')) return host.endsWith(h.slice(1)) && host.length > h.length - 1
    return host === h
  })
}

function inScope(s: SessionInfo, e: Engagement): boolean {
  if (s.caseId === e.id) return true
  if (s.kind === 'code-review' || s.kind === 'mobile-scan') return false
  return hostInScope(e.hosts, hostOf(s.target))
}

function CaseDetail({ e, runs, onBack }: { e: Engagement; runs: ImpactRun[]; onBack: () => void }): React.JSX.Element {
  const { sessions, showSession, setPage } = useApp()
  const state = stateOf(e)
  const latest = useMemo(() => latestPerTarget(sessions).filter((s) => inScope(s, e)), [sessions, e])
  const proofs = runs.filter((r) => r.engagementId === e.id)
  const proven = proofs.filter((r) => r.proven.length > 0).length
  const left = Math.max(0, e.caps.requests - e.used.requests)
  const pct = e.caps.requests ? Math.min(100, Math.round((e.used.requests / e.caps.requests) * 100)) : 0

  return (
    <>
      <button className="link" onClick={onBack} style={{ marginTop: 10 }}><ArrowLeft size={14} /> All scopes</button>
      <PageHead title={e.client} desc={`${PROFILE[e.profile ?? 'pentest'] ?? 'Case'} · authority ${e.authorityRef} · given by ${e.authorizedBy}`}>
        <span className={`tag ${state === 'active' ? 'tag-ok' : ''}`}>{state === 'active' ? 'Active' : state === 'revoked' ? 'Revoked' : 'Expired'}</span>
        <button className="btn" onClick={() => setPage('impact')}>Open proof tools <ChevronRight size={13} /></button>
      </PageHead>

      <div style={{ display: 'grid', gap: 14, gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', marginBottom: 16 }}>
        <section className="panel" style={{ padding: 16 }}>
          <h2 className="section-title" style={{ marginTop: 0 }}>Scope</h2>
          <div className="hint"><b>Hosts:</b> {e.hosts.join(', ')}</div>
          {e.programme?.exclusions?.length ? <div className="hint"><b>Excluded:</b> {e.programme.exclusions.join(', ')}</div> : null}
          <div className="hint"><b>Window:</b> {e.startsAt.slice(0, 10)} → {e.endsAt.slice(0, 10)}</div>
          <div className="hint"><b>Allowed:</b> {e.allowed.map((c) => CLASS_NAME[c]).join(', ') || 'nothing'}</div>
          {e.allowPrivate ? <div className="hint">Private and local-network targets are allowed by this case.</div> : null}
          {e.programme?.url ? <div className="hint"><b>Programme:</b> <span className="mono">{e.programme.url}</span></div> : null}
          {e.notes ? <p className="hint">{e.notes}</p> : null}
        </section>
        <section className="panel" style={{ padding: 16 }}>
          <h2 className="section-title" style={{ marginTop: 0 }}>Budget</h2>
          <div className="hint"><CalendarDays size={12} /> Created {ago(e.createdAt)}</div>
          <div className="hint">{left} of {e.caps.requests} requests left</div>
          <div className="hint">{Math.max(0, e.caps.writes - e.used.writes)} of {e.caps.writes} writes left · {e.caps.minutes} minutes per run</div>
          <div className="bar" aria-label={`${pct}% of the request cap used`}><i style={{ width: `${pct}%` }} /></div>
          <p className="hint">A saved case sends nothing. It is the written scope a controlled proof is checked against.</p>
        </section>
      </div>

      <div className="two">
        <section>
          <h2 className="section-title">Checks in this scope</h2>
          <div className="panel">
            {latest.length === 0 ? <div className="row"><span className="hint">No finished website, API or domain check matches these hosts yet.</span></div> : latest.map((s) => (
              <button key={s.id} className="row" onClick={() => showSession(s.id)}>
                <KindIcon kind={s.kind} size={15} />
                <span className="grow"><span className="row-title" style={{ display: 'block' }}>{s.title}</span><span className="row-sub">{kindName(s.kind)} · {ago(s.createdAt)}</span></span>
                <Counts counts={s.counts} />
                <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
              </button>
            ))}
          </div>
        </section>
        <section>
          <h2 className="section-title">Proof history</h2>
          <div className="panel">
            {proofs.length === 0 ? <div className="row"><span className="hint">No controlled proof has run under this case yet.</span></div> : proofs.map((r) => (
              <div key={r.id} className="row" style={{ cursor: 'default' }}>
                <ShieldCheck size={15} style={{ color: r.proven.length ? 'var(--ok)' : 'var(--ink-3)' }} />
                <span className="grow"><span className="row-title" style={{ display: 'block' }}>{r.target}</span><span className="row-sub">{r.proven.length ? `Proved: ${r.proven.join(', ')}` : 'No impact proved'} · {ago(r.startedAt)}</span></span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </>
  )
}

/** The authorized scope: which targets, for whom, until when and how much. */
export default function Cases(): React.JSX.Element {
  const [cases, setCases] = useState<Engagement[] | null>(null)
  const [runs, setRuns] = useState<ImpactRun[]>([])
  const [adding, setAdding] = useState(false)
  const [openId, setOpenId] = useState<string | null>(null)

  useEffect(() => {
    void window.macsec.invoke('impact:engagements').then((l) => {
      setCases(l)
      if (l.length === 0) setAdding(true)
    }).catch(() => setCases([]))
    void window.macsec.invoke('impact:runs').then(setRuns).catch(() => setRuns([]))
  }, [])

  if (openId) {
    const e = (cases ?? []).find((x) => x.id === openId)
    if (e) return <CaseDetail e={e} runs={runs} onBack={() => setOpenId(null)} />
  }

  return (
    <>
      <PageHead title="Scopes" desc="Authorized scopes: each case carries the authority, hosts, time window, request budget and allowed impact. Add a case before using Controlled proofs.">
        <button className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={14} /> New scope</button>
      </PageHead>
      <ResultsTabs current="cases" />

      {adding && <div style={{ marginBottom: 18 }}><EngagementForm onSaved={(e) => { setCases((l) => [e, ...(l ?? [])]); setAdding(false); window.dispatchEvent(new Event('macsec:cases-changed')) }} /></div>}

      {cases === null ? (
        <Empty title="Loading cases…">Reading the authorized scopes on this Mac.</Empty>
      ) : cases.length === 0 && !adding ? (
        <Empty title="No cases yet">Create one and give it the hosts and limits your engagement allows.</Empty>
      ) : (
        <div style={{ display: 'grid', gap: 12 }}>
          {cases.map((e) => {
            const state = stateOf(e)
            const left = Math.max(0, e.caps.requests - e.used.requests)
            const pct = e.caps.requests ? Math.min(100, Math.round((e.used.requests / e.caps.requests) * 100)) : 0
            return (
              <section key={e.id} className="panel" style={{ padding: 16 }} aria-label={e.client}>
                <div style={{ display: 'flex', gap: 12, alignItems: 'flex-start', flexWrap: 'wrap' }}>
                  <ShieldCheck size={18} style={{ color: state === 'active' ? 'var(--ok)' : 'var(--ink-3)' }} />
                  <div style={{ flex: 1, minWidth: 230 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <strong style={{ fontSize: 15 }}>{e.client}</strong>
                      <span className={`tag ${state === 'active' ? 'tag-ok' : ''}`}>{state === 'active' ? 'Active' : state === 'revoked' ? 'Revoked' : 'Expired'}</span>
                      <span className="tag">{PROFILE[e.profile ?? 'pentest'] ?? 'Case'}</span>
                    </div>
                    <div className="row-sub">{e.authorityRef} · {e.authorizedBy} · until {e.endsAt.slice(0, 10)}{e.allowPrivate ? ' · private targets allowed' : ''}</div>
                    <div className="hint" style={{ marginTop: 6 }}><b>Scope:</b> {e.hosts.join(', ') || 'no hosts'}{e.programme?.exclusions?.length ? ` · Excluded: ${e.programme.exclusions.join(', ')}` : ''}</div>
                    <div className="hint" style={{ marginTop: 3 }}><b>Allowed:</b> {e.allowed.map((c) => CLASS_NAME[c]).join(', ') || 'nothing'}</div>
                  </div>
                  <button className="btn btn-sm" onClick={() => setOpenId(e.id)}>Open case <ChevronRight size={13} /></button>
                </div>
                <div style={{ marginTop: 12 }}>
                  <div style={{ display: 'flex', gap: 12, fontSize: 12, color: 'var(--ink-3)', marginBottom: 4 }}>
                    <span><CalendarDays size={12} /> {ago(e.createdAt)}</span>
                    <span>{left} of {e.caps.requests} requests left</span>
                    <span>{Math.max(0, e.caps.writes - e.used.writes)} of {e.caps.writes} writes left</span>
                    <span>{e.caps.minutes} minutes per run</span>
                  </div>
                  <div className="bar" aria-label={`${pct}% of the request cap used`}><i style={{ width: `${pct}%` }} /></div>
                </div>
              </section>
            )
          })}
        </div>
      )}
      <p className="hint" style={{ marginTop: 14 }}>A saved case sends nothing. It is the written scope every controlled proof is checked against. Its window and remaining budget are printed with each run.</p>
    </>
  )
}
