import { useEffect, useState } from 'react'
import { CalendarDays, ChevronRight, Plus, ShieldCheck } from 'lucide-react'
import type { Engagement, ImpactClass } from '@shared/impact'
import { useApp } from '../store'
import { Empty, PageHead, ago } from '../ui'
import { EngagementForm } from './Impact'

const CLASS_NAME: Record<ImpactClass, string> = { confidentiality: 'Confidentiality', integrity: 'Integrity', availability: 'Availability' }
const PROFILE: Record<string, string> = { pentest: 'Pentest', bounty: 'Bug bounty', 'red-team': 'Red team', internal: 'Internal audit', lab: 'Lab' }

function stateOf(e: Engagement): 'active' | 'expired' | 'revoked' {
  if (e.revokedAt) return 'revoked'
  return new Date(e.endsAt).getTime() > Date.now() ? 'active' : 'expired'
}

/** The authorized scope: which targets, for whom, until when and how much. */
export default function Cases(): React.JSX.Element {
  const { setPage } = useApp()
  const [cases, setCases] = useState<Engagement[] | null>(null)
  const [adding, setAdding] = useState(false)

  useEffect(() => {
    void window.macsec.invoke('impact:engagements').then((l) => {
      setCases(l)
      if (l.length === 0) setAdding(true)
    }).catch(() => setCases([]))
  }, [])

  return (
    <>
      <PageHead title="Cases" desc="Authorized scopes: each case carries the authority, hosts, time window, request budget and allowed impact. Add a case before using Controlled proofs.">
        <button className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={14} /> New case</button>
      </PageHead>

      {adding && (
        <div style={{ marginBottom: 18 }}>
          <EngagementForm onSaved={(e) => { setCases((l) => [e, ...(l ?? [])]); setAdding(false) }} />
        </div>
      )}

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
                    <div className="row-sub">
                      {e.authorityRef} · {e.authorizedBy} · until {e.endsAt.slice(0, 10)}
                      {e.allowPrivate ? ' · private targets allowed' : ''}
                    </div>
                    <div className="hint" style={{ marginTop: 6 }}>
                      <b>Scope:</b> {e.hosts.join(', ') || 'no hosts'}{e.programme?.exclusions?.length ? ` · Excluded: ${e.programme.exclusions.join(', ')}` : ''}
                    </div>
                    <div className="hint" style={{ marginTop: 3 }}>
                      <b>Allowed:</b> {e.allowed.map((c) => CLASS_NAME[c]).join(', ') || 'nothing'}
                    </div>
                  </div>
                  <button className="btn btn-sm" onClick={() => setPage('impact')}>Open proof tools <ChevronRight size={13} /></button>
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
