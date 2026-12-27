import { useMemo } from 'react'
import { ArrowRight, ChevronRight, CircleDashed, Layers3 } from 'lucide-react'
import type { SessionInfo, SessionKind } from '@shared/types'
import { assetKey } from '@shared/asset-key'
import { latestPerTarget } from '@shared/latest'
import { useApp } from '../store'
import { Empty, PageHead, ago, kindName } from '../ui'
import type { Page } from '../store'
import ResultsTabs from '../components/ResultsTabs'

type Surface = { id: string; label: string; kinds: SessionKind[]; page: Page; note: string }
const SURFACES: Surface[] = [
  { id: 'code', label: 'Code', kinds: ['code-review'], page: 'review', note: 'Scanners and AI reading the project.' },
  { id: 'web', label: 'Web', kinds: ['web-scan'], page: 'web', note: 'Headers, pages, TLS, exposed files.' },
  { id: 'api', label: 'API', kinds: ['api-scan'], page: 'api', note: 'OpenAPI, Postman, HAR, live endpoints.' },
  { id: 'mobile', label: 'Mobile', kinds: ['mobile-scan'], page: 'mobile', note: 'Source or APK/IPA: manifest, secrets, hardening.' },
  { id: 'recon', label: 'Domain', kinds: ['recon'], page: 'recon', note: 'Hosts, DNS, JS, archives and exposed paths.' },
  { id: 'ad', label: 'AD', kinds: ['ad-audit'], page: 'ad', note: 'BloodHound / Active Directory paths.' },
  { id: 'audit', label: 'Audits', kinds: ['audit'], page: 'audit', note: 'Cloud, servers, full audit and changes.' }
]

/** Coverage is a map of checks, not a pass mark. A missing cell means no finished check of that kind. */
export default function Coverage(): React.JSX.Element {
  const { sessions, showSession, setPage } = useApp()
  const latest = useMemo(() => latestPerTarget(sessions).filter((s) => s.status === 'done'), [sessions])
  const board = useMemo(() => {
    const map = new Map<string, { key: string; name: string; kind: string; cells: Partial<Record<string, SessionInfo>> }>()
    for (const s of latest) {
      const a = assetKey(s)
      const row = map.get(a.key) ?? map.set(a.key, { key: a.key, name: a.name, kind: a.kind, cells: {} }).get(a.key)!
      for (const surface of SURFACES) {
        if (!surface.kinds.includes(s.kind)) continue
        const before = row.cells[surface.id]
        if (!before || before.createdAt < s.createdAt) row.cells[surface.id] = s
      }
    }
    return [...map.values()].sort((a, b) => a.name.localeCompare(b.name))
  }, [latest])

  const total = Object.fromEntries(SURFACES.map((surface) => [surface.id, board.filter((row) => row.cells[surface.id]).length]))
  return (
    <>
      <PageHead title="Coverage" desc="What has actually been checked, and what has not. A blank cell is not a pass mark: it means no finished check of that kind exists for this asset. Coverage is built from the newest finished check of each target.">
        <button className="btn btn-primary" onClick={() => setPage('new')}>Start a test <ArrowRight size={14} /></button>
      </PageHead>
      <ResultsTabs current="coverage" />

      {board.length === 0 ? (
        <Empty title="No coverage yet">Run a code review, web scan, API check or another check. It will appear here as the first row.</Empty>
      ) : (
        <>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
            {SURFACES.map((surface) => (
              <button key={surface.id} className="chip" onClick={() => setPage(surface.page)} title={`Open ${surface.label}`}>
                <Layers3 size={13} /> {surface.label} <i>{total[surface.id as keyof typeof total] ?? 0}/{board.length}</i>
              </button>
            ))}
          </div>
          <div className="panel" style={{ overflowX: 'auto', padding: 0 }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr style={{ textAlign: 'left' }}>
                  <th style={{ padding: '12px 14px', position: 'sticky', left: 0, background: 'var(--glass-2)' }}>Asset</th>
                  {SURFACES.map((surface) => <th key={surface.id} style={{ padding: '12px 10px', whiteSpace: 'nowrap' }} title={surface.note}>{surface.label}</th>)}
                </tr>
              </thead>
              <tbody>
                {board.map((row) => (
                  <tr key={row.key} style={{ borderTop: '1px solid var(--line)' }}>
                    <td style={{ padding: '12px 14px', minWidth: 190 }}>
                      <strong>{row.name}</strong>
                      <div className="hint">{row.kind}</div>
                    </td>
                    {SURFACES.map((surface) => {
                      const s = row.cells[surface.id]
                      return (
                        <td key={surface.id} style={{ padding: '10px 10px', whiteSpace: 'nowrap' }}>
                          {s ? (
                            <button className="link" onClick={() => showSession(s.id)} title={`${kindName(s.kind)} · ${s.createdAt}`}>
                              <CheckMark /> {ago(s.createdAt)} <ChevronRight size={12} />
                            </button>
                          ) : (
                            <button type="button" className="link" title={`Start a ${surface.label} check`} onClick={() => setPage(surface.page)} style={{ color: 'var(--ink-3)' }}>
                              <CircleDashed size={14} /> not tested
                            </button>
                          )}
                        </td>
                      )
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="hint" style={{ marginTop: 10 }}>
            A cell says a check of that surface has finished; it does not say every route, app feature or account was covered. Open the linked run for its scope and its limits.
          </p>
        </>
      )}
    </>
  )
}

function CheckMark(): React.JSX.Element {
  return <span aria-hidden="true" style={{ color: 'var(--ok)' }}>●</span>
}
