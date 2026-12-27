import { describe, expect, it } from 'vitest'
import { buildFindingInbox } from '../src/main/inbox'
import { assetKey } from '../src/shared/asset-key'
import type { Finding, SessionInfo } from '../src/shared/types'

const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const s = (over: Partial<SessionInfo> & Pick<SessionInfo, 'id' | 'kind' | 'target' | 'createdAt'>): SessionInfo => ({
  id: over.id, kind: over.kind, target: over.target, title: over.title ?? over.target, createdAt: over.createdAt,
  status: over.status ?? 'done', counts: SEV as never, steps: [], ...over
})
const f = (id: string, severity: Finding['severity'], title: string, over: Partial<Finding> = {}): Finding => ({ id, tool: 'Semgrep', category: 'code', severity, title, ...over })

describe('the cross-target Findings inbox', () => {
  it('uses the latest finished run per target, not old findings or its child runs', () => {
    const old = s({ id: 'old', kind: 'code-review', target: '/www/app', createdAt: '2026-12-01T00:00:00.000Z', title: 'App', children: [] })
    const newest = s({ id: 'new', kind: 'code-review', target: '/www/app', createdAt: '2026-12-02T00:00:00.000Z', title: 'App', children: ['child'], caseId: 'case-1', counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 } })
    const child = s({ id: 'child', kind: 'web-scan', target: 'https://app.test', createdAt: '2026-12-02T00:00:00.000Z', children: [] })
    const rows = buildFindingInbox([newest, child, old], (id) =>
      id === 'new' ? [f('f-new', 'high', 'A new high', { confidence: 'confirmed', proof: {} as never })] : id === 'old' ? [f('f-old', 'critical', 'An old critical')] : [f('f-child', 'low', 'A child finding')]
    )
    expect(rows.map((r) => r.finding.id)).toEqual(['f-new'])
    expect(rows[0].sessionId).toBe('new')
    expect(rows[0].caseId).toBe('case-1')
  })

  it('carries the verification vocabulary and sorts serious states first', () => {
    const a = s({ id: 'web', kind: 'web-scan', target: 'https://shop.test', createdAt: '2026-12-02T00:00:00.000Z', title: 'shop.test' })
    const rows = buildFindingInbox([a], () => [
      f('lead', 'critical', 'Unchecked lead'),
      f('backed', 'low', 'Reviewed low', { verdict: 'confirmed', confidence: 'confirmed' }),
      f('ruled', 'high', 'Not a problem', { verdict: 'false-positive' }),
      f('seen', 'high', 'Seen for real', { confidence: 'confirmed', proof: { request: 'GET /x', reproduce: '...', status: 200, bytes: 1, sha256: 'x', at: 'now', shows: ['x'] } }),
      f('possible', 'medium', 'Possible', { confidence: 'possible', verdict: 'unreviewed' })
    ])
    expect(rows.map((r) => r.finding.id)).toEqual(['lead', 'seen', 'ruled', 'possible', 'backed'])
    expect(Object.fromEntries(rows.map((r) => [r.finding.id, r.verification]))).toEqual({
      lead: 'unverified', seen: 'confirmed', ruled: 'ruled-out', possible: 'unverified', backed: 'confirmed'
    })
    expect(rows.find((r) => r.finding.id === 'seen')?.assetName).toBe('shop.test')
  })
})

describe('shared asset identity', () => {
  it('groups web, API and recon of the same host as one asset', () => {
    const a = assetKey({ kind: 'web-scan', target: 'https://Shop.Example/app', title: 'shop' })
    const b = assetKey({ kind: 'api-scan', target: 'https://shop.example/api', title: 'api' })
    const c = assetKey({ kind: 'recon', target: 'shop.example', title: 'recon' })
    expect(a.key).toBe('host:shop.example')
    expect(b.key).toBe('host:shop.example')
    expect(c.key).toBe('host:shop.example')
    expect(a.kind).toBe('site')
    expect(b.kind).toBe('api')
  })
})
