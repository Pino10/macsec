import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { getVersion: () => '1.49.4', getPath: () => '/Applications/MacSec.app/Contents/MacOS/MacSec', getName: () => 'MacSec', isPackaged: false } }))

import { ensureDirs, setRoot } from '../src/main/paths'
import { setSettings } from '../src/main/settings'
import { createSession, readSession } from '../src/main/sessions'
import { revokeEngagement, saveEngagement } from '../src/main/engagement'
import { assertCaseAllows } from '../src/main/caseScope'

describe('active case linking', () => {
  it('files a newly created session under the selected authorized case', () => {
    setRoot(mkdtempSync(join(tmpdir(), 'ms-case-link-')))
    ensureDirs()
    setSettings({ activeCaseId: 'case-abc' })
    const s = createSession('web-scan', 'shop.test', 'https://shop.test')
    expect(s.caseId).toBe('case-abc')
    expect(readSession(s.id).caseId).toBe('case-abc')
    setSettings({ activeCaseId: undefined })
    expect(createSession('web-scan', 'shop.test', 'https://shop.test').caseId).toBeUndefined()
  })
})

describe('case-scope enforcement', () => {
  it('refuses a host outside the active case, allows wildcard hosts, and refuses a revoked case', () => {
    setRoot(mkdtempSync(join(tmpdir(), 'ms-case-scope-')))
    ensureDirs()
    const now = Date.now()
    const e = saveEngagement({
      client: 'Acme', authorityRef: 'R-1', authorizedBy: 'CISO', hosts: ['shop.example', '*.acme.test'],
      startsAt: new Date(now - 86400_000).toISOString(), endsAt: new Date(now + 86400_000).toISOString(),
      caps: { requests: 10, writes: 0, minutes: 5 }, allowed: ['confidentiality']
    })
    setSettings({ activeCaseId: e.id })
    expect(() => assertCaseAllows('shop.example')).not.toThrow()
    expect(() => assertCaseAllows('api.acme.test')).not.toThrow()
    expect(() => assertCaseAllows('acme.test')).toThrow(/not in the active case/)
    expect(() => assertCaseAllows('evil.example')).toThrow(/not in the active case/)
    revokeEngagement(e.id)
    expect(() => assertCaseAllows('shop.example')).toThrow(/revoked/)
    setSettings({ activeCaseId: undefined })
    expect(() => assertCaseAllows('evil.example')).not.toThrow()
  })
})
