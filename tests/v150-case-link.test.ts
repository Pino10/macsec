import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'

vi.mock('electron', () => ({ app: { getVersion: () => '1.49.4', getPath: () => '/Applications/MacSec.app/Contents/MacOS/MacSec', getName: () => 'MacSec', isPackaged: false } }))

import { ensureDirs, setRoot } from '../src/main/paths'
import { setSettings } from '../src/main/settings'
import { createSession, readSession } from '../src/main/sessions'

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
