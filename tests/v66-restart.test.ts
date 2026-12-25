import { spawn } from 'child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { describe, expect, it, vi } from 'vitest'
vi.mock('electron', () => ({ app: { getPath: () => '/tmp', getVersion: () => '0' }, safeStorage: {} }))
import { REOPEN } from '../src/main/updater'

describe('restarting after an update', () => {
  it('waits for the old app to close, then opens the new one, with the path kept as data', async () => {
    const d = mkdtempSync(join(tmpdir(), 'v66-'))
    const open = join(d, 'open')
    const app = join(d, 'My $(touch hacked) App.app')
    const old = spawn('sleep', ['1'], { stdio: 'ignore' })
    writeFileSync(open, `#!/bin/sh\nif kill -0 ${old.pid} 2>/dev/null; then printf early > ${d}/out; else printf %s "$1" > ${d}/out; fi\n`)
    chmodSync(open, 0o755)
    await new Promise((ok) => spawn('/bin/sh', ['-c', REOPEN.replace('/usr/bin/open', open), 'x', String(old.pid), app], { cwd: d }).on('close', ok))
    expect(readFileSync(join(d, 'out'), 'utf8')).toBe(app)
    expect(existsSync(join(d, 'hacked'))).toBe(false)
  })
  it('no longer starts from the replaced app', () => {
    expect(readFileSync('src/main/updater.ts', 'utf8')).not.toContain('app.relaunch()')
  })
})
