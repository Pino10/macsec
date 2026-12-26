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

describe('a review that stops without a report', () => {
  const REPORT = '## Executive summary\\nFine.\\n```json\\n{"findings":[{"severity":"high","title":"Open door","file":"a.php","line":1}],"verdicts":[]}\\n```\\n'
  const run = async (body: string): Promise<{ res?: { findings: unknown[] }; err?: string; calls: string[] }> => {
    const d = mkdtempSync(join(tmpdir(), 'v66c-'))
    writeFileSync(join(d, 'claude'), `#!/bin/bash\n[ "$1" = --version ] && exit 0\necho "$*" | tr '\\n' ' ' >> ${d}/calls; echo >> ${d}/calls\n${body}\n`)
    chmodSync(join(d, 'claude'), 0o755)
    vi.resetModules()
    vi.doMock('../src/main/agents', async (o) => ({ ...(await o<object>()), findCli: () => join(d, 'claude'), agentEnv: () => process.env }))
    const { reviewWithClaude } = await import('../src/main/aireview')
    let res, err
    try {
      res = await reviewWithClaude(d, 'PROMPT', 'quick', () => undefined, () => undefined, { id: 'sess-1', name: 'n' }, undefined, [])
    } catch (e) {
      err = (e as Error).message
    }
    return { res, err, calls: readFileSync(join(d, 'calls'), 'utf8').trim().split('\n') }
  }
  it('asks the same conversation to finish, read-only, once', async () => {
    const r = await run(`case "$*" in *--resume*) printf '${REPORT}';; esac`)
    expect(r.err).toBeUndefined()
    expect(r.res!.findings).toHaveLength(1)
    expect(r.calls).toHaveLength(2)
    expect(r.calls[1]).toContain('--resume sess-1')
    expect(r.calls[1]).toContain('--permission-mode plan --strict-mcp-config')
    expect(r.calls[1]).toContain('--restricted')
    expect(r.calls[1]).toContain('--allowedTools Read,Grep,Glob,Skill')
    expect(r.calls[1]).not.toContain('--session-id')
  })
  it('does not ask again after a full report, when out of limit, signed out or stopped', async () => {
    expect((await run(`printf '${REPORT}'`)).calls).toHaveLength(1)
    const limit = await run('echo "You have hit your usage limit, resets 5pm"; exit 1')
    expect(limit.calls).toHaveLength(1)
    expect(limit.err).toMatch(/limit is used up.*resets 5pm/)
    const out = await run('echo "Please run /login" ; exit 1')
    expect(out.calls).toHaveLength(1)
    expect(out.err).toMatch(/not signed in/)
    const killed = await run('kill -TERM $$')
    expect(killed.calls).toHaveLength(1)
    expect(killed.err).toMatch(/was stopped/)
  })
  it('says so when the second try is silent too', async () => {
    const r = await run('true')
    expect(r.calls).toHaveLength(2)
    expect(r.err).toMatch(/twice/)
  })
})

describe('the fifteen second opinions', () => {
  it('skip old copies of the same line, not different lines', async () => {
    const { toDisprove } = await import('../src/main/secondopinion')
    const f = (id: string, file: string, line: string, title = 'XSS'): never => ({ id, tool: 'Bearer', category: 'code', severity: 'high', title, file, line: 2, context: { start: 1, at: 2, lines: ['a', line, 'b'] } }) as never
    const ids = toDisprove([f('1', 'site.js', 'x.innerHTML = a'), f('2', 'versions/v1/site.js', '  x.innerHTML = a'), f('3', 'versions/v2/site.js', 'x.innerHTML = b'), f('4', 'other.js', 'x.innerHTML = a')]).map((x) => x.id)
    expect(ids).toEqual(['1', '3', '4'])
  })
})

describe('the safety net', () => {
  it('reopens only at the start, only once in ten minutes, only as a real app', async () => {
    const { mayReopen } = await import('../src/main/updater')
    const ok = { sinceStartMs: 1000, reason: 'killed', bundle: '/Applications/MacSec.app', last: 0, now: 1e12 }
    expect(mayReopen(ok)).toBe(true)
    expect(mayReopen({ ...ok, last: 1e12 - 60_000 })).toBe(false)
    expect(mayReopen({ ...ok, sinceStartMs: 60_000 })).toBe(false)
    expect(mayReopen({ ...ok, reason: 'clean-exit' })).toBe(false)
    expect(mayReopen({ ...ok, bundle: '/x/node_modules/electron/dist' })).toBe(false)
  })
})

describe('the Overview', () => {
  it('keeps the last review the AI finished', async () => {
    const { latestPerTarget } = await import('../src/shared/latest')
    const s = (id: string, ai: string): never => ({ id, kind: 'code-review', target: '/p', status: 'done', steps: [{ id: 'ai', label: '', status: ai }] }) as never
    const ids = (l: never[]): string[] => latestPerTarget(l).map((x: { id: string }) => x.id)
    expect(ids([s('new', 'failed'), s('old', 'done'), s('older', 'done')])).toEqual(['old'])
    expect(ids([s('new', 'done'), s('old', 'failed')])).toEqual(['new'])
    expect(ids([s('new', 'failed'), s('old', 'failed')])).toEqual(['new'])
  })
})
