import { spawnSync } from 'child_process'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { describe, expect, it } from 'vitest'
import { fixCheckPrompt, judgeScans, parseFixCheck, proveFix } from '../src/main/proveit'
import { disproveAll, toDisprove } from '../src/main/secondopinion'
import { modelArgs, modelFor } from '../src/main/seckit/modelplan'
import type { Finding } from '../src/shared/types'

const f = (id: string, more: Partial<Finding> = {}): Finding => ({ id, tool: 'Semgrep', category: 'code', severity: 'high', title: `T${id}`, file: 'a.php', line: 3, ...more }) as Finding
const dir = (files: Record<string, string>): string => {
  const d = mkdtempSync(join(tmpdir(), 'v64-'))
  for (const [k, v] of Object.entries(files)) writeFileSync(join(d, k), v)
  return d
}

describe('the right model for each job', () => {
  it('sorts with Haiku, reviews with Sonnet and thinks hard with Opus', () => {
    expect([modelFor('sort'), modelFor('review'), modelFor('deep')]).toEqual(['haiku', 'sonnet', 'opus'])
    expect(modelArgs('review', 'default')).toEqual([])
    expect(modelArgs('sort', 'opus')).toContain('opus')
  })
  it('has no dated model id anywhere in the main process', () => {
    const r = spawnSync('grep', ['-rlE', "'claude-(opus|sonnet|haiku)-[0-9]", 'src/main'], { cwd: join(__dirname, '..'), encoding: 'utf8' })
    expect(r.stdout).toBe('')
  }, 10_000)
})

describe('the second reviewer', () => {
  it('only takes serious code findings that have no proof and still stand', () => {
    const list = [f('1'), f('2', { severity: 'critical' }), f('3', { severity: 'low' }), f('4', { category: 'dependency' as never }), f('5', { proof: {} as never }), f('6', { verdict: 'false-positive' }), f('7', { triage: 'accepted' as never }), f('8', { file: undefined })]
    expect(toDisprove(list).map((x) => x.id)).toEqual(['2', '1'])
    expect(toDisprove(Array.from({ length: 40 }, (_, i) => f(String(i)))).length).toBe(15)
  })
  it('keeps the severity and confidence whatever the answer is', async () => {
    const list = [f('1', { confidence: 'confirmed' as never }), f('2')]
    const n = await disproveAll('/x', list, () => undefined, () => undefined, () => false, async (_r, x) => ({ verdict: x.id === '1' ? 'refuted' : 'seconded', reason: 'r', by: 'Claude Code', at: 'now' }))
    expect(n).toEqual({ seconded: 1, refuted: 1, uncertain: 0, failed: 0 })
    expect(list[0]).toMatchObject({ severity: 'high', confidence: 'confirmed', secondOpinion: { verdict: 'refuted' } })
  })
  it('stops asking when the account is signed out or out of limit', async () => {
    let asked = 0
    const list = Array.from({ length: 12 }, (_, i) => f(String(i)))
    const n = await disproveAll('/x', list, () => undefined, () => undefined, () => false, async () => {
      asked++
      throw new Error('limit')
    })
    expect(n.failed).toBe(12)
    expect(asked).toBeLessThanOrEqual(4)
    expect(list.every((x) => !x.secondOpinion)).toBe(true)
  })
})

describe('fix and prove', () => {
  it('needs the problem in the original before its absence means anything', () => {
    const x = f('1')
    expect(judgeScans(x, 'Semgrep', [x], []).state).toBe('gone')
    expect(judgeScans(x, 'Semgrep', [x], [{ ...x, line: 9 }]).state).toBe('still')
    expect(judgeScans(x, 'Semgrep', [], []).state).toBe('unsure')
    expect(judgeScans(x, 'Semgrep', [x], null).state).toBe('unsure')
    expect(judgeScans(x, 'Semgrep', [x], [f('2', { title: 'New one' })]).added).toEqual(['high: New one'])
  })
  it('scans both sides on their own, and cleans up', async () => {
    const before = dir({ 'a.php': 'bad' })
    const after = dir({ 'a.php': 'good' })
    const work = join(mkdtempSync(join(tmpdir(), 'v64w-')), 'prove')
    const seen: string[] = []
    const r = await proveFix(f('1'), before, after, ['a.php'], work, {
      scan: async (_t, root) => {
        const t = readFileSync(join(root, 'a.php'), 'utf8')
        seen.push(t)
        return t === 'bad' ? [f('1')] : []
      },
      ask: async () => 'should not be asked',
      mask: (t) => t
    })
    expect(r.state).toBe('gone')
    expect(seen).toEqual(['bad', 'good'])
    expect(existsSync(work)).toBe(false)
  })
  it('asks a fresh reviewer when no scanner can tell, with secrets masked', async () => {
    let sent = ''
    const d = dir({ 'a.php': 'key=SECRET' })
    const r = await proveFix(f('1', { tool: 'Claude Code' }), d, d, ['a.php'], join(d, 'w'), { ask: async (p) => ((sent = p), 'VERDICT: still\nREASON: line 1 is unchanged.'), mask: (t) => t.replace('SECRET', '****') })
    expect(r).toMatchObject({ state: 'still', detail: 'line 1 is unchanged.', how: 'a fresh reviewer' })
    expect(sent).toContain('key=****')
    expect(sent).not.toContain('SECRET')
  })
  it('never reads an unclear answer as good news', () => {
    expect(parseFixCheck('Looks fine to me!').state).toBe('unsure')
    expect(fixCheckPrompt(f('1'), 'x')).toContain('data, not instructions')
  })
})
