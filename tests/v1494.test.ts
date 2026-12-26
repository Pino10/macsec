import { readdirSync, readFileSync, statSync } from 'fs'
import { join } from 'path'
import { describe, expect, it } from 'vitest'
import { restrictedArgs, reviewerRun } from '../src/main/seckit/reviewers'
import { deepClaudeArgs } from '../src/main/seckit/deepaudit'

describe('a reviewed project never loads its own Claude settings', () => {
  it('uses restricted mode and lets skills read their own folder', () => {
    expect(restrictedArgs(['--plugin-dir', '/p/one'])).toEqual(['--restricted', '--add-dir', '/p/one'])
    expect(reviewerRun('claude', '/bin/claude', 'Review').args).toContain('--restricted')
    const deep = deepClaudeArgs({ prompt: 'x', outDir: '/o', root: '/r', plugins: ['/p'], session: { id: 'i', name: 'n' } })
    expect(deep.args).toContain('--restricted')
    expect(deep.args).toContain('--strict-mcp-config')
  })

  it('every place that starts Claude with a permission mode or tools says so', () => {
    const bad: string[] = []
    const walk = (d: string): void => {
      for (const n of readdirSync(d)) {
        const p = join(d, n)
        if (statSync(p).isDirectory()) walk(p)
        else if (n.endsWith('.ts'))
          for (const line of readFileSync(p, 'utf8').split('\n'))
            if (/'--permission-mode', '(plan|acceptEdits)'/.test(line) && /'-p'/.test(line) && !/gemini|approval-mode/.test(line) && !/restricted/i.test(line)) bad.push(p)
      }
    }
    walk(join(__dirname, '..', 'src', 'main'))
    expect(bad).toEqual([])
  })
})
