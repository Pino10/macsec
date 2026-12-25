import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { describe, expect, it } from 'vitest'
import { commandToSkill, packContents, SKILL_PACKS } from '../src/main/seckit/skillpacks'

const fixture = (n: string): string => readFileSync(join(__dirname, 'fixtures', 'packs', n), 'utf8')

describe('Cloudflare and Anthropic skill packs', () => {
  it('are on the list with their licences', () => {
    const cf = SKILL_PACKS.find((p) => p.id === 'cloudflare')!
    const an = SKILL_PACKS.find((p) => p.id === 'anthropic')!
    expect(cf.repo).toBe('cloudflare/security-audit-skill')
    expect(an.repo).toBe('anthropics/claude-code-security-review')
    expect([cf.license, an.license]).toEqual(['MIT', 'MIT'])
  })
  it('turns /security-review into a skill a read-only review can follow', () => {
    const md = fixture('security-review.md')
    const skill = commandToSkill(md, 'security-review', 'Anthropic, MIT')
    expect(skill.startsWith('---\nname: security-review\ndescription: Complete a security review')).toBe(true)
    expect(skill).not.toContain('!`')
    expect(skill).not.toContain('allowed-tools')
    expect(skill).toContain('the output of `git diff --merge-base origin/HEAD`')
    expect(skill).toContain('HIGH-CONFIDENCE')
  })
  it('finds what each layout provides', () => {
    const root = mkdtempSync(join(tmpdir(), 'packs-'))
    mkdirSync(join(root, 'cf', 'skills', 'security-audit'), { recursive: true })
    writeFileSync(join(root, 'cf', 'skills', 'security-audit', 'SKILL.md'), '---\nname: security-audit\n---\n')
    mkdirSync(join(root, 'an', '.claude', 'commands'), { recursive: true })
    writeFileSync(join(root, 'an', '.claude', 'commands', 'security-review.md'), fixture('security-review.md'))
    expect(packContents(SKILL_PACKS.find((p) => p.id === 'cloudflare')!, join(root, 'cf'))).toEqual(['security-audit'])
    expect(packContents(SKILL_PACKS.find((p) => p.id === 'anthropic')!, join(root, 'an'))).toEqual(['security-review'])
    expect(packContents(SKILL_PACKS.find((p) => p.id === 'anthropic')!, join(root, 'cf'))).toEqual([])
  })
})
