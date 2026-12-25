import type { SessionInfo } from './types'

/**
 * The newest finished test of each target, which is what the Overview counts. A full audit runs a
 * code review and a web scan as sessions of their own and copies their findings into itself, so
 * those child sessions are left out here: otherwise every finding of an audit counted twice.
 * A review whose AI step failed holds raw scanner alarms only, so an earlier complete one is kept.
 * `sessions` is newest first, as listSessions gives it.
 */
export function latestPerTarget<T extends Pick<SessionInfo, 'id' | 'kind' | 'target' | 'status' | 'children'> & { steps?: SessionInfo['steps'] }>(sessions: T[], o: { finished?: boolean } = {}): T[] {
  const children = new Set(sessions.flatMap((s) => s.children ?? []))
  const at = new Map<string, number>()
  const out: T[] = []
  const incomplete = (s: T): boolean => !!s.steps?.some((x) => x.id === 'ai' && x.status === 'failed')
  for (const s of sessions) {
    if (children.has(s.id)) continue
    if (o.finished !== false ? s.status !== 'done' : s.status === 'running') continue
    const key = `${s.kind}|${s.target}`
    const i = at.get(key)
    if (i === undefined) {
      at.set(key, out.length)
      out.push(s)
    } else if (o.finished !== false && incomplete(out[i]) && !incomplete(s)) out[i] = s
  }
  return out
}
