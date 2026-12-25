/**
 * The right Claude model for each job, shared by Laramac and MacSec (keep both copies of
 * src/main/seckit the same).
 *
 * Claude Code understands family names (haiku, sonnet, opus) and always runs the newest model of
 * that family your account has, so nothing here goes out of date when a new model comes out.
 *
 *   sort    quick sorting and short summaries: fast and light
 *   review  reading a project and judging findings
 *   deep    attack paths, proving and disproving: the hardest thinking
 */
export type JobKind = 'sort' | 'review' | 'deep'
/** auto picks per job; default leaves it to Claude Code; the rest use one family for everything. */
export type ModelChoice = 'auto' | 'default' | 'haiku' | 'sonnet' | 'opus'
export const MODEL_CHOICES: readonly ModelChoice[] = ['auto', 'default', 'haiku', 'sonnet', 'opus']

const AUTO: Record<JobKind, 'haiku' | 'sonnet' | 'opus'> = { sort: 'haiku', review: 'sonnet', deep: 'opus' }

export const cleanModelChoice = (v: unknown): ModelChoice => (MODEL_CHOICES.includes(v as ModelChoice) ? (v as ModelChoice) : 'auto')

/** The family a job runs on, or null for Claude Code's own default. */
export function modelFor(kind: JobKind, choice: ModelChoice = 'auto'): 'haiku' | 'sonnet' | 'opus' | null {
  return choice === 'default' ? null : choice === 'auto' ? AUTO[kind] : choice
}

/** Command line options for a job. Opus falls back to Sonnet when it is busy, so a long job does not stop. */
export function modelArgs(kind: JobKind, choice: ModelChoice = 'auto'): string[] {
  const m = modelFor(kind, choice)
  if (!m) return []
  return ['--model', m, ...(m === 'opus' ? ['--fallback-model', 'sonnet'] : [])]
}

/** For the screen: "Opus (deep thinking)". */
export function modelLabel(kind: JobKind, choice: ModelChoice = 'auto'): string {
  const m = modelFor(kind, choice)
  return m ? `Claude ${m[0].toUpperCase()}${m.slice(1)}` : 'Claude Code’s own choice'
}
