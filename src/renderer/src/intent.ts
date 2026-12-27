/** A one-shot intent passed from the Start screen to the audit chooser. */
export type AuditIntent = 'full' | 'portfolio' | 'changes' | 'cloud' | 'server'
let pendingAudit: AuditIntent | null = null

export function setAuditIntent(kind: AuditIntent): void {
  pendingAudit = kind
}

/** Reads and clears the pending intent. The next audit page mounts with this kind selected. */
export function takeAuditIntent(): AuditIntent | null {
  const kind = pendingAudit
  pendingAudit = null
  return kind
}
