/** A one-shot intent passed from the Start screen to the audit chooser. */
export type AuditIntent = 'full' | 'portfolio' | 'changes' | 'cloud' | 'server'
let pendingAudit: AuditIntent | null = null

export function setAuditIntent(kind: AuditIntent): void {
  pendingAudit = kind
}

/** Reads the pending intent without consuming it; call clearAuditIntent after the page has read it. */
export function takeAuditIntent(): AuditIntent | null {
  return pendingAudit
}

export function clearAuditIntent(): void {
  pendingAudit = null
}

let pendingLink: string | null = null

export function setWebLink(url: string): void {
  pendingLink = url
}

export function takeWebLink(): string | null {
  const link = pendingLink
  pendingLink = null
  return link
}
