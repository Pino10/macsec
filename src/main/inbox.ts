/** The recurring findings from each target's newest finished check, across every kind of check. */
import { latestPerTarget } from '../shared/latest'
import { verificationOf } from '../shared/verification'
import type { Finding, FindingInboxItem, SessionInfo } from '../shared/types'
import { assetKey } from '../shared/asset-key'

const SEV: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const VER: Record<string, number> = { confirmed: 0, likely: 1, suspected: 2, unverified: 3, 'ruled-out': 4 }

/** One row per finding in the latest completed run of each target. Nothing is invented: triage and retests stay as recorded. */
export function buildFindingInbox(sessions: SessionInfo[], findingsOf: (id: string) => Finding[]): FindingInboxItem[] {
  const rows: FindingInboxItem[] = []
  for (const s of latestPerTarget(sessions)) {
    if (s.status !== 'done') continue
    const asset = assetKey(s)
    for (const finding of findingsOf(s.id)) {
      rows.push({
        sessionId: s.id,
        sessionTitle: s.title,
        kind: s.kind,
        at: s.createdAt,
        assetKey: asset.key,
        assetName: asset.name,
        assetKind: asset.kind,
        ...(s.caseId ? { caseId: s.caseId } : {}),
        verification: verificationOf(finding),
        finding
      })
    }
  }
  return rows.sort((a, b) => (SEV[a.finding.severity] ?? 9) - (SEV[b.finding.severity] ?? 9) || (VER[a.verification] ?? 9) - (VER[b.verification] ?? 9) || b.at.localeCompare(a.at))
}
