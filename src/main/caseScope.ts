/**
 * The active Case is the authorized scope for host-based checks. When one is chosen, a new
 * web, API, recon or full-audit target must be a host listed in that case; revoked or expired
 * cases are refused. Local code and mobile checks have no host and are only filed under the case.
 */
import { getSettings } from './settings'
import { engagementById } from './engagement'
import { hostCovers } from './validate'

export function hostFromTarget(target: string): string {
  try {
    return new URL(/^https?:\/\//i.test(target) ? target : `https://${target}`).hostname.toLowerCase()
  } catch {
    return ''
  }
}

/** Throws an Error with a user-facing sentence when the active case does not allow this host. */
export function assertCaseAllows(host?: string): void {
  const id = getSettings().activeCaseId
  if (!id) return
  const e = engagementById(id)
  if (!e) throw new Error('The active case no longer exists. Choose another case or No active case.')
  if (e.revokedAt) throw new Error(`The active case "${e.client}" has been revoked. Choose another case or No active case.`)
  if (new Date(e.endsAt).getTime() <= Date.now()) throw new Error(`The active case "${e.client}" has expired. Choose another case or No active case.`)
  if (!host) return
  if (!hostCovers(e.hosts, host)) throw new Error(`${host} is not in the active case "${e.client}". Add it to the case's hosts or choose No active case before starting this check.`)
}
