import type { AssetInfo, SessionInfo } from './types'

const KIND: Record<string, AssetInfo['kind']> = { 'web-scan': 'site', 'api-scan': 'api', recon: 'domain', 'mobile-scan': 'app', 'code-review': 'project', audit: 'mac' }

function hostOf(target: string): string {
  try {
    return new URL(/^https?:\/\//i.test(target) ? target : `https://${target}`).host.toLowerCase()
  } catch {
    return target.toLowerCase()
  }
}

/** The asset a session belongs to: web, API and recon of the same host are one asset. */
export function assetKey(s: Pick<SessionInfo, 'kind' | 'target' | 'title'>): { key: string; name: string; kind: AssetInfo['kind'] } {
  if (s.kind === 'web-scan' || s.kind === 'api-scan' || s.kind === 'recon') {
    const h = hostOf(s.target)
    return { key: `host:${h}`, name: h, kind: s.kind === 'api-scan' ? 'api' : s.kind === 'recon' ? 'domain' : 'site' }
  }
  return { key: `${s.kind}:${s.target || s.title}`, name: s.title || s.target, kind: KIND[s.kind] ?? 'other' }
}
