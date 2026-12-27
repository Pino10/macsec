import { useEffect, useState } from 'react'
import type { Engagement } from '@shared/impact'
import { useApp } from '../store'

/** The case new runs are filed under. A visible switch, not a hidden preference. */
export default function CaseSelector(): React.JSX.Element | null {
  const { settings, updateSettings, page } = useApp()
  const [cases, setCases] = useState<Engagement[]>([])
  useEffect(() => {
    const load = (): void => { void window.macsec.invoke('impact:engagements').then(setCases).catch(() => setCases([])) }
    load()
    window.addEventListener('macsec:cases-changed', load)
    return () => window.removeEventListener('macsec:cases-changed', load)
  }, [page])
  if (!cases.length) return null
  const value = settings?.activeCaseId ?? ''
  return (
    <label className="hint" style={{ display: 'flex', gap: 6, alignItems: 'center' }} title="New checks are filed under this case. Host-based checks must be in its hosts; local code and mobile checks are only filed here.">
      Case
      <select className="input" aria-label="Active case" value={value} onChange={(e) => void updateSettings({ activeCaseId: e.target.value || undefined })} style={{ height: 32, maxWidth: 220, padding: '0 26px 0 10px' }}>
        <option value="">No active case</option>
        {cases.map((e) => <option key={e.id} value={e.id}>{e.client}{e.revokedAt ? ' (revoked)' : new Date(e.endsAt).getTime() <= Date.now() ? ' (expired)' : ''}</option>)}
      </select>
    </label>
  )
}
