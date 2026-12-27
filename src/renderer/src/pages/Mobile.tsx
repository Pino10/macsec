import { useEffect, useRef, useState } from 'react'
import { ChevronRight, FileBox, FolderOpen, Play, Plus, RefreshCw, Smartphone } from 'lucide-react'
import type { LiveSetupInfo, LocalProject, MasvsInfo, Reviewer, SessionInfo } from '@shared/types'
import { latestPerTarget } from '@shared/latest'
import { useApp } from '../store'
import { Empty, FlowStep, PageHead } from '../ui'
import ReviewerChoice from '../components/ReviewerChoice'
import TrafficCapture from '../components/TrafficCapture'
import { MobsfPanel } from './Mobsf'
import { MasvsList } from '../components/OwaspList'
import Expectation from '../components/Expectation'

/** Choosing a mobile app and starting the check. Used on its own page and in Special audits. */
export function MobileFlow({ start = 1 }: { start?: number }): React.JSX.Element {
  const { settings, act, busy, showSession } = useApp()
  const api = window.macsec
  const [projects, setProjects] = useState<LocalProject[]>([])
  const [path, setPath] = useState('')
  const [reviewer, setReviewer] = useState<Reviewer>(settings?.reviewer ?? 'none')
  const picked = useRef(false)
  // Settings can arrive after this page mounts; without this the mobile check stayed on "none".
  useEffect(() => {
    if (!picked.current && settings?.reviewer) setReviewer(settings.reviewer)
  }, [settings?.reviewer])
  const [liveOn, setLiveOn] = useState(false)
  const [onlineOn, setOnlineOn] = useState(false)
  const [setup, setSetup] = useState<LiveSetupInfo | null>(null)
  const [serial, setSerial] = useState('')
  const [ok, setOk] = useState(false)
  useEffect(() => {
    void api.invoke('projects:local').then(setProjects)
  }, [api])
  const isApk = /\.apk$/i.test(path)
  const built = /\.(apk|ipa|aab|apks|xcarchive)\/?$/i.test(path)
  const refresh = async (): Promise<void> => {
    const r = await act('live-setup', () => api.invoke('mobile:live-setup'))
    if (r) {
      setSetup(r)
      if (!r.devices.some((d) => d.serial === serial && d.state === 'device')) setSerial(r.devices.find((d) => d.state === 'device')?.serial ?? '')
    }
  }
  useEffect(() => {
    if (liveOn && !setup) void refresh()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [liveOn])
  const device = setup?.devices.find((d) => d.serial === serial)
  const liveReady = !liveOn || (isApk && !!device && device.state === 'device' && ok)
  const name = path.split('/').pop() ?? ''
  const kind = /\.apk$/i.test(path) ? 'Android app (.apk)' : /\.aab$/i.test(path) ? 'Android App Bundle (.aab)' : /\.apks$/i.test(path) ? 'Android app set (.apks)' : /\.ipa$/i.test(path) ? 'iOS app (.ipa)' : /\.xcarchive\/?$/i.test(path) ? 'Xcode archive (.xcarchive)' : path ? 'Source folder' : ''
  const choose = async (what: 'folder' | 'file'): Promise<void> => {
    const p = await act('mpick', () => api.invoke('mobile:pick', what))
    if (p) setPath(p)
  }

  return (
    <div className="flow">
      <FlowStep n={start} title="Which app" help="Android or iOS source code (Java, Kotlin, Swift, Objective-C, Flutter, React Native), or a built .apk, .aab, .apks, .ipa or .xcarchive. An Xcode project folder works as source. A built app is unpacked inside the session and removed afterwards." state={path ? 'done' : 'current'}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <select className="input" style={{ maxWidth: 300 }} value={projects.some((p) => p.path === path) ? path : ''} onChange={(e) => setPath(e.target.value)} aria-label="Project">
            <option value="">A project in your www folder…</option>
            {projects.map((p) => (
              <option key={p.path} value={p.path}>
                {p.name}
              </option>
            ))}
          </select>
          <button className="btn" onClick={() => void choose('folder')}>
            <FolderOpen size={15} /> Another folder
          </button>
          <button className="btn" onClick={() => void choose('file')}>
            <FileBox size={15} /> A built app (.apk, .aab, .apks, .ipa, .xcarchive)
          </button>
        </div>
        {path && (
          <p className="hint" style={{ marginTop: 10 }}>
            {kind}: <span className="mono">{name}</span>
          </p>
        )}
      </FlowStep>
      {isApk && (
        <FlowStep n={start + 1} title="Run it on a test phone (optional)" help="Installs the app on an Android emulator or a phone you own, starts it, and watches what it does: which servers it talks to, plain HTTP, certificate pinning, root checks, and passwords or tokens in the log or in its files. Frida only watches. Nothing is tapped or typed, and the app is removed again afterwards." state="current">
          <label className="consent">
            <input type="checkbox" checked={liveOn} onChange={(e) => setLiveOn(e.target.checked)} />
            <span>Also run this app on a test phone</span>
          </label>
          {liveOn && (
            <div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
              {setup && !setup.adb && <p className="hint">The Android tools were not found. Install Android Studio (free) once, or run <span className="mono">brew install --cask android-platform-tools</span> in Terminal, then press Refresh.</p>}
              {setup?.devices.length === 0 && setup.adb && <p className="hint">No phone or emulator is connected. Start a test phone below, or plug in a phone with USB debugging on.</p>}
              {setup?.devices.map((d) => (
                <label key={d.serial} className="consent">
                  <input type="radio" name="device" checked={serial === d.serial} disabled={d.state !== 'device'} onChange={() => setSerial(d.serial)} />
                  <span>
                    <strong style={{ color: 'var(--ink)' }}>{d.model || d.serial}</strong> {d.kind === 'emulator' ? '(test phone)' : '(a real phone)'} {d.state !== 'device' ? `: ${d.state}, unlock it and accept the prompt` : ''}
                  </span>
                </label>
              ))}
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                {setup?.avds.map((a) => (
                  <button key={a} className="btn" onClick={() => void act('avd', async () => { setSetup(await api.invoke('mobile:avd-start', a)) })}>
                    <Play size={14} /> Start {a}
                  </button>
                ))}
                {setup?.canCreate && (
                  <button className="btn" onClick={() => void act('avd', async () => { setSetup(await api.invoke('mobile:avd-create')) })} disabled={busy.has('avd')}>
                    <Plus size={14} /> Build a test phone
                  </button>
                )}
                <button className="btn" onClick={() => void refresh()}>
                  <RefreshCw size={14} /> Refresh
                </button>
              </div>
              {setup && !setup.canCreate && !setup.avds.length && <p className="hint">To build a test phone, install Android Studio once and open it, so Android’s tools are on this Mac. A test phone with Google APIs allows root, which Frida needs.</p>}
              {device?.kind === 'phone' && <p className="hint">A real phone must be rooted for Frida to watch the app. Without root, only the log and files are checked where Android allows it.</p>}
              <label className="consent">
                <input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />
                <span>
                  <strong style={{ color: 'var(--ink)' }}>I am allowed to test this app{device?.kind === 'phone' ? ' on this phone' : ''}.</strong> It will be installed, started and watched for about half a minute. Secret values it finds are never saved.
                </span>
              </label>
            </div>
          )}
        </FlowStep>
      )}
      {built && (
        <label className="consent" style={{ margin: '0 0 14px' }}>
          <input type="checkbox" checked={onlineOn} onChange={(e) => setOnlineOn(e.target.checked)} />
          <span>
            <strong style={{ color: 'var(--ink)' }}>Also ask once whether the cloud addresses inside the app are open (optional).</strong> For each Firebase, S3 or Google Storage address found in the app, MacSec makes one read-only request without signing in. Nothing is changed, and file names are not saved. Only do this for apps you are allowed to test.
          </span>
        </label>
      )}
      <FlowStep n={start + (isApk ? 2 : 1)} title="Who writes the report" state="current">
        <ReviewerChoice
          value={reviewer}
          onChange={(r) => {
            picked.current = true
            setReviewer(r)
          }}
          what="findings"
        />
      </FlowStep>
      <div className="flow-go glass">
        <span className="hint grow">
          {kind === 'Source folder' || !path ? 'mobsfscan rules, manifest and Info.plist settings, and keys in the code.' : 'Settings, signing, what the app’s code names (pinning, root checks, weak crypto), hardening, and keys inside the app. All from the file.'} {liveOn && isApk ? 'The app will also run on the test phone you chose.' : 'Nothing is run or installed on a phone.'}
        </span>
        <button
          className="btn btn-primary btn-lg"
          disabled={!path || !liveReady || busy.has('mobile')}
          onClick={async () => {
            const s = await act('mobile', () => api.invoke('mobile:start', { path, reviewer, live: liveOn && isApk ? { serial, confirmed: ok } : undefined, online: onlineOn && built }))
            if (s) showSession(s.id)
          }}
        >
          <Smartphone size={17} /> Check the app
        </button>
      </div>
    </div>
  )
}

function MobileCoverage(): React.JSX.Element {
  const { sessions, showSession } = useApp()
  const latest = latestPerTarget(sessions).filter((s): s is SessionInfo => s.kind === 'mobile-scan' && s.status === 'done')
  const stamp = latest.map((s) => `${s.id}:${s.createdAt}`).join('|')
  const [info, setInfo] = useState<Record<string, MasvsInfo>>({})
  const [sel, setSel] = useState<string | null>(null)
  useEffect(() => {
    if (!stamp) return
    let live = true
    void Promise.all(latest.map(async (s) => [s.id, await window.macsec.invoke('sessions:masvs', s.id)] as const))
      .then((rows) => { if (live) { setInfo(Object.fromEntries(rows)); setSel((v) => v ?? rows[0]?.[0] ?? null) } })
      .catch(() => undefined)
    return () => { live = false }
    // The string captures the list exactly; the array is rebuilt each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stamp])
  if (!latest.length) return <Empty title="No mobile checks yet">Choose an app on the Check an app tab. Its MASVS coverage will be kept here.</Empty>
  const chosen = sel ? info[sel] : undefined
  return (
    <>
      <div className="panel" style={{ padding: 16, marginBottom: 14 }}>
        <h2 className="section-title" style={{ marginTop: 0 }}>MASVS coverage from the latest mobile check of each app</h2>
        <p className="hint">“Clear” means the automatic checks that can see that control ran and found nothing. It is not a pass mark; controls marked “needs a person” still need a tester.</p>
        <div style={{ display: 'grid', gap: 8 }}>
          {latest.map((s) => {
            const m = info[s.id]
            return (
              <button key={s.id} className="row" aria-pressed={sel === s.id} onClick={() => setSel(s.id)}>
                <Smartphone size={15} />
                <span className="grow"><span className="row-title" style={{ display: 'block' }}>{s.title}</span><span className="row-sub">{s.target} · {s.createdAt.slice(0, 10)}</span></span>
                {m ? <span className="hint">{m.found} need work · {m.clear} clear · {m.partly} partly · {m.notTested} need a person</span> : <span className="hint">Reading MASVS…</span>}
                <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
              </button>
            )
          })}
        </div>
        {sel && <button className="btn btn-sm" style={{ marginTop: 10 }} onClick={() => showSession(sel)}>Open the selected run</button>}
      </div>
      {chosen ? <MasvsList info={chosen} /> : <Empty title="Reading the mobile check…">One moment.</Empty>}
    </>
  )
}

export default function Mobile(): React.JSX.Element {
  const [tab, setTab] = useState<'check' | 'coverage' | 'mobsf'>('check')
  return (
    <>
      <PageHead title="Mobile apps" desc="Android and iOS apps, from source or a built file. One place for static checks, the app manifest and hardening, optional phone testing, the full MobSF analyzer and MASVS coverage." />
      <Expectation bring="Source, APK, AAB or IPA." get="Weak settings, secrets, hardening gaps and MASVS coverage — plus optional phone testing and the full MobSF analyzer." />
      <div className="seg-tabs" role="tablist" aria-label="Mobile checks" style={{ marginBottom: 16 }}>
        <button role="tab" aria-selected={tab === 'check'} onClick={() => setTab('check')}>Check an app</button>
        <button role="tab" aria-selected={tab === 'coverage'} onClick={() => setTab('coverage')}>Coverage &amp; MASVS</button>
        <button role="tab" aria-selected={tab === 'mobsf'} onClick={() => setTab('mobsf')}>MobSF full analyzer</button>
      </div>
      {tab === 'check' && (<><MobileFlow /><TrafficCapture /></>)}
      {tab === 'coverage' && <MobileCoverage />}
      {tab === 'mobsf' && <MobsfPanel />}
    </>
  )
}
