import { useState } from 'react'
import { ArrowRight, ChevronRight, Cloud, Crosshair, FileSearch, Globe, Laptop, Network, Plug, Radar, Server, ShieldHalf, Smartphone, Wrench } from 'lucide-react'
import { useApp, type Page } from '../store'
import { ago, kindName, PageHead } from '../ui'
import { setAuditIntent, setWebLink, type AuditIntent } from '../intent'

type Intent = {
  page: Page
  audit?: AuditIntent
  icon: React.ReactNode
  g: string
  title: string
  what: string
  bring: string
  get: string
}

const LIVE: Intent[] = [
  {
    page: 'web', icon: <Globe size={22} />, g: '#9cf7b6', title: 'Website or web app',
    what: 'I have a link. Sometimes a login too.',
    bring: 'A URL; optional login, cookie or token',
    get: 'Headers, TLS, exposed files, known flaws and proof for real issues — ordered by what to fix first.'
  },
  {
    page: 'api', icon: <Plug size={22} />, g: '#8fb3bf', title: 'API',
    what: 'I have an API description or recorded requests.',
    bring: 'OpenAPI, Postman, Swagger or HAR',
    get: 'Endpoints checked signed in as you: open access, sensitive fields, CORS and header gaps.'
  },
  {
    page: 'recon', icon: <Radar size={22} />, g: '#e7c16d', title: 'A domain',
    what: 'I have a domain and want to map it first.',
    bring: 'One domain you own',
    get: 'Subdomains, live hosts, old URLs, endpoints and keys left in JavaScript.'
  }
]

const CODE: Intent[] = [
  {
    page: 'review', icon: <FileSearch size={22} />, g: '#9cf7b6', title: 'Source code or repo',
    what: 'I have code to read before it ships.',
    bring: 'A folder, GitHub repo or Azure repo',
    get: 'Secrets, vulnerable packages, risky config — then an AI reviewer for what scanners miss.'
  },
  {
    page: 'mobile', icon: <Smartphone size={22} />, g: '#81b8e0', title: 'Mobile app',
    what: 'I have an Android or iOS app.',
    bring: 'Source, APK, AAB or IPA',
    get: 'Weak settings, secrets, hardening gaps, MASVS coverage — plus optional phone testing.'
  },
  {
    page: 'audit', audit: 'full', icon: <ShieldHalf size={22} />, g: '#8ff4b8', title: 'Full audit',
    what: 'I have code and a live site.',
    bring: 'A project and its site',
    get: 'A code review and web scan in one report, joined: the route in the code and the page that proves it.'
  }
]

const MORE: Intent[] = [
  {
    page: 'audit', audit: 'cloud', icon: <Cloud size={22} />, g: '#f3a063', title: 'Cloud account',
    what: 'I have an Azure or AWS sign-in.',
    bring: 'Cloud sign-in (kept on this Mac)',
    get: 'Best-practice gaps, what the account exposes, and who could raise their own access.'
  },
  {
    page: 'audit', audit: 'server', icon: <Server size={22} />, g: '#ff6575', title: 'Servers and ports',
    what: 'I have a server or network I own.',
    bring: 'A host, list of hosts or a small network',
    get: 'Open ports, the service behind each one, and what should not be reachable.'
  },
  {
    page: 'ad', icon: <Network size={22} />, g: '#e7c16d', title: 'Active Directory',
    what: 'I have a BloodHound export.',
    bring: 'A BloodHound JSON or ZIP',
    get: 'Kerberos, delegation and privileged-account problems — read from the file, no domain touched.'
  },
  {
    page: 'mac', icon: <Laptop size={22} />, g: '#8fb3bf', title: 'This Mac',
    what: 'I want to check the Mac in front of me.',
    bring: 'Nothing — one click',
    get: 'Disk encryption, firewall, startup items, ports, SSH keys and browser extensions.'
  }
]

const SMALL: Intent[] = [
  {
    page: 'audit', audit: 'changes', icon: <ShieldHalf size={18} />, g: '#9cf7b6', title: 'Review only my changes',
    what: 'A branch before merging.', bring: 'A Git project', get: 'Claude Code’s own security review of the current branch.'
  },
  {
    page: 'audit', audit: 'portfolio', icon: <ShieldHalf size={18} />, g: '#8fb3bf', title: 'Sweep every project',
    what: 'My whole www folder.', bring: 'The folder', get: 'Keys, leaked passwords and vulnerable packages across all projects.'
  },
  {
    page: 'impact', icon: <Crosshair size={18} />, g: '#ff6575', title: 'Prove a suspected issue',
    what: 'I have a finding to verify.', bring: 'An authorized scope', get: 'A controlled proof: what was reached, what changed, the exact evidence.'
  }
]

const GROUPS: { n: string; title: string; hint: string; items: Intent[] }[] = [
  { n: '01', title: 'A live target', hint: 'You have an address, an API definition or a domain.', items: LIVE },
  { n: '02', title: 'Code or an app', hint: 'You have source code, a repo or a built app.', items: CODE },
  { n: '03', title: 'Cloud, identity or this Mac', hint: 'You have an account, an export or the machine in front of you.', items: MORE }
]

/** The front door: what do you want to test? Every choice says what it needs and what you get. */
export default function NewTest(): React.JSX.Element {
  const { setPage, showSession, sessions, tools } = useApp()
  const [link, setLink] = useState('')
  const missing = tools.filter((t) => !t.installed && t.method !== 'app').length
  const recent = sessions.filter((s) => s.status !== 'running').slice(0, 4)

  const go = (c: Intent): void => {
    if (c.audit) setAuditIntent(c.audit)
    setPage(c.page)
  }

  const card = (c: Intent): React.JSX.Element => (
    <button
      key={`${c.page}:${c.audit ?? ''}`}
      className="intent-card"
      onClick={() => go(c)}
      aria-label={`${c.title}. You bring: ${c.bring}. You get: ${c.get}`}
    >
      <span className="intent-top">
        <span className="glyph" style={{ ['--g' as string]: c.g, width: 42, height: 42, borderRadius: 12 }}>{c.icon}</span>
        <span className="intent-go">Open <ChevronRight size={14} /></span>
      </span>
      <strong>{c.title}</strong>
      <span className="intent-what">{c.what}</span>
      <span className="intent-io intent-bring"><b>YOU BRING</b>{c.bring}</span>
      <span className="intent-io intent-get"><b>YOU GET</b>{c.get}</span>
    </button>
  )

  return (
    <>
      <PageHead
        title="What do you want to test?"
        desc="Pick what you already have. Each choice tells you what it needs and exactly what comes back — before anything runs."
      >
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {sessions.length > 0 && <button className="btn" onClick={() => setPage('overview')}>View results</button>}
          <button className="btn" onClick={() => setPage('tools')}><Wrench size={14} /> Tools</button>
        </div>
      </PageHead>

      {missing > 0 && (
        <div className="notice" style={{ marginBottom: 16 }}>
          <span className="grow">
            {missing} scanner{missing === 1 ? ' is' : 's are'} not installed yet. MacSec installs what a test needs as it goes, or you can install them all first.
          </span>
          <button className="btn btn-sm" onClick={() => setPage('tools')}>Open Tools</button>
        </div>
      )}

      <form
        className="link-start"
        onSubmit={(e) => {
          e.preventDefault()
          const raw = link.trim()
          if (!raw) return
          setWebLink(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`)
          setPage('web')
        }}
      >
        <span className="link-start-icon"><Globe size={18} /></span>
        <div className="grow">
          <strong>Have a link already?</strong>
          <span className="hint">Paste it here. You will confirm permission and can add a login on the next screen.</span>
        </div>
        <input
          className="input mono"
          value={link}
          onChange={(e) => setLink(e.target.value)}
          placeholder="https://staging.example.com"
          aria-label="Website address"
          spellCheck={false}
        />
        <button className="btn btn-primary" disabled={!link.trim()}>Open <ArrowRight size={14} /></button>
      </form>

      {GROUPS.map((g) => (
        <section key={g.n} className="intent-section">
          <div className="intent-section-head">
            <span className="intent-index">{g.n}</span>
            <div>
              <h2>{g.title}</h2>
              <p className="hint">{g.hint}</p>
            </div>
          </div>
          <div className="intent-grid">
            {g.items.map(card)}
          </div>
        </section>
      ))}

      <section className="intent-section intent-small-section">
        <div className="intent-section-head">
          <span className="intent-index">04</span>
          <div>
            <h2>Something narrower</h2>
            <p className="hint">Already have a lead, a branch to check or too many projects?</p>
          </div>
        </div>
        <div className="intent-small-grid">
          {SMALL.map((c) => (
            <button key={`${c.page}:${c.audit ?? ''}`} className="intent-small" onClick={() => go(c)}>
              <span className="intent-small-icon" style={{ ['--g' as string]: c.g }}>{c.icon}</span>
              <span className="grow">
                <strong>{c.title}</strong>
                <span className="hint"><b>{c.bring}</b> · {c.get}</span>
              </span>
              <ChevronRight size={15} />
            </button>
          ))}
        </div>
      </section>

      {recent.length > 0 && (
        <section className="intent-recent">
          <div className="intent-section-head">
            <span className="intent-index">↺</span>
            <div>
              <h2>Pick up where you left off</h2>
              <p className="hint">Your last finished results.</p>
            </div>
            <button className="link" style={{ marginLeft: 'auto' }} onClick={() => setPage('sessions')}>All results</button>
          </div>
          <div className="panel">
            {recent.map((s) => (
              <button key={s.id} className="row" onClick={() => showSession(s.id)}>
                <span className="grow">
                  <span className="row-title" style={{ display: 'block' }}>{s.title}</span>
                  <span className="row-sub">{kindName(s.kind)} · {ago(s.createdAt)}</span>
                </span>
                <ChevronRight size={15} style={{ color: 'var(--ink-3)' }} />
              </button>
            ))}
          </div>
        </section>
      )}
    </>
  )
}
