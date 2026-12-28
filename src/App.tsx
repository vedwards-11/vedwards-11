import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { getSsoConfig } from './ssoConfig'
import { amplifyDeployCommand, supportsAmplifyGen3, supportsAwsLogin } from './profileActions'

type ProfileStatus = 'Verified' | 'Unverified' | 'Pending Config'
type Partition = 'Commercial' | 'GovCloud'
type Tab = 'profiles' | 'config' | 'deployment'

interface AwsProfile {
  id: string
  name: string
  accountId: string
  region: string
  partition: Partition
  ssoStartUrl: string
  ssoRegion: string
  ssoRoleName: string
  status: ProfileStatus
  notes: string
}

const STORAGE_KEY = 'aws_profile_portal_v2'
const PREVIEW_URL = 'https://preview-l6ph--aws-profile.amplify.app'
const PREVIOUS_DEPLOYMENT_URL = 'https://c3ydjepqkz--aws-profile.amplify.app'
const DEFAULT_PROFILES: AwsProfile[] = [
  {
    id: '1', name: 'agent-toolkit-new', accountId: '020274810811', region: 'us-east-2',
    partition: 'Commercial', ssoStartUrl: '', ssoRegion: '', ssoRoleName: 'AdministratorAccess',
    status: 'Verified', notes: 'Primary Amplify Gen 3 deployment profile',
  },
  {
    id: '2', name: 'techsavvy-govcloud', accountId: '575467220777', region: 'us-gov-west-1',
    partition: 'GovCloud', ssoStartUrl: 'https://start.us-gov-west-1.us-gov-home.awsapps.com/directory/d-9867275b80',
    ssoRegion: 'us-gov-west-1', ssoRoleName: 'AdministratorAccess', status: 'Unverified',
    notes: 'TechSavvy GovCloud IAM Identity Center (d-9867275b80) - run aws sso login to verify',
  },
]

function validProfile(value: unknown): value is AwsProfile {
  if (!value || typeof value !== 'object') return false
  const profile = value as Record<string, unknown>
  return typeof profile.id === 'string' && typeof profile.name === 'string' && /^[A-Za-z0-9_-]+$/.test(profile.name)
    && typeof profile.accountId === 'string' && /^\d{12}$/.test(profile.accountId)
    && typeof profile.region === 'string' && /^[a-z0-9-]+$/.test(profile.region)
    && (profile.partition === 'Commercial' || profile.partition === 'GovCloud')
    && typeof profile.ssoStartUrl === 'string' && (profile.ssoStartUrl === '' || /^https:\/\/[^\s]+$/.test(profile.ssoStartUrl))
    && typeof profile.ssoRegion === 'string' && (profile.ssoRegion === '' || /^[a-z0-9-]+$/.test(profile.ssoRegion))
    && typeof profile.ssoRoleName === 'string' && /^[A-Za-z0-9_+=,.@-]+$/.test(profile.ssoRoleName)
    && (profile.status === 'Verified' || profile.status === 'Unverified' || profile.status === 'Pending Config')
    && typeof profile.notes === 'string'
}

function loadProfiles(): AwsProfile[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null')
    if (Array.isArray(saved) && saved.length > 0) {
      const migrated = saved.map((profile: unknown) => {
        if (!profile || typeof profile !== 'object') return profile
        const current: Record<string, unknown> = { ssoRegion: '', ...profile }
        const builtIn = DEFAULT_PROFILES.find((item) =>
          item.id === current.id && item.accountId === current.accountId && item.ssoStartUrl === current.ssoStartUrl)
        return current.ssoRegion === '' && builtIn ? { ...current, ssoRegion: builtIn.ssoRegion } : current
      })
      if (migrated.every(validProfile)) return migrated
    }
  } catch {
    return DEFAULT_PROFILES
  }
  return DEFAULT_PROFILES
}

function App() {
  const [profiles, setProfiles] = useState<AwsProfile[]>(loadProfiles)
  const [selectedId, setSelectedId] = useState(() => profiles[0].id)
  const [tab, setTab] = useState<Tab>('profiles')
  const [copyMessage, setCopyMessage] = useState('')
  const [formMessage, setFormMessage] = useState('')
  const [name, setName] = useState('')
  const [accountId, setAccountId] = useState('')
  const [region, setRegion] = useState('us-east-2')
  const [partition, setPartition] = useState<Partition>('Commercial')
  const [ssoStartUrl, setSsoStartUrl] = useState('')
  const [ssoRegion, setSsoRegion] = useState('')
  const [ssoRoleName, setSsoRoleName] = useState('AdministratorAccess')
  const selected = profiles.find((profile) => profile.id === selectedId) || profiles[0]

  useEffect(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(profiles)) } catch { console.warn('Browser storage is unavailable; profile changes will not persist.') }
  }, [profiles])

  async function copy(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text)
      setCopyMessage(`${label} copied`)
    } catch {
      setCopyMessage('Copy failed. Select and copy the text instead.')
    }
  }

  function addProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const profileName = name.trim()
    const profileRegion = region.trim()
    const profileRole = ssoRoleName.trim()
    const url = ssoStartUrl.trim()
    const identityRegion = ssoRegion.trim()
    if (!/^[A-Za-z0-9_-]+$/.test(profileName) || !/^\d{12}$/.test(accountId.trim()) ||
        !/^[a-z0-9-]+$/.test(profileRegion) || !/^[A-Za-z0-9_+=,.@-]+$/.test(profileRole) ||
        (url !== '' && (!/^https:\/\/[^\s]+$/.test(url) || !/^[a-z0-9-]+$/.test(identityRegion))) ||
        (identityRegion !== '' && !/^[a-z0-9-]+$/.test(identityRegion))) {
      setFormMessage('Check the profile name, 12-digit account, regions, role, and HTTPS URL. An SSO region is required with a start URL.')
      return
    }
    if (profiles.some((profile) => profile.name === profileName)) {
      setFormMessage('A profile with that name already exists.')
      return
    }
    const created: AwsProfile = {
      id: crypto.randomUUID(), name: profileName, accountId: accountId.trim(), region: profileRegion,
      partition, ssoStartUrl: url, ssoRegion: identityRegion, ssoRoleName: profileRole, status: url ? 'Unverified' : 'Pending Config',
      notes: 'Custom profile',
    }
    setProfiles((current) => [...current, created])
    setSelectedId(created.id)
    setName('')
    setAccountId('')
    setSsoStartUrl('')
    setSsoRegion('')
    setFormMessage('')
    setTab('profiles')
  }

  function removeProfile(id: string) {
    if (profiles.length <= 1) return
    const remaining = profiles.filter((profile) => profile.id !== id)
    setProfiles(remaining)
    if (selectedId === id) setSelectedId(remaining[0].id)
  }

  const configSnippet = getSsoConfig(selected)
  const envCommand = `export AWS_PROFILE=${selected.name} AWS_REGION=${selected.region}`
  const ssoCommand = `aws sso login --profile ${selected.name} && aws sts get-caller-identity --profile ${selected.name}`
  const deployCommand = amplifyDeployCommand(selected)
  const canUseAwsLogin = supportsAwsLogin(selected, DEFAULT_PROFILES[0])
  const canDeploy = supportsAmplifyGen3(selected, DEFAULT_PROFILES[0])

  function command(label: string, value: string) {
    return <div className="command"><div className="command-heading"><span>{label}</span><button type="button" className="copy-button" onClick={() => void copy(value, label)}>Copy</button></div><pre>{value}</pre></div>
  }

  return (
    <div className="portal">
      <header className="topbar">
        <div className="brand"><div className="brand-mark">AWS</div><div><p className="eyebrow">WORKSPACE / OPERATIONS</p><h1>Profile &amp; Environment Portal</h1></div></div>
        <div className="context"><span className="context-label">SELECTED PROFILE</span><strong>{selected.name}</strong><span>{selected.region}</span></div>
      </header>
      <nav className="tabs" aria-label="Portal sections">
        <button type="button" className={tab === 'profiles' ? 'tab active' : 'tab'} aria-current={tab === 'profiles' ? 'page' : undefined} onClick={() => setTab('profiles')}>Profiles <span>01</span></button>
        <button type="button" className={tab === 'config' ? 'tab active' : 'tab'} aria-current={tab === 'config' ? 'page' : undefined} onClick={() => setTab('config')}>Config generator <span>02</span></button>
        <button type="button" className={tab === 'deployment' ? 'tab active' : 'tab'} aria-current={tab === 'deployment' ? 'page' : undefined} onClick={() => setTab('deployment')}>Deployment <span>03</span></button>
      </nav>
      <main>
        {tab === 'profiles' && <div className="columns">
          <section className="section profiles-section"><div className="section-title"><div><p className="eyebrow">LOCAL PROFILES</p><h2>Profile switcher</h2></div><button type="button" className="secondary" onClick={() => { setProfiles(DEFAULT_PROFILES); setSelectedId(DEFAULT_PROFILES[0].id) }}>Reset defaults</button></div>
            <p className="subtle">Verification is marked manually after a local identity check.</p>
            <div className="profile-list">{profiles.map((profile) => <article key={profile.id} className={profile.id === selected.id ? 'profile selected' : 'profile'}>
              <button type="button" className="profile-select" aria-pressed={profile.id === selected.id} onClick={() => setSelectedId(profile.id)}><span className="profile-top"><strong>{profile.name}</strong><span className={profile.partition === 'GovCloud' ? 'partition gov' : 'partition'}>{profile.partition}</span></span><span className="profile-details"><span>{profile.accountId}</span><span>{profile.region}</span></span></button>
              <div className="profile-bottom"><span className={`status ${profile.status === 'Verified' ? 'verified' : 'unverified'}`}><span className="status-dot" />{profile.status}</span><div className="profile-actions"><button type="button" onClick={() => setProfiles((current) => current.map((item) => item.id === profile.id ? { ...item, status: item.status === 'Verified' ? 'Unverified' : 'Verified' } : item))}>{profile.status === 'Verified' ? 'Mark unverified' : 'Mark verified'}</button>{profiles.length > 1 && <button type="button" className="remove" onClick={() => removeProfile(profile.id)}>Remove</button>}</div></div>
            </article>)}</div>
          </section>
          <section className="section commands-section"><p className="eyebrow">COMMANDS / {selected.partition.toUpperCase()}</p><h2>CLI actions</h2><p className="subtle">{selected.notes}</p>
            {command('Set environment', envCommand)}
            {selected.ssoStartUrl ? (selected.ssoRegion ? command('SSO login & identity', ssoCommand) : <p className="inline-note">Set the Identity Center region in the config generator before using SSO.</p>) : canUseAwsLogin ? <><p className="inline-note">Console sign-in requires AWS CLI 2.32.0 or later and the appropriate permissions.</p>{command('AWS login & identity', `aws login --profile ${selected.name} && aws sts get-caller-identity --profile ${selected.name}`)}</> : <p className="inline-note">Configure credentials for this profile using your authentication method before checking its identity.</p>}
            {!selected.ssoStartUrl && !canUseAwsLogin && command('Check identity', `aws sts get-caller-identity --profile ${selected.name}`)}
            {canDeploy && <><p className="inline-note">Deployment requires AWS CLI v2 with Amplify Gen 3 support. Check with <code>aws amplifygen3 help</code>; if unavailable, install or update the CLI as described in the <a href="https://docs.aws.amazon.com/amplify/latest/userguide/deploy-with-ai-agents.html" target="_blank" rel="noreferrer">Amplify deployment guide</a>.</p>{command('Deploy Amplify preview', deployCommand)}</>}<p className="copy-message" role="status">{copyMessage}</p>
          </section>
        </div>}
        {tab === 'config' && <div className="columns">
          <section className="section"><p className="eyebrow">CONFIGURATION / {selected.name.toUpperCase()}</p><h2>Config generator</h2><p className="subtle">Add this block to your existing config. Do not overwrite other profiles. Confirm the Identity Center region and URL first.</p>
            {selected.ssoStartUrl ? <label>Identity Center region<input value={selected.ssoRegion} onChange={(event) => {
              const value = event.target.value
              if (value === '' || /^[a-z0-9-]+$/.test(value)) setProfiles((current) => current.map((item) => item.id === selected.id ? { ...item, ssoRegion: value } : item))
            }} placeholder="e.g. us-east-1" /></label> : <p className="inline-note">This block sets the default region only; configure credentials separately using your authentication method.</p>}
            {selected.ssoStartUrl ? (configSnippet ? command('~/.aws/config', configSnippet) : <p className="inline-note">Enter the confirmed Identity Center region to generate an SSO configuration.</p>) : command('~/.aws/config', `[profile ${selected.name}]\nregion = ${selected.region}\noutput = json`)}<p className="copy-message" role="status">{copyMessage}</p>
          </section>
          <section className="section"><p className="eyebrow">PROFILE DIRECTORY</p><h2>Add a profile</h2><form className="profile-form" onSubmit={addProfile}>
            <label>Profile name<input required value={name} onChange={(event) => setName(event.target.value)} placeholder="my-profile" /></label>
            <label>12-digit account ID<input required inputMode="numeric" maxLength={12} value={accountId} onChange={(event) => setAccountId(event.target.value)} placeholder="000000000000" /></label>
            <div className="form-row"><label>Partition<select value={partition} onChange={(event) => setPartition(event.target.value as Partition)}><option>Commercial</option><option>GovCloud</option></select></label><label>Default region<input required value={region} onChange={(event) => setRegion(event.target.value)} /></label></div>
            <label>Identity Center start URL <span className="optional">optional</span><input type="url" value={ssoStartUrl} onChange={(event) => setSsoStartUrl(event.target.value)} placeholder="https://..." /></label>
            <label>Identity Center region <span className="optional">required for SSO</span><input value={ssoRegion} onChange={(event) => setSsoRegion(event.target.value)} placeholder="e.g. us-east-1" /></label>
            <label>SSO role name<input required value={ssoRoleName} onChange={(event) => setSsoRoleName(event.target.value)} /></label>
            {formMessage && <p className="form-error" role="alert">{formMessage}</p>}<button type="submit" className="primary">Add profile</button>
          </form></section>
        </div>}
        {tab === 'deployment' && <section className="section deployment"><p className="eyebrow">AMPLIFY GEN 3 / PREVIEW</p><h2>Deployment &amp; security</h2><p className="subtle">Deployment details are a saved snapshot, not live status checks.</p>
          <div className="status-grid"><div><span>Application</span><strong>aws-profile</strong><small>us-east-2 / 020274810811</small></div><div><span>Preview deployment</span><strong className="good">Previously succeeded</strong><a href={PREVIEW_URL} target="_blank" rel="noreferrer">Open preview ↗</a><a href={PREVIOUS_DEPLOYMENT_URL} target="_blank" rel="noreferrer">Previous deployment ↗</a></div><div><span>Production</span><strong>Not deployed</strong><small>Not checked by this portal</small></div><div><span>Prebuilt upload</span><strong>dist/ only</strong><small>For the displayed deploy command</small></div></div>
          <div className="security-note"><strong>Browser-local profiles</strong><p>Profile entries are stored in this browser's localStorage. Do not add secret access keys or sensitive audit records to the portal or source files.</p></div>
        </section>}
      </main>
      <footer><span>AWS PROFILE PORTAL</span><span>Local data / Manual verification</span></footer>
    </div>
  )
}

export default App