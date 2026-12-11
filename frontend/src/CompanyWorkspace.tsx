import { useCallback, useEffect, useId, useState, type FormEvent } from 'react'
import { companyApi, type WorkspaceMember, type WorkspaceRole } from './api'
import { WebsiteFeed } from './WebsiteFeed'
import { WebsiteAlerts } from './WebsiteAlerts'
import { WebsiteNotices } from './WebsiteNotices'
import { ReviewPolicy } from './WebsiteDisposition'
import { useResource } from './shared'

export function CompanyWorkspaceView({ workspaceId, initialAlertId = null }: {
  workspaceId: string; initialAlertId?: string | null
}) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => companyApi.workspace(workspaceId, signal), [workspaceId])
  const profile = useResource(load, undefined, revision, false)
  if (!profile.value) {
    return <main className="workspace"><h1>Company workspace</h1>
      <p role={profile.error ? 'alert' : 'status'}>{profile.error ?? 'Loading workspace…'}</p>
    </main>
  }
  return <main className="workspace">
    <h1>{profile.value.name}</h1>
    <p>Your role: {profile.value.role}</p>
    <p>High-severity reviewer: {profile.value.high_alert_reviewer ? 'Yes' : 'No'}</p>
    <WebsiteFeed key={`feed-${workspaceId}`} workspaceId={workspaceId} admin={profile.value.role === 'admin'} />
    <WebsiteAlerts key={`alerts-${workspaceId}`} workspaceId={workspaceId} initialAlertId={initialAlertId}
      canOpenCase={profile.value.role !== 'trainee'} />
    <WebsiteNotices key={`notices-${workspaceId}`} workspaceId={workspaceId} admin={profile.value.role === 'admin'} />
    {profile.value.role === "admin" && <ReviewPolicy key={`policy-${workspaceId}`} workspaceId={workspaceId} />}
    {profile.value.role === 'admin' && <CompanyTeam key={`team-${workspaceId}`} workspaceId={workspaceId}
      ownId={profile.value.user_id} refreshProfile={() => setRevision(value => value + 1)} />}
  </main>
}

function CompanyTeam({ workspaceId, ownId, refreshProfile }: {
  workspaceId: string; ownId: string; refreshProfile: () => void
}) {
  const [after, setAfter] = useState<string | null>(null)
  const [revision, setRevision] = useState(0)
  const load = useCallback(
    (signal: AbortSignal) => companyApi.members(workspaceId, after, signal), [after, workspaceId],
  )
  const page = useResource(load, undefined, revision, false)
  const [selected, setSelected] = useState('')
  const current = page.value?.members.find(row => row.user_id === selected)
  const [saved, setSaved] = useState(false)
  return <section aria-label="Team permissions">
    <h2>Team permissions</h2>
    {page.error && <p role="alert">{page.error}</p>}
    {page.loading && <p role="status">Loading team…</p>}
    {page.value && <>
      <label>Team member <select value={current?.user_id ?? ''} onChange={event => {
        setSelected(event.target.value)
        setSaved(false)
      }}>
        <option value="">Select a member</option>
        {page.value.members.map(row => <option key={row.user_id} value={row.user_id}>
          {row.user_id === ownId ? 'Your account' : row.user_id} ({row.role})
        </option>)}
      </select></label>
      <TeamPageActions after={after} next={page.value.next_after} onNavigate={setAfter} />
    </>}
    {current && <RoleEditor key={current.user_id} member={current} workspaceId={workspaceId}
      onSave={() => {
        setSaved(true)
        if (current.user_id === ownId) refreshProfile()
        else setRevision(value => value + 1)
      }} />}
    {saved && <p role="status">Permissions saved.</p>}
  </section>
}

function TeamPageActions({ after, next, onNavigate }: {
  after: string | null; next: string | null; onNavigate: (cursor: string | null) => void
}) {
  return <div className="page-actions">
    {after && <button className="button" onClick={() => onNavigate(null)}>First page</button>}
    {next && <button className="button" onClick={() => onNavigate(next)}>Next page</button>}
  </div>
}

function RoleEditor({ member, workspaceId, onSave }: {
  member: WorkspaceMember; workspaceId: string; onSave: () => void
}) {
  const roleId = useId()
  const [role, setRole] = useState(member.role)
  const [reviewer, setReviewer] = useState(member.high_alert_reviewer)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    setRole(member.role)
    setReviewer(member.high_alert_reviewer)
  }, [member.role, member.high_alert_reviewer])
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await companyApi.assign(workspaceId, { user_id: member.user_id, role, high_alert_reviewer: reviewer })
      onSave()
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Could not save permissions.')
    } finally {
      setBusy(false)
    }
  }
  return <form onSubmit={event => { void save(event) }}>
    <fieldset disabled={busy}>
      <legend>Assign permissions</legend>
      <label htmlFor={roleId}>Role</label> <select id={roleId} value={role} onChange={event => {
        const next = event.target.value as WorkspaceRole
        setRole(next)
        if (next === 'trainee') setReviewer(false)
      }}>
        <option value="admin">Admin</option>
        <option value="analyst">Analyst</option>
        <option value="trainee">Trainee</option>
      </select>
      <label><input type="checkbox" checked={reviewer} disabled={role === 'trainee'}
        onChange={event => setReviewer(event.target.checked)} /> High-severity reviewer</label>
      <button className="button primary" type="submit"
        disabled={role === member.role && reviewer === member.high_alert_reviewer}>Save permissions</button>
    </fieldset>
    {error && <p role="alert">{error}</p>}
  </form>
}
