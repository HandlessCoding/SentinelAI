import { useCallback, useState, type FormEvent } from 'react'
import { websiteNoticeApi } from './api'
import { useResource } from './shared'

export function WebsiteNotices({ workspaceId, admin }: { workspaceId: string; admin: boolean }) {
  const load = useCallback((signal: AbortSignal) => websiteNoticeApi.inbox(workspaceId, signal), [workspaceId])
  const inbox = useResource(load, 2000)
  if (!inbox.value) return inbox.error ? <p role="alert">{inbox.error}</p> : null
  return <section aria-label="Local notification inbox">
    <h2>Local notification inbox</h2>
    {inbox.value.length === 0 && <p>No test notices yet.</p>}
    <ul>{inbox.value.map(message => <li key={message.href}>
      <a href={message.href}>{message.title}</a>
    </li>)}</ul>
    {admin && <NoticeSettings workspaceId={workspaceId} />}
  </section>
}

function NoticeSettings({ workspaceId }: { workspaceId: string }) {
  const [version, setVersion] = useState(0)
  const load = useCallback((signal: AbortSignal) => websiteNoticeApi.recipients(workspaceId, signal), [workspaceId])
  const recipients = useResource(load, undefined, version, false)
  return <>
    <h3>Notification recipients</h3>
    {recipients.error && <p role="alert">{recipients.error}</p>}
    {recipients.value && <RecipientForm accounts={recipients.value.accounts}
      save={async accounts => {
        await websiteNoticeApi.configure(workspaceId, accounts)
        setVersion(value => value + 1)
      }} />}
    <DeliveryList workspaceId={workspaceId} />
  </>
}

function RecipientForm({ accounts, save }: { accounts: string[]; save: (value: string[]) => Promise<void> }) {
  const [value, setValue] = useState(accounts.join(', '))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setBusy(true)
    try { await save(value.split(',').map(item => item.trim()).filter(Boolean)) }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Could not save recipients.') }
    finally { setBusy(false) }
  }
  return <form onSubmit={event => { void submit(event) }}>
    <label>Eligible reviewer account IDs (comma-separated)
      <input value={value} onChange={event => setValue(event.target.value)} maxLength={800} disabled={busy} />
    </label>
    <button className="button" type="submit" disabled={busy}>Save test recipients</button>
    {error && <p role="alert">{error}</p>}
  </form>
}

function DeliveryList({ workspaceId }: { workspaceId: string }) {
  const [revision, setRevision] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback((signal: AbortSignal) => websiteNoticeApi.deliveries(workspaceId, signal), [workspaceId])
  const deliveries = useResource(load, 2000, revision, false)
  async function retry() {
    setBusy(true)
    setError('')
    try { await websiteNoticeApi.retry(workspaceId); setRevision(value => value + 1) }
    catch (failure) { setError(failure instanceof Error ? failure.message : 'Could not retry delivery.') }
    finally { setBusy(false) }
  }
  return <section aria-label="Notification deliveries">
    <h3>Notification deliveries</h3>
    {deliveries.error && <p role="alert">{deliveries.error}</p>}
    {error && <p role="alert">{error}</p>}
    <ul>{deliveries.value?.map(row => <li key={row.alert_id + row.recipient_id}>
      {row.state} · Alert {row.alert_id} · Recipient {row.recipient_id}
    </li>)}</ul>
    <button className="button" type="button" disabled={busy} onClick={() => { void retry() }}>
      Retry pending or failed notices
    </button>
  </section>
}
