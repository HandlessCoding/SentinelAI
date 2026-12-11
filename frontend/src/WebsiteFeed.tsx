import { useCallback, useState } from 'react'
import { websiteFeedApi } from './api'
import { useResource } from './shared'

export function WebsiteFeed({ workspaceId, admin }: { workspaceId: string; admin: boolean }) {
  const [revision, setRevision] = useState(0)
  const [busy, setBusy] = useState(false)
  const [issue, setIssue] = useState('')
  const [token, setToken] = useState('')
  const load = useCallback((signal: AbortSignal) => websiteFeedApi.info(workspaceId, signal), [workspaceId])
  const feed = useResource(load, 10_000, revision, false)
  const state = feed.value?.state

  async function change(action: 'connect' | 'disconnect') {
    if (busy) return
    setBusy(true)
    setIssue('')
    setToken('')
    try {
      if (action === 'connect') setToken((await websiteFeedApi.connect(workspaceId)).token)
      else await websiteFeedApi.disconnect(workspaceId)
      setRevision(value => value + 1)
    } catch (error) {
      setIssue(error instanceof Error ? error.message : 'Could not update the website feed.')
    } finally {
      setBusy(false)
    }
  }

  return <section aria-label="Website feed">
    <h2>Website feed</h2>
    {state && <p role="status">Feed status: {state}</p>}
    {feed.error && <p role="alert">{feed.error}</p>}
    {feed.loading && <p role="status">Checking website feed…</p>}
    {admin && state && <FeedControl disconnected={state === 'disconnected'} busy={busy} onChange={change} />}
    {admin && token && <div>
      <p>Copy this test feed token now. It won’t be shown again.</p>
      <label>Test feed token <input readOnly value={token} autoComplete="off" /></label>
      <button className="button" onClick={() => setToken('')}>Hide token</button>
    </div>}
    {issue && <p role="alert">{issue}</p>}
  </section>
}

function FeedControl({ disconnected, busy, onChange }: {
  disconnected: boolean; busy: boolean; onChange: (action: 'connect' | 'disconnect') => Promise<void>
}) {
  return <button className="button" disabled={busy}
    onClick={() => { void onChange(disconnected ? 'connect' : 'disconnect') }}>
    {disconnected ? 'Connect test website' : 'Disconnect website'}
  </button>
}
