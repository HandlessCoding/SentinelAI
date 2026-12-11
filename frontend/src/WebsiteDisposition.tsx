import { useCallback, useId, useState, type FormEvent } from 'react'
import { websiteDispositionApi, type ReviewAction, type WebsiteDisposition } from './api'
import { useResource } from './shared'

export function ReviewPolicy({ workspaceId }: { workspaceId: string }) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => websiteDispositionApi.policy(workspaceId, signal), [workspaceId])
  const policy = useResource(load, undefined, revision, false)
  return <section aria-label="High-alert review policy">
    <h2>High-alert review policy</h2>
    {policy.error && <p role="alert">{policy.error}</p>}
    {policy.value && <MinimumForm key={policy.value.minimum} workspaceId={workspaceId} minimum={policy.value.minimum}
      onSave={() => setRevision(value => value + 1)} />}
  </section>
}

function MinimumForm({ workspaceId, minimum, onSave }: {
  workspaceId: string; minimum: number; onSave: () => void
}) {
  const [value, setValue] = useState(String(minimum))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const field = useId()
  async function save(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try { await websiteDispositionApi.setMinimum(workspaceId, Number(value)); onSave() }
    catch (failure) { setError(errorText(failure)) }
    finally { setBusy(false) }
  }
  return <form onSubmit={event => { void save(event) }}>
    <label htmlFor={field}>Required distinct reviewers</label>{' '}
    <input id={field} type="number" min={1} max={10} step={1} required value={value}
      onChange={event => setValue(event.target.value)} disabled={busy} />
    <button className="button" type="submit" disabled={busy || Number(value) === minimum}>Save reviewer minimum</button>
    <p>Existing high alerts keep the minimum in effect when they first became high.</p>
    {error && <p role="alert">{error}</p>}
  </form>
}

function errorText(failure: unknown) {
  return failure instanceof Error ? failure.message : 'Could not save the review.'
}

export function DispositionPanel({ workspaceId, alertId }: { workspaceId: string; alertId: string }) {
  const [revision, setRevision] = useState(0)
  const load = useCallback((signal: AbortSignal) => websiteDispositionApi.get(workspaceId, alertId, signal),
    [workspaceId, alertId])
  const review = useResource(load, 2000, revision, false)
  return <section aria-label="Disposition review">
    <h4>Disposition review</h4>
    {review.error && <p role="alert">{review.error}</p>}
    {review.loading && <p role="status">Loading disposition…</p>}
    {review.value && <ReviewControls state={review.value} workspaceId={workspaceId} alertId={alertId}
      onSave={() => setRevision(value => value + 1)} />}
  </section>
}

function ReviewControls({ state, workspaceId, alertId, onSave }: {
  state: WebsiteDisposition; workspaceId: string; alertId: string; onSave: () => void
}) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function save(operation: () => Promise<unknown>, clear?: () => void) {
    if (busy) return
    setBusy(true)
    setError('')
    try { await operation(); clear?.(); onSave() }
    catch (failure) { setError(errorText(failure)) }
    finally { setBusy(false) }
  }
  return <>
    <DispositionStatus state={state} busy={busy} approve={id => {
      void save(() => websiteDispositionApi.approve(workspaceId, alertId, id))
    }} />
    {!state.completed && (!state.proposal_id || state.can_approve) && <ProposalForm busy={busy}
      replacing={Boolean(state.proposal_id)} submit={(action, reason, clear) => {
        void save(() => websiteDispositionApi.propose(workspaceId, alertId, action, reason), clear)
      }} />}
    <NoteForm busy={busy} submit={(note, clear) => {
      void save(() => websiteDispositionApi.note(workspaceId, alertId, note), clear)
    }} />
    {state.notes.length > 0 && <ul aria-label="Recent review notes">
      {state.notes.map(item => <li key={item.id}>{item.text}</li>)}
    </ul>}
    {error && <p role="alert">{error}</p>}
  </>
}

function DispositionStatus({ state, busy, approve }: {
  state: WebsiteDisposition; busy: boolean; approve: (id: string) => void
}) {
  const prefix = state.completed ? 'Completed' : 'Proposed'
  const proposalId = state.proposal_id
  return <>
    <p role="status">{state.action ? `${prefix}: ${state.action}. ` : 'No disposition proposed. '}
      {state.approvals} of {state.required} required approvals.</p>
    {state.reason && <p>Reason: {state.reason}</p>}
    {!state.completed && state.can_approve && proposalId && <button className="button" type="button"
      disabled={busy} onClick={() => approve(proposalId)}>Approve proposed disposition</button>}
  </>
}

function ProposalForm({ busy, replacing, submit }: {
  busy: boolean; replacing: boolean; submit: (action: ReviewAction, reason: string, clear: () => void) => void
}) {
  const [action, setAction] = useState<ReviewAction>('close')
  const [reason, setReason] = useState('')
  return <form onSubmit={event => {
    event.preventDefault()
    submit(action, reason, () => setReason(''))
  }}>
    <label>Proposed action <select value={action} onChange={event => setAction(event.target.value as ReviewAction)}>
      <option value="close">Close</option>
      <option value="dismiss">Dismiss</option>
      <option value="downgrade">Downgrade</option>
    </select></label>
    <label>Disposition reason <input required maxLength={500} value={reason}
      onChange={event => setReason(event.target.value)} /></label>
    <button className="button" type="submit" disabled={busy || !reason.trim()}>
      {replacing ? 'Replace proposal' : 'Propose disposition'}
    </button>
  </form>
}

function NoteForm({ busy, submit }: { busy: boolean; submit: (text: string, clear: () => void) => void }) {
  const [note, setNote] = useState('')
  return <form onSubmit={event => {
    event.preventDefault()
    submit(note, () => setNote(''))
  }}>
    <label>Review note <input required maxLength={500} value={note}
      onChange={event => setNote(event.target.value)} /></label>
    <button className="button" type="submit" disabled={busy || !note.trim()}>Add review note</button>
  </form>
}
