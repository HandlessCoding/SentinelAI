import { useCallback, useState } from 'react'
import { websiteAlertsApi, type WebsiteAlert, type WebsiteAlertReview } from './api'
import { useResource } from './shared'
import { WebsiteCase } from './WebsiteCase'
import { DispositionPanel } from './WebsiteDisposition'

const POLL_MS = 2000

function outcomeLabel(outcome: WebsiteAlert['outcome']) {
  return outcome === 'account_locked' ? 'Account locked' : 'Invalid credentials'
}

function displayTime(value: string) {
  return new Date(value).toLocaleString()
}

export function WebsiteAlerts({ workspaceId, initialAlertId, canOpenCase }: {
  workspaceId: string; initialAlertId: string | null; canOpenCase: boolean
}) {
  const [selected, setSelected] = useState(initialAlertId)
  const load = useCallback((signal: AbortSignal) => websiteAlertsApi.list(workspaceId, signal), [workspaceId])
  const feed = useResource(load, POLL_MS)
  return <section aria-label="Website alerts">
    <h2>Website alerts</h2>
    {feed.error && <p role="alert">{feed.error}</p>}
    {feed.loading && <p role="status">Loading website alerts…</p>}
    {feed.value?.alerts.length === 0 && <p>No website alerts yet.</p>}
    {feed.value && feed.value.alerts.length > 0 && <ul aria-label="Latest website alerts">
      {feed.value.alerts.map(alert => <li key={alert.id}>
        <button className="button" type="button" aria-pressed={selected === alert.id}
          onClick={() => setSelected(alert.id)}>
          {alert.severity === 'high' ? 'High' : 'Medium'}: {outcomeLabel(alert.outcome)} · {alert.event_count} {alert.event_count === 1 ? 'event' : 'events'}
        </button>
        {alert.disposition && <span> ({alert.disposition} approved)</span>}{' '}Window starts {displayTime(alert.bucket_start)}
      </li>)}
    </ul>}
    {selected && <Review key={selected} workspaceId={workspaceId} id={selected} canOpenCase={canOpenCase} />}
  </section>
}

function Review({ workspaceId, id, canOpenCase }: { workspaceId: string; id: string; canOpenCase: boolean }) {
  const [after, setAfter] = useState<string | null>(null)
  const load = useCallback(
    (signal: AbortSignal) => websiteAlertsApi.review(workspaceId, id, after, signal), [workspaceId, id, after],
  )
  const review = useResource(load, after ? undefined : POLL_MS)
  return <section aria-label="Website alert review">
    <h3>Website alert review</h3>
    {review.error && <p role="alert">{review.error}</p>}
    {review.loading && <p role="status">Loading alert evidence…</p>}
    {review.value && <Evidence detail={review.value} after={after} navigate={setAfter} />}
    {review.value && <DispositionPanel workspaceId={workspaceId} alertId={id} />}
    {review.value && canOpenCase && <WebsiteCase workspaceId={workspaceId} alertId={id} />}
  </section>
}

function Evidence({ detail, after, navigate }: {
  detail: WebsiteAlertReview; after: string | null; navigate: (cursor: string | null) => void
}) {
  return <>
    <p><strong>Why flagged:</strong> {detail.reason}</p>
    <p><strong>Evidence limits:</strong> {detail.evidence_gap}</p>
    <p><strong>Suggested action:</strong> {detail.suggested_action}</p>
    <h4>Linked events ({detail.alert.event_count})</h4>
    <ul aria-label="Linked website events">
      {detail.events.map(event => <li key={event.event_id}>
        <time dateTime={event.occurred_at}>{displayTime(event.occurred_at)}</time>
        {' · '}{event.method} {event.route} · HTTP {event.status}
      </li>)}
    </ul>
    {after && <button className="button" type="button" onClick={() => navigate(null)}>First evidence page</button>}
    {detail.next_after &&
      <button className="button" type="button" onClick={() => navigate(detail.next_after)}>Next evidence page</button>}
  </>
}
