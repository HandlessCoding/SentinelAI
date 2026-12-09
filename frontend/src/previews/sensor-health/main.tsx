import { createRoot } from 'react-dom/client'
import { ageSeconds, assessSensor, DEMO_NOW, hasVerifiedCoverage, LIMITS, type Assessment, type SensorSample } from './assessment'
import { scenarios } from './fixtures'
import '../../styles.css'
import './preview.css'

const states: Record<Assessment, { label: string; detail: string; tone: string }> = {
  current: { label: 'Current', detail: 'Flows are arriving and processing is within the preview limit.', tone: 'green' },
  quiet: { label: 'Quiet', detail: 'Verified quiet at this observation point only: zero accepted flows, zero alerts, and no pending records.', tone: 'cyan' },
  behind: { label: 'Falling behind', detail: 'The worker responded, but processing delay exceeds the preview limit.', tone: 'amber' },
  disconnected: { label: 'Disconnected', detail: 'The worker heartbeat is stale. The network link itself is not verified.', tone: 'red' },
  unknown: { label: 'Insufficient evidence', detail: 'Missing, incomplete, or stale observations prevent an assessment.', tone: 'muted' },
}

const duration = (value: number | null) => value === null ? 'Unavailable' : value + ' s'
const count = (value: number | null) => value === null ? 'Unavailable' : value.toLocaleString()

function SensorCard({ name, sample }: { name: string; sample: SensorSample }) {
  const state = states[assessSensor(sample, DEMO_NOW)]
  return <article className="panel health-card" aria-label={name}>
    <h2>{name}</h2>
    <p className={'health-badge health-' + state.tone}>{state.label}</p>
    <p>{state.detail}</p>
    <dl className="health-facts">
      <div><dt>Sample age</dt><dd>{duration(ageSeconds(DEMO_NOW, sample.sampledAt))}</dd></div>
      <div><dt>Heartbeat age at sample</dt><dd>{duration(ageSeconds(sample.sampledAt, sample.heartbeatAt))}</dd></div>
      <div><dt>Processing delay</dt><dd>{duration(sample.processingDelaySeconds)}</dd></div>
      <div><dt>Observation point</dt><dd>{sample.observationPoint}</dd></div>
      <div><dt>Five-minute coverage</dt><dd>{hasVerifiedCoverage(sample) ? 'Verified in fixture' : 'Unverified'}</dd></div>
      <div><dt>Pending records</dt><dd>{count(sample.pendingRecords)}</dd></div>
      <div><dt>Reported flows in window</dt><dd>{count(sample.observedFlows)}</dd></div>
      <div><dt>Reported alerts in window</dt><dd>{count(sample.recentAlerts)}</dd></div>
    </dl>
  </article>
}

function Preview() {
  return <main className="health-shell">
    <header>
      <p className="health-kicker">SENTINELAI / LOCAL PREVIEW</p>
      <h1>Is the sensor quiet or are we missing data?</h1>
      <p>Synthetic examples only. No sensors are connected and no live status is shown.</p>
      <p>Fixed reference: <time dateTime={DEMO_NOW}>{DEMO_NOW}</time></p>
    </header>
    <section className="health-grid" aria-label="Synthetic sensor examples">
      {scenarios.map(({ name, sample }) => <SensorCard key={name} name={name} sample={sample} />)}
    </section>
    <details className="panel health-policy">
      <summary>How these states are assigned</summary>
      <p>A sample older than {LIMITS.snapshot} seconds or without valid evidence is inconclusive.
        A heartbeat older than {LIMITS.heartbeat} seconds is disconnected.
        Processing delay above {LIMITS.processingDelay} seconds means falling behind.
        Quiet requires a complete window of contiguous, finalized receipts for one observation point,
        with zero observed drops, rejected rows, flows, alerts, and pending records.</p>
    </details>
  </main>
}

createRoot(document.getElementById('root')!).render(<Preview />)
