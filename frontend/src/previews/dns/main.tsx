import { useSyncExternalStore } from 'react'
import { createRoot } from 'react-dom/client'
import { AlertDetailsContent } from '../../AlertDetailsContent'
import type { AlertDetail } from '../../api'
import { DnsEvidence } from './DnsEvidence'
import fixtureRows from './fixture-output.json'
import '../../styles.css'

type DnsFixture = { id: string; score: number; dns_queries?: string[] }

function subscribe(callback: () => void) {
  window.addEventListener('hashchange', callback)
  return () => window.removeEventListener('hashchange', callback)
}

function getRoute() {
  return window.location.hash
}

function toAlert(row: DnsFixture, index: number): AlertDetail {
  return {
    id: row.id, batch_id: 'synthetic-dns-preview', record_index: index + 1,
    classification: 'suspected_attack', attack_probability: row.score, model_version: 'fixture-score',
    prediction_timestamp: '2026-12-08T00:00:00Z', investigation_status: 'unreviewed', incident_id: null,
  }
}

function DnsPreview() {
  const route = useSyncExternalStore(subscribe, getRoute)
  const selected = fixtureRows.findIndex(row => route === '#alerts/' + row.id)
  const row = fixtureRows[selected]
  return <main className="detail-content">
    <h1>SentinelAI DNS evidence preview</h1>
    <p>Local synthetic fixtures only. No live alerts, database writes, or scoring.</p>
    <nav aria-label="Fixture alerts">
      <ul>{fixtureRows.map(fixture => <li key={fixture.id}>
        <a href={'#alerts/' + fixture.id}>{fixture.id}</a>
      </li>)}</ul>
    </nav>
    {row && <aside className="detail-pane" aria-label="Alert details">
      <div className="panel-heading"><h2>Alert details</h2><a href="#alerts">Close alert details</a></div>
      <AlertDetailsContent alert={toAlert(row, selected)}>
        <DnsEvidence queries={row.dns_queries} />
      </AlertDetailsContent>
    </aside>}
  </main>
}

createRoot(document.getElementById('root')!).render(<DnsPreview />)
