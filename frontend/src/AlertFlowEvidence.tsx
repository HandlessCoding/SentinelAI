import type { FlowEvidence } from './api'

const handshake = (value: boolean | null) =>
  value === null ? 'Unknown' : value ? 'Established' : 'Not established'

export function AlertFlowEvidence({ evidence }: { evidence: FlowEvidence | null }) {
  return (
    <section className="alert-explanation" aria-label="Offline connection evidence">
      <h4>Offline connection evidence</h4>
      {!evidence ? <p>No verified connection evidence for this alert.</p> : (
        <>
          <div><strong>DNS questions observed</strong>
            {evidence.dns_queries.length > 0
              ? <ul>{evidence.dns_queries.map((question) => <li key={question}>{question}</li>)}</ul>
              : <p>None linked.</p>}
          </div>
          <div><strong>TLS handshake</strong>
            {evidence.tls
              ? <p>{evidence.tls.version ?? 'Version unknown'} · {handshake(evidence.tls.established)}</p>
              : <p>None linked.</p>}
          </div>
          <p>A DNS question does not establish resolution. Connection evidence does not change the model score.</p>
        </>
      )}
    </section>
  )
}
