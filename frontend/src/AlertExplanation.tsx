import type { ScoreExplanation } from './api'
import { percentage } from './shared'

const labels: Record<string, string> = {
  dur: 'Connection duration', proto: 'Protocol', service: 'Service', state: 'Connection state',
  spkts: 'Source packets', dpkts: 'Destination packets', sbytes: 'Source bytes', dbytes: 'Destination bytes',
  rate: 'Packet rate', sttl: 'Source TTL', dttl: 'Destination TTL', sload: 'Source load',
  dload: 'Destination load', sloss: 'Source packet loss', dloss: 'Destination packet loss',
  sinpkt: 'Source packet interval', dinpkt: 'Destination packet interval', sjit: 'Source jitter',
  djit: 'Destination jitter', smean: 'Mean source packet size', dmean: 'Mean destination packet size',
  tcprtt: 'TCP round-trip time', ct_dst_src_ltm: 'Recent connections for this endpoint pair',
  ct_srv_src: 'Recent connections for this source and service',
  ct_srv_dst: 'Recent connections for this destination and service',
}

function points(value: number) {
  const rounded = Math.round(value * 1000) / 10
  return (rounded > 0 ? '+' : '') + rounded.toFixed(1) + ' pp'
}

export function AlertExplanation({ summary }: { summary?: ScoreExplanation | null }) {
  return <section className="alert-explanation" aria-label="Why this score?">
    <h3>Why this score?</h3>
    {summary?.method === 'forest_path_v1' ? <>
      <p>Factors that moved the model score, not proof of an attack. Figures are rounded; pp means percentage points.</p>
      <dl className="facts">
        <div><dt>Model baseline</dt><dd>{percentage(summary.baseline_probability)}</dd></div>
        {summary.factors.map(factor =>
          <div key={factor.feature}><dt title={factor.feature}>{labels[factor.feature] ?? factor.feature}</dt><dd>{points(factor.contribution)}</dd></div>)}
        <div><dt>Other factors combined</dt><dd>{points(summary.other_contribution)}</dd></div>
      </dl>
    </> : <p>Explanation unavailable for this alert.</p>}
  </section>
}
