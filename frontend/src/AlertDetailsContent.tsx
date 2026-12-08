import { ShieldAlert } from 'lucide-react'
import type { ReactNode } from 'react'
import type { AlertDetail } from './api'
import { AlertExplanation } from './AlertExplanation'
import { AlertFlowEvidence } from './AlertFlowEvidence'
import { dateTime, percentage, Status } from './shared'

export function AlertDetailsContent({ alert, children }: { alert: AlertDetail; children?: ReactNode }) {
  return <div className="detail-content">
    <div className="detail-summary">
      <span className="signal-icon"><ShieldAlert size={22} /></span>
      <div><h3>Suspected attack</h3><Status status={alert.investigation_status} /></div>
    </div>
    <dl className="facts">
      <div><dt>Attack probability</dt><dd>{percentage(alert.attack_probability)}</dd></div>
      <div><dt>Detected</dt><dd>{dateTime(alert.prediction_timestamp)}</dd></div>
      <div><dt>Model</dt><dd>{alert.model_version}</dd></div>
      <div><dt>Record index</dt><dd>{alert.record_index}</dd></div>
      <div><dt>Batch ID</dt><dd className="mono">{alert.batch_id}</dd></div>
      <div><dt>Alert ID</dt><dd className="mono">{alert.id}</dd></div>
    </dl>
    <AlertExplanation summary={alert.explanation} />
    {alert.offline_flow_evidence !== undefined && <AlertFlowEvidence evidence={alert.offline_flow_evidence} />}
    {children}
  </div>
}
