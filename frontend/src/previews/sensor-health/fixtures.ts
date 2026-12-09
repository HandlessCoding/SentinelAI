import type { CoverageReceipt, SensorSample } from './assessment'

const firstSlot: CoverageReceipt = {
  observationPoint: 'Synthetic interface A',
  startsAt: '2026-12-07T23:54:58Z', endsAt: '2026-12-07T23:57:28Z',
  finalized: true, observedDrops: 0, rejectedRows: 0,
}
const lastSlot: CoverageReceipt = {
  ...firstSlot, startsAt: firstSlot.endsAt, endsAt: '2026-12-07T23:59:58Z',
}

const current: SensorSample = {
  sampledAt: lastSlot.endsAt, heartbeatAt: '2026-12-07T23:59:54Z', inputReady: true,
  processingDelaySeconds: 2, pendingRecords: 1, observationPoint: firstSlot.observationPoint,
  coverage: [firstSlot, lastSlot], observedFlows: 24, recentAlerts: 0,
}
const zero = { ...current, observedFlows: 0, processingDelaySeconds: 0, pendingRecords: 0 }

export const scenarios = [
  { name: 'Analyst lab A', sample: current },
  { name: 'Analyst lab B', sample: zero },
  { name: 'Analyst lab C', sample: { ...current, processingDelaySeconds: 21 } },
  { name: 'Analyst lab D', sample: { ...current, heartbeatAt: '2026-12-07T23:59:22Z' } },
  { name: 'Analyst lab E', sample: { ...current, heartbeatAt: null, coverage: [],
    observedFlows: null, recentAlerts: null, pendingRecords: null, processingDelaySeconds: null } },
  { name: 'Analyst lab F', sample: { ...zero, coverage: [firstSlot] } },
  { name: 'Analyst lab G', sample: { ...zero, pendingRecords: 1 } },
]
