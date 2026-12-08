import type { SensorSample } from './assessment'

const current: SensorSample = {
  sampledAt: '2026-12-07T23:59:58Z', heartbeatAt: '2026-12-07T23:59:54Z', inputReady: true,
  processingDelaySeconds: 2, completeWindow: true, observedFlows: 24, recentAlerts: 0,
}

export const scenarios = [
  { name: 'Analyst lab A', sample: current },
  { name: 'Analyst lab B', sample: { ...current, observedFlows: 0, processingDelaySeconds: 0 } },
  { name: 'Analyst lab C', sample: { ...current, processingDelaySeconds: 21 } },
  { name: 'Analyst lab D', sample: { ...current, heartbeatAt: '2026-12-07T23:59:22Z' } },
  { name: 'Analyst lab E', sample: { ...current, heartbeatAt: null, completeWindow: false,
    observedFlows: null, recentAlerts: null, processingDelaySeconds: null } },
  { name: 'Analyst lab F', sample: { ...current, completeWindow: false, observedFlows: 0, processingDelaySeconds: 0 } },
]
