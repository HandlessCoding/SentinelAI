export const DEMO_NOW = '2026-12-08T00:00:00Z'
export const LIMITS = { snapshot: 30, heartbeat: 15, processingDelay: 5 } as const

export interface SensorSample {
  sampledAt: string
  heartbeatAt: string | null
  inputReady: boolean
  processingDelaySeconds: number | null
  completeWindow: boolean
  observedFlows: number | null
  recentAlerts: number | null
}

export type Assessment = 'current' | 'quiet' | 'behind' | 'disconnected' | 'unknown'

export function ageSeconds(now: string, observedAt: string | null) {
  if (!observedAt) return null
  const age = (Date.parse(now) - Date.parse(observedAt)) / 1000
  return Number.isFinite(age) && age >= 0 ? age : null
}

function hasUsableWindow(sample: SensorSample) {
  const count = (value: number | null) => value !== null && Number.isSafeInteger(value) && value >= 0
  return sample.completeWindow && count(sample.observedFlows) && count(sample.recentAlerts)
    && (sample.observedFlows !== 0 || sample.recentAlerts === 0)
}

function freshSampleHeartbeatAge(sample: SensorSample, now: string) {
  const sampledAge = ageSeconds(now, sample.sampledAt)
  const heartbeatAge = ageSeconds(sample.sampledAt, sample.heartbeatAt)
  if (sampledAge === null || sampledAge > LIMITS.snapshot || heartbeatAge === null) return null
  return heartbeatAge
}

function knownProcessingDelay(sample: SensorSample) {
  const seconds = sample.processingDelaySeconds
  if (!sample.inputReady || seconds === null || !Number.isFinite(seconds) || seconds < 0) return null
  return seconds
}

export function assessSensor(sample: SensorSample, now: string): Assessment {
  const heartbeatAge = freshSampleHeartbeatAge(sample, now)
  if (heartbeatAge === null) return 'unknown'
  if (heartbeatAge > LIMITS.heartbeat) return 'disconnected'
  const delay = knownProcessingDelay(sample)
  if (delay === null) return 'unknown'
  if (delay > LIMITS.processingDelay) return 'behind'
  if (!hasUsableWindow(sample)) return 'unknown'
  if (sample.observedFlows !== 0) return 'current'
  return delay === 0 ? 'quiet' : 'unknown'
}
