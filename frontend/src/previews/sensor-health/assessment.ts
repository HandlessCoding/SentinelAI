export const DEMO_NOW = '2026-12-08T00:00:00Z'
export const LIMITS = { snapshot: 30, heartbeat: 15, processingDelay: 5, window: 300, receipts: 60 } as const

export interface CoverageReceipt {
  observationPoint: string
  startsAt: string
  endsAt: string
  finalized: boolean
  observedDrops: number | null
  rejectedRows: number | null
}

export interface SensorSample {
  sampledAt: string
  heartbeatAt: string | null
  inputReady: boolean
  processingDelaySeconds: number | null
  pendingRecords: number | null
  observationPoint: string
  coverage: readonly CoverageReceipt[]
  observedFlows: number | null
  recentAlerts: number | null
}

export type Assessment = 'current' | 'quiet' | 'behind' | 'disconnected' | 'unknown'

const isObject = (value: unknown) => typeof value === 'object' && value !== null
const validCount = (value: number | null) => value !== null && Number.isSafeInteger(value) && value >= 0

const utcTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/

function strictUtcMillis(value: unknown) {
  if (typeof value !== 'string' || !utcTimestamp.test(value)) return null
  const millis = Date.parse(value)
  if (!Number.isFinite(millis)) return null
  const canonical = value.length === 20 ? value.slice(0, -1) + '.000Z' : value
  return new Date(millis).toISOString() === canonical ? millis : null
}

export function ageSeconds(now: string, observedAt: string | null) {
  const current = strictUtcMillis(now)
  const observed = strictUtcMillis(observedAt)
  if (current === null || observed === null) return null
  const age = (current - observed) / 1000
  return Number.isFinite(age) && age >= 0 ? age : null
}

function acceptsReceipt(receipt: CoverageReceipt, point: string) {
  return isObject(receipt) && receipt.observationPoint === point
    && receipt.finalized === true && receipt.observedDrops === 0 && receipt.rejectedRows === 0
}

function coveredUntil(receipt: CoverageReceipt, cursor: number, end: number, point: string) {
  if (!acceptsReceipt(receipt, point)) return null
  const start = strictUtcMillis(receipt.startsAt)
  const next = strictUtcMillis(receipt.endsAt)
  if (start !== cursor || next === null || next <= cursor || next > end) return null
  return next
}

// The preview supplies these receipts itself. Any future integration needs a trusted producer.
export function hasVerifiedCoverage(sample: SensorSample) {
  if (!isObject(sample)) return false
  const end = strictUtcMillis(sample.sampledAt)
  const { observationPoint, coverage } = sample
  if (end === null || typeof observationPoint !== 'string' || observationPoint.trim() === ''
    || !Array.isArray(coverage) || coverage.length === 0
    || coverage.length > LIMITS.receipts) return false

  let cursor = end - LIMITS.window * 1000
  for (const receipt of coverage) {
    const next = coveredUntil(receipt, cursor, end, observationPoint)
    if (next === null) return false
    cursor = next
  }
  return cursor === end
}

function hasUsableWindow(sample: SensorSample) {
  return hasVerifiedCoverage(sample) && validCount(sample.observedFlows) && validCount(sample.recentAlerts)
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
  if (sample.inputReady !== true || seconds === null || !Number.isFinite(seconds) || seconds < 0) return null
  return seconds
}

export function assessSensor(sample: SensorSample, now: string): Assessment {
  if (!isObject(sample)) return 'unknown'
  const heartbeatAge = freshSampleHeartbeatAge(sample, now)
  if (heartbeatAge === null) return 'unknown'
  if (heartbeatAge > LIMITS.heartbeat) return 'disconnected'
  const delay = knownProcessingDelay(sample)
  if (delay === null) return 'unknown'
  if (delay > LIMITS.processingDelay) return 'behind'
  if (!hasUsableWindow(sample)) return 'unknown'
  if (sample.observedFlows !== 0) return 'current'
  return delay === 0 && sample.pendingRecords === 0 ? 'quiet' : 'unknown'
}
