import { expect, test } from 'vitest'
import { ageSeconds, assessSensor, DEMO_NOW, type SensorSample } from './assessment'
import { scenarios } from './fixtures'

const base = scenarios[0].sample
const assess = (changes: Partial<SensorSample>) => assessSensor({ ...base, ...changes }, DEMO_NOW)

test('distinguishes all preview scenarios', () => {
  expect(scenarios.map(({ sample }) => assessSensor(sample, DEMO_NOW)))
    .toEqual(['current', 'quiet', 'behind', 'disconnected', 'unknown', 'unknown', 'unknown'])
})

test('zero alerts is not quiet unless the full window saw zero flows', () => {
  expect(assess({ observedFlows: 7, recentAlerts: 0 })).toBe('current')
  expect(assess({ observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 0, pendingRecords: 0 })).toBe('quiet')
  expect(assess({ observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 2 })).toBe('unknown')
  expect(assess({ observedFlows: 0, recentAlerts: 0, coverage: [], processingDelaySeconds: 0 })).toBe('unknown')
  expect(assess({ observedFlows: 0, recentAlerts: 1 })).toBe('unknown')
})

test('honors the exact heartbeat and processing-delay limits', () => {
  expect(assess({ heartbeatAt: '2026-12-07T23:59:43Z', processingDelaySeconds: 5 })).toBe('current')
  expect(assess({ heartbeatAt: '2026-12-07T23:59:42.999Z' })).toBe('disconnected')
  expect(assess({ processingDelaySeconds: 5.001 })).toBe('behind')
  expect(assessSensor(base, '2026-12-08T00:00:28Z')).toBe('current')
  expect(assessSensor(base, '2026-12-08T00:00:28.001Z')).toBe('unknown')
})

test('uses insufficient evidence for malformed data and inconsistent time order', () => {
  expect(assess({ sampledAt: 'broken' })).toBe('unknown')
  expect(assess({ heartbeatAt: '2026-12-07T23:59:59Z' })).toBe('unknown')
  expect(assess({ heartbeatAt: null })).toBe('unknown')
  expect(assess({ observedFlows: Number.NaN })).toBe('unknown')
  expect(assess({ observedFlows: 0, recentAlerts: null })).toBe('unknown')
  expect(assess({ observedFlows: -1 })).toBe('unknown')
  expect(assess({ processingDelaySeconds: -1 })).toBe('unknown')
  expect(assess({ inputReady: false })).toBe('unknown')
  expect(ageSeconds(DEMO_NOW, '2026-12-08T00:00:01Z')).toBeNull()
})

test('fails closed for gaps, overlaps, missing bounds, scope mismatch, or unsafe receipts', () => {
  const [first, second] = base.coverage
  const incomplete = [
    [],
    [second], [first], [second, first],
    [first, { ...second, startsAt: '2026-12-07T23:57:28.001Z' }],
    [first, { ...second, startsAt: '2026-12-07T23:57:27.999Z' }],
    [first, { ...second, endsAt: '2026-12-08T00:00:00Z' }],
    [first, { ...second, endsAt: '2026-12-07T23:57:28Z' }],
    [first, { ...second, endsAt: 'not-a-time' }],
    [first, { ...second, observationPoint: 'Synthetic interface B' }],
    [first, { ...second, finalized: false }],
    [first, { ...second, observedDrops: 1 }],
    [first, { ...second, observedDrops: null }],
    [first, { ...second, rejectedRows: 1 }],
    [first, { ...second, rejectedRows: null }],
    Array.from({ length: 61 }, () => first),
  ]
  for (const coverage of incomplete) {
    expect(assess({ coverage, observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 0, pendingRecords: 0 }))
      .toBe('unknown')
  }
})

test('requires an explicit zero for pending records even with verified coverage', () => {
  const zeroWindow = { observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 0 }
  expect(assess({ ...zeroWindow, pendingRecords: 0 })).toBe('quiet')
  for (const pendingRecords of [1, null, -1, Number.NaN]) {
    expect(assess({ ...zeroWindow, pendingRecords })).toBe('unknown')
  }
})

test('rejects normalized invalid calendars and noncanonical UTC timestamps', () => {
  expect(ageSeconds('2026-12-01T00:00:00Z', '2026-11-31T00:00:00Z')).toBeNull()
  expect(ageSeconds('2026-12-08T00:00:00Z', '2026-12-08T00:00:00')).toBeNull()
  expect(ageSeconds('2026-12-08T00:00:00Z', '2026-12-08T00:00:00+00:00')).toBeNull()
  expect(ageSeconds('2026-12-08T00:00:00Z', '2026-12-08T00:00:00.000Z')).toBe(0)
  const zero = scenarios[1].sample
  const shifted = {
    ...zero,
    sampledAt: '2026-12-01T00:00:00Z',
    heartbeatAt: '2026-12-01T00:00:00Z',
    coverage: [{
      ...zero.coverage[0], startsAt: '2026-11-30T23:55:00Z', endsAt: '2026-11-31T00:00:00Z',
    }],
  }
  expect(assessSensor(shifted, '2026-12-01T00:00:00Z')).toBe('unknown')
  expect(assessSensor({ ...shifted, coverage: [{ ...shifted.coverage[0], endsAt: shifted.sampledAt }] },
    '2026-12-01T00:00:00Z')).toBe('quiet')
})

test('malformed runtime objects and truthy non-booleans cannot certify quiet', () => {
  const zero = scenarios[1].sample
  const malformed: unknown[] = [
    null, { ...zero, observationPoint: null }, { ...zero, coverage: null },
    { ...zero, coverage: { length: 2 } }, { ...zero, coverage: 'complete' },
    { ...zero, coverage: [null, zero.coverage[1]] }, { ...zero, coverage: [3, zero.coverage[1]] },
    { ...zero, coverage: [{ ...zero.coverage[0], startsAt: 20261130 }, zero.coverage[1]] },
    { ...zero, inputReady: 'false' }, { ...zero, inputReady: 1 },
  ]
  for (const input of malformed) expect(assessSensor(input as SensorSample, DEMO_NOW)).toBe('unknown')
})
