import { expect, test } from 'vitest'
import { ageSeconds, assessSensor, DEMO_NOW, type SensorSample } from './assessment'
import { scenarios } from './fixtures'

const base = scenarios[0].sample
const assess = (changes: Partial<SensorSample>) => assessSensor({ ...base, ...changes }, DEMO_NOW)

test('distinguishes all preview scenarios', () => {
  expect(scenarios.map(({ sample }) => assessSensor(sample, DEMO_NOW)))
    .toEqual(['current', 'quiet', 'behind', 'disconnected', 'unknown', 'unknown'])
})

test('zero alerts is not quiet unless the full window saw zero flows', () => {
  expect(assess({ observedFlows: 7, recentAlerts: 0 })).toBe('current')
  expect(assess({ observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 0 })).toBe('quiet')
  expect(assess({ observedFlows: 0, recentAlerts: 0, processingDelaySeconds: 2 })).toBe('unknown')
  expect(assess({ observedFlows: 0, recentAlerts: 0, completeWindow: false, processingDelaySeconds: 0 })).toBe('unknown')
  expect(assess({ observedFlows: 0, recentAlerts: 1 })).toBe('unknown')
})

test('honors the exact heartbeat and processing-delay limits', () => {
  expect(assess({ heartbeatAt: '2026-12-07T23:59:43Z', processingDelaySeconds: 5 })).toBe('current')
  expect(assess({ heartbeatAt: '2026-12-07T23:59:42.999Z' })).toBe('disconnected')
  expect(assess({ processingDelaySeconds: 5.001 })).toBe('behind')
  expect(assess({ heartbeatAt: '2026-12-07T23:59:30Z', sampledAt: '2026-12-07T23:59:30Z' }))
    .toBe('current')
  expect(assess({ heartbeatAt: '2026-12-07T23:59:29.999Z', sampledAt: '2026-12-07T23:59:29.999Z' }))
    .toBe('unknown')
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
