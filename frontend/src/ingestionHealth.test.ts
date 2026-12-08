import { describe, expect, it } from 'vitest'
import { assessIngestionHealth } from './ingestionHealth'

const heartbeat_at = '2026-12-08T10:30:00Z'

describe('ingestion health from existing telemetry', () => {
  it('distinguishes a measured backlog from a reporting worker and unavailable byte data', () => {
    expect(assessIngestionHealth({ status: 'ready', heartbeat_at, backlog_bytes: 16 }))
      .toEqual({ label: 'Processing backlog', pending: 16, heartbeat: heartbeat_at })
    expect(assessIngestionHealth({ status: 'ready', heartbeat_at, backlog_bytes: 0 }))
      .toEqual({ label: 'Worker reporting', pending: 0, heartbeat: heartbeat_at })
    expect(assessIngestionHealth({ status: 'ready', heartbeat_at, backlog_bytes: -1 }).pending).toBeNull()
  })

  it('never reuses stale pending data and distinguishes missing from stale heartbeat', () => {
    expect(assessIngestionHealth({ status: 'stale', heartbeat_at, backlog_bytes: 0 }))
      .toEqual({ label: 'Worker not reporting', pending: null, heartbeat: heartbeat_at })
    expect(assessIngestionHealth({ status: 'stale', heartbeat_at: null, backlog_bytes: 0 }))
      .toEqual({ label: 'No heartbeat observed', pending: null, heartbeat: null })
    expect(assessIngestionHealth({ status: 'ready', heartbeat_at: 'not-a-date', backlog_bytes: 0 }))
      .toEqual({ label: 'Health unavailable', pending: null, heartbeat: null })
  })

  it.each([
    ['starting', 'Worker starting'], ['waiting', 'Waiting for source'], ['blocked', 'Checkpoint blocked'],
  ] as const)('labels %s without implying that input can drain', (status, label) => {
    expect(assessIngestionHealth({ status, heartbeat_at, backlog_bytes: 64 }))
      .toEqual({ label, pending: null, heartbeat: heartbeat_at })
  })
})
