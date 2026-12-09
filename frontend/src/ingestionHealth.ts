import type { TrafficMonitoring } from './api'

type IngestionSource = TrafficMonitoring['sources'][number]
type WorkerHealth = { label: string; pending: number | null; heartbeat: string | null }

function currentHeartbeat(at: string | null) {
  if (!at || !Number.isFinite(Date.parse(at))) return null
  return at
}

function knownPending(bytes: number | null) {
  return bytes !== null && Number.isSafeInteger(bytes) && bytes >= 0 ? bytes : null
}

export function assessIngestionHealth(source: Pick<IngestionSource, 'status' | 'heartbeat_at' | 'backlog_bytes'>): WorkerHealth {
  const heartbeat = currentHeartbeat(source.heartbeat_at)
  const unavailable = { pending: null, heartbeat }
  if (source.status === 'stale') return {
    ...unavailable, label: heartbeat ? 'Worker not reporting' : 'No heartbeat observed',
  }
  if (source.status === 'starting') return { ...unavailable, label: 'Worker starting' }
  if (!heartbeat) return { ...unavailable, label: 'Health unavailable' }
  if (source.status === 'blocked') return { ...unavailable, label: 'Checkpoint blocked' }
  if (source.status === 'waiting') return { ...unavailable, label: 'Waiting for source' }
  if (source.status !== 'ready') return { ...unavailable, label: 'Health unavailable' }
  const pending = knownPending(source.backlog_bytes)
  return { label: pending !== null && pending > 0 ? 'Processing backlog' : 'Worker reporting', pending, heartbeat }
}
