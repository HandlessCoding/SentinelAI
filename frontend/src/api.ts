export type IncidentStatus = 'open' | 'investigating' | 'resolved'
export type AlertStatus = 'unreviewed' | IncidentStatus
export type NetworkRecord = Record<string, unknown>
export const MAX_UPLOAD_RECORDS = 2_500

export interface Alert {
  id: string
  batch_id: string
  record_index: number
  classification: 'suspected_attack'
  attack_probability: number
  model_version: string
  prediction_timestamp: string
  investigation_status: AlertStatus
  incident_id: string | null
}

export interface OverviewSummary {
  total_alerts: number
  unreviewed_alerts: number
  active_incidents: number
  resolved_incidents: number
  trend: { start: string; count: number }[]
  recent_alerts: Alert[]
}

export interface Note {
  id: string
  incident_id: string
  author: string
  text: string
  created_at: string
}

export interface Incident {
  id: string
  title: string
  description: string | null
  status: IncidentStatus
  created_at: string
  updated_at: string
  alert_ids: string[]
  notes: Note[]
}

export interface ModelInfo {
  model_version: string
  expected_feature_count: number
  decision_threshold: number
}

export interface PredictionBatch {
  model_version: string
  decision_threshold: number
  predictions: { label: 0 | 1; classification: 'normal' | 'attack'; attack_probability: number }[]
}

export interface Receipt {
  batch_id: string
  record_count: number
  model_version: string
  decision_threshold: number
  prediction_timestamp: string
  alert_ids: string[]
}

export interface PreparedCsv {
  columns: string[]
  records: Record<string, string>[]
  upload_id: string
  batch_size: number
}

export type ZeekProtocol = 'tcp' | 'udp' | 'icmp' | 'unknown_transport'
export type TrafficSource = 'authorized_lab' | 'authorized_archive' | 'recorded_replay' | 'connected_sensor'

export interface TrafficFlow {
  id: string
  capture_id: string
  source_row: number
  source: TrafficSource
  ingested_at: string | null
  observed_at: string
  proto: ZeekProtocol
  conn_state: string | null
  service: string | null
  orig_host: string | null
  resp_host: string | null
  orig_port: number | null
  resp_port: number | null
  ground_truth: 'benign' | 'attack' | 'unknown'
  finding: { source: 'rule'; code: string; explanation: string } | null
}

export interface TrafficDetail extends TrafficFlow {
  source_file: string | null
  source_offset: number | null
  history: string | null
  duration_ns: string | null
  orig_pkts: string | null
  resp_pkts: string | null
  orig_ip_bytes: string | null
  resp_ip_bytes: string | null
  orig_bytes: string | null
  resp_bytes: string | null
  missed_bytes: string | null
  label_category: string | null
  label_reason: string
  capture: {
    session_id: string; environment_id: string; observation_point: string
    source: TrafficSource; zeek_version: string; imported_at: string
    pcap_sha256: string | null; conn_sha256: string | null; manifest_sha256: string
  }
}

export interface TrafficSummary {
  total_flows: number
  finding_count: number
  protocols: { protocol: ZeekProtocol; count: number }[]
}

export interface TrafficMonitoring {
  recent_flows: number
  recent_findings: number
  protocols: TrafficSummary['protocols']
  sources: {
    capture_id: string
    source: 'recorded_replay' | 'connected_sensor'
    status: 'ready' | 'waiting' | 'blocked' | 'stale' | 'starting'
    backlog_bytes: number | null
    rejected_rows: number
    duplicate_rows: number
    last_error: string | null
    heartbeat_at: string | null
    last_success_at: string | null
    last_ingested_at: string | null
    replay_capture_id: string | null
    replay_conn_sha256: string | null
  }[]
  more_sources: boolean
}

export interface LocalSession {
  required: boolean
  authenticated: boolean
}

export const sessionExpired = 'sentinelai:session-expired'

function notifySessionExpiry(response: Response, path: string, signal?: AbortSignal | null) {
  if (response.status === 401 && !signal?.aborted && !path.startsWith('/auth/')) {
    window.dispatchEvent(new Event(sessionExpired))
  }
}

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const response = await fetch('/api' + path, { ...options, headers })
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    notifySessionExpiry(response, path, options.signal)
    const detail = body?.detail
    throw new ApiError(response.status, typeof detail === 'string' ? detail : `The API returned HTTP ${response.status}.`)
  }
  if (body === null) throw new Error('The API returned an unreadable response.')
  return body as T
}

async function requestSession(path: string, options: RequestInit): Promise<LocalSession> {
  const session = await request<LocalSession>(path, options)
  if (typeof session.required !== 'boolean' || typeof session.authenticated !== 'boolean') {
    throw new Error('The API returned an invalid sign-in status.')
  }
  return session
}

export const batchBody = (records: NetworkRecord[]) => JSON.stringify({ records })

export interface UploadProgress {
  job_id: string
  status: 'uploading' | 'sealed'
  chunk_count: number
  record_count: number
  scored_records: number
  failed_chunks: number[]
  more_failures: boolean
}

export interface UploadChunkResult {
  ordinal: number
  first_record: number
  record_count: number
  status: 'queued' | 'running' | 'succeeded' | 'failed'
  model_version: string | null
  failure_code: string | null
  predictions: PredictionBatch['predictions'] | null
}

const uploadPath = (id: string) => '/upload-jobs/' + encodeURIComponent(id)

export const api = {
  localSession: (signal?: AbortSignal) => requestSession('/auth/session', { signal }),
  signIn: (password: string) => requestSession('/auth/login', { method: 'POST', body: JSON.stringify({ password }) }),
  signOut: () => requestSession('/auth/logout', { method: 'POST' }),
  createUpload: (id: string, sourceDigest: string, signal: AbortSignal) =>
    request(uploadPath(id), { method: 'PUT', body: JSON.stringify({ source_digest: sourceDigest }), signal }),
  uploadChunk: (id: string, ordinal: number, csv: string, signal: AbortSignal) =>
    request(uploadPath(id) + '/csv-chunks/' + ordinal, {
      method: 'PUT', headers: { 'Content-Type': 'text/csv' }, body: csv, signal,
    }),
  sealUpload: (id: string, chunkCount: number, signal: AbortSignal) =>
    request(uploadPath(id) + '/finish', { method: 'PUT', body: JSON.stringify({ chunk_count: chunkCount }), signal }),
  uploadProgress: (id: string, signal: AbortSignal) =>
    request<UploadProgress>(uploadPath(id) + '/progress', { signal }),
  uploadChunkResult: (id: string, ordinal: number, signal: AbortSignal) =>
    request<UploadChunkResult>(uploadPath(id) + '/chunks/' + ordinal, { signal }),
  retryUploadChunk: (id: string, ordinal: number) =>
    request<UploadChunkResult>(uploadPath(id) + '/chunks/' + ordinal + '/retry', { method: 'POST' }),
  health: (signal?: AbortSignal) => request<{ status: 'ok' }>('/health', { signal }),
  model: (signal?: AbortSignal) => request<ModelInfo>('/model/info', { signal }),
  trafficSummary: (signal?: AbortSignal) => request<TrafficSummary>('/traffic/summary', { signal }),
  trafficMonitoring: (signal?: AbortSignal) => request<TrafficMonitoring>('/traffic/monitoring', { signal }),
  trafficFlows: (query: URLSearchParams, signal?: AbortSignal) =>
    request<{ flows: TrafficFlow[]; page_cursor: string; next_cursor: string | null }>('/traffic/flows?' + query, { signal }),
  trafficFlow: (id: string, signal?: AbortSignal) =>
    request<TrafficDetail>('/traffic/flows/' + encodeURIComponent(id), { signal }),
  overview: (signal: AbortSignal) => {
    const now = new Date()
    const query = new URLSearchParams()
    for (let index = -6; index <= 1; index++) {
      const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + index)
      query.append('day_start', midnight.toISOString())
    }
    return request<OverviewSummary>('/overview?' + query, { signal })
  },
  alertPage: (filters: string, cursor: string | null, signal: AbortSignal) => {
    const query = new URLSearchParams(filters)
    if (cursor !== null) query.set('cursor', cursor)
    return request<{ alerts: Alert[]; next_cursor: string | null }>('/alerts/page?' + query, { signal })
  },
  async alerts(signal?: AbortSignal) {
    const alerts = new Map<string, Alert>()
    const seen = new Set<string>()
    let cursor: string | null = null
    for (;;) {
      const query = new URLSearchParams({ limit: '100' })
      if (cursor !== null) query.set('cursor', cursor)
      const page = await request<{ alerts: Alert[]; next_cursor: string | null }>('/alerts/page?' + query, { signal })
      const previousCount = alerts.size
      for (const alert of page.alerts) alerts.set(alert.id, alert)
      if (page.next_cursor === null) return [...alerts.values()]
      if (seen.has(page.next_cursor) || alerts.size === previousCount) {
        throw new Error('Alert pages stopped advancing. Refresh to try again.')
      }
      seen.add(page.next_cursor)
      cursor = page.next_cursor
    }
  },
  alert: (id: string, signal?: AbortSignal) => request<Alert>('/alerts/' + encodeURIComponent(id), { signal }),
  incident: (id: string, signal?: AbortSignal) => request<Incident>('/incidents/' + encodeURIComponent(id), { signal }),
  createIncident: (body: { title: string; description: string | null; alert_ids: string[] }) =>
    request<Incident>('/incidents', { method: 'POST', body: JSON.stringify(body) }),
  updateIncident: (id: string, body: { title: string; description: string | null; status: IncidentStatus }) =>
    request<Incident>('/incidents/' + encodeURIComponent(id), { method: 'PATCH', body: JSON.stringify(body) }),
  addNote: (id: string, body: { author: string; text: string }) =>
    request<Note>('/incidents/' + encodeURIComponent(id) + '/notes', { method: 'POST', body: JSON.stringify(body) }),
  previewCsv: (file: File, signal?: AbortSignal) =>
    request<PreparedCsv>('/csv/preview', {
      method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: file, signal,
    }),
  csvReceipts: (file: File, signal?: AbortSignal) =>
    request<Record<string, Receipt>>('/csv/receipts', {
      method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: file, signal,
    }),
  predict: (records: NetworkRecord[], signal?: AbortSignal) =>
    request<PredictionBatch>('/predict', { method: 'POST', body: batchBody(records), signal }),
  analyze: (records: NetworkRecord[], key: string, signal?: AbortSignal) =>
    request<Receipt>('/analyze', {
      method: 'POST', headers: { 'Idempotency-Key': key }, body: batchBody(records), signal,
    }),
}

export function incidentIds(alerts: Alert[]) {
  return [...new Set(alerts.flatMap(alert => alert.incident_id ? [alert.incident_id] : []))]
}

export function parseRecords(text: string): NetworkRecord[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Enter valid JSON or load the synthetic example.')
  }
  const records = parsed && typeof parsed === 'object' && 'records' in parsed ? parsed.records : parsed
  if (!Array.isArray(records) || records.length < 1 || records.length > MAX_UPLOAD_RECORDS ||
      records.some(record => !record || typeof record !== 'object' || Array.isArray(record))) {
    throw new Error(`Provide an array of 1 to ${MAX_UPLOAD_RECORDS.toLocaleString('en-US')} record objects.`)
  }
  return records
}
