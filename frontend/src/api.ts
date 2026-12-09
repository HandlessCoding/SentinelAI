export type IncidentStatus = 'open' | 'investigating' | 'resolved'
export type IncidentFilter = 'active' | 'resolved' | 'all'
export type AlertStatus = 'unreviewed' | IncidentStatus
export type NetworkRecord = Record<string, unknown>
export const MAX_UPLOAD_RECORDS = 2_500

export interface ScoreExplanation {
  method: 'forest_path_v1'
  baseline_probability: number
  factors: { feature: string; contribution: number }[]
  other_contribution: number
}
export interface FlowEvidence {
  dns_queries: string[]
  tls: { version: string | null; established: boolean | null } | null
}

export interface AlertDetail extends Alert {
  offline_flow_evidence?: FlowEvidence | null
  explanation?: ScoreExplanation | null
}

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

export type IncidentSummary = Pick<Incident, 'id' | 'title' | 'status' | 'updated_at'>
export interface IncidentPage {
  incidents: IncidentSummary[]
  next_cursor: string | null
  incomplete?: boolean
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
  constructor(readonly status: number, message: string, readonly detail?: unknown) {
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
    throw new ApiError(response.status, typeof detail === 'string' ? detail : `The API returned HTTP ${response.status}.`, detail)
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

export interface UploadSummary {
  job_id: string
  status: 'uploading' | 'sealed' | 'complete' | 'discarded'
  chunk_count: number
  record_count: number
  chunk_byte_limit: number
}

export interface UploadProgress extends UploadSummary {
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
  predictions: (PredictionBatch['predictions'][number] & { record_number?: number })[] | null
}

const uploadPath = (id: string) => '/upload-jobs/' + encodeURIComponent(id)

async function alertPageUnavailable(error: unknown, signal?: AbortSignal) {
  if (!(error instanceof ApiError)) return false
  if (error.status === 404) return true
  // Older APIs match /alerts/page to /alerts/{alert_id} and reject the UUID.
  if (error.status !== 422 || error.detail !== 'Invalid request fields or parameters.') return false
  try {
    await request<OverviewSummary>('/overview', { signal })
    return false
  } catch (probe) {
    if (probe instanceof ApiError && probe.status === 404) return true
    throw probe
  }
}

async function legacyAlerts(signal?: AbortSignal) {
  const alerts = new Map<string, Alert>()
  for (let offset = 0; ; offset += 100) {
    const rows = await request<Alert[]>(`/alerts?limit=100&offset=${offset}`, { signal })
    const previous = alerts.size
    for (const alert of rows) alerts.set(alert.id, alert)
    if (rows.length < 100) return [...alerts.values()]
    if (alerts.size === previous) throw new Error('Alert pages stopped advancing. Refresh to try again.')
  }
}

function legacyAlertFilter(alert: Alert, query: URLSearchParams) {
  const status = query.get('status')
  const batch = query.get('batch_id')
  const minimum = query.get('min_probability')
  const search = (query.get('q') ?? '').trim().toLowerCase()
  return (!status || alert.investigation_status === status) &&
    (!batch || alert.batch_id === batch) &&
    (minimum === null || alert.attack_probability >= Number(minimum)) &&
    [alert.id, alert.batch_id, alert.model_version, 'suspected attack', alert.investigation_status]
      .some(term => term.toLowerCase().includes(search))
}

function legacyOverview(alerts: Alert[], bounds: Date[]): OverviewSummary {
  const trend = bounds.slice(0, -1).map((start, index) => ({
    start: start.toISOString(),
    count: alerts.filter(alert => {
      const timestamp = new Date(alert.prediction_timestamp)
      return start <= timestamp && timestamp < bounds[index + 1]
    }).length,
  }))
  return {
    total_alerts: alerts.length,
    unreviewed_alerts: alerts.filter(alert => alert.investigation_status === 'unreviewed').length,
    active_incidents: incidentIds(alerts.filter(alert => alert.investigation_status !== 'resolved')).length,
    resolved_incidents: incidentIds(alerts.filter(alert => alert.investigation_status === 'resolved')).length,
    trend,
    recent_alerts: alerts.slice(0, 5),
  }
}

export const api = {
  localSession: (signal?: AbortSignal) => requestSession('/auth/session', { signal }),
  signIn: (password: string) => requestSession('/auth/login', { method: 'POST', body: JSON.stringify({ password }) }),
  signOut: () => requestSession('/auth/logout', { method: 'POST' }),
  async activeUpload(signal: AbortSignal) {
    return (await request<{ upload: UploadSummary | null }>('/upload-jobs/active', { signal })).upload
  },
  discardUpload: (id: string, signal: AbortSignal) =>
    request<UploadSummary>(uploadPath(id) + '/discard', { method: 'POST', signal }),
  createUpload: (id: string, sourceDigest: string, signal: AbortSignal) =>
    request<UploadSummary>(uploadPath(id), {
      method: 'PUT', body: JSON.stringify({ source_digest: sourceDigest, csv_framing: 'v2' }), signal,
    }),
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
  retryUploadChunk: (id: string, ordinal: number, signal?: AbortSignal) =>
    request<UploadChunkResult>(uploadPath(id) + '/chunks/' + ordinal + '/retry', { method: 'POST', signal }),
  health: (signal?: AbortSignal) => request<{ status: 'ok' }>('/health', { signal }),
  model: (signal?: AbortSignal) => request<ModelInfo>('/model/info', { signal }),
  trafficSummary: (signal?: AbortSignal) => request<TrafficSummary>('/traffic/summary', { signal }),
  trafficMonitoring: (signal?: AbortSignal) => request<TrafficMonitoring>('/traffic/monitoring', { signal }),
  trafficFlows: (query: URLSearchParams, signal?: AbortSignal) =>
    request<{ flows: TrafficFlow[]; page_cursor: string; next_cursor: string | null }>('/traffic/flows?' + query, { signal }),
  trafficFlow: (id: string, signal?: AbortSignal) =>
    request<TrafficDetail>('/traffic/flows/' + encodeURIComponent(id), { signal }),
  async overview(signal: AbortSignal) {
    const now = new Date()
    const bounds = Array.from({ length: 8 }, (_, index) =>
      new Date(now.getFullYear(), now.getMonth(), now.getDate() + index - 6))
    const query = new URLSearchParams(bounds.map(day => ['day_start', day.toISOString()]))
    try {
      return await request<OverviewSummary>('/overview?' + query, { signal })
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 404)) throw error
      return legacyOverview(await legacyAlerts(signal), bounds)
    }
  },
  async alertPage(filters: string, cursor: string | null, signal?: AbortSignal) {
    const query = new URLSearchParams(filters)
    if (cursor !== null) query.set('cursor', cursor)
    try {
      return await request<{ alerts: Alert[]; next_cursor: string | null }>('/alerts/page?' + query, { signal })
    } catch (error) {
      if (cursor !== null || !await alertPageUnavailable(error, signal)) throw error
      const alerts = await legacyAlerts(signal)
      return { alerts: alerts.filter(alert => legacyAlertFilter(alert, query)), next_cursor: null }
    }
  },
  async alerts(signal?: AbortSignal, unreviewedOnly = false) {
    const alerts = new Map<string, Alert>()
    const seen = new Set<string>()
    let cursor: string | null = null
    for (;;) {
      const page = await api.alertPage(unreviewedOnly ? 'limit=100&status=unreviewed' : 'limit=100', cursor, signal)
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
  alert: (id: string, signal?: AbortSignal) => request<AlertDetail>('/alerts/' + encodeURIComponent(id), { signal }),
  async incidentPage(status: IncidentFilter, cursor: string | null, signal?: AbortSignal): Promise<IncidentPage> {
    const query = new URLSearchParams({ status })
    if (cursor !== null) query.set('cursor', cursor)
    try {
      return await request<IncidentPage>('/incidents?' + query, { signal })
    } catch (error) {
      // Before the queue, this collection path only accepted POST.
      if (cursor !== null || !(error instanceof ApiError && error.status === 405)) throw error
      const alerts = (await api.alerts(signal)).filter(item =>
        status === 'all' || (item.investigation_status === 'resolved') === (status === 'resolved'))
      const result = await Promise.allSettled(incidentIds(alerts).map(id => api.incident(id, signal)))
      const incidents = result.flatMap(item => item.status === 'fulfilled' &&
        (status === 'all' || (item.value.status === 'resolved') === (status === 'resolved')) ? [item.value] : [])
      incidents.sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || a.id.localeCompare(b.id))
      return { incidents, next_cursor: null, incomplete: result.some(item => item.status === 'rejected') }
    }
  },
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
