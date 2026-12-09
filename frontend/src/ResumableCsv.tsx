import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from './api'
import { message, useResource } from './shared'
import { fingerprintCsv, streamCsvChunks } from './streamCsvChunks'

// Only for viewing completed results again; the upload slot lives on the server.
const resultStorageKey = 'sentinelai:upload-result'

function rememberUpload(id: string) {
  if (id) window.localStorage.setItem(resultStorageKey, id)
  else window.localStorage.removeItem(resultStorageKey)
}

async function sendChunk(id: string, ordinal: number, csv: string, signal: AbortSignal) {
  for (let attempts = 0; ; attempts++) {
    try {
      await api.uploadChunk(id, ordinal, csv, signal)
      return
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 429 || attempts >= 2) throw error
      await new Promise(resolve => setTimeout(resolve, 1000 * (attempts + 1)))
      signal.throwIfAborted()
    }
  }
}

export async function uploadFromCheckpoint(file: File, id: string, signal: AbortSignal, ready: () => void) {
  const fingerprint = await fingerprintCsv(file, signal)
  const checkpoint = await api.createUpload(id, fingerprint, signal)
  if (checkpoint.status !== 'uploading') return
  ready()
  let ordinal = 0
  let prefixRecords = 0
  for await (const { csv, recordCount } of streamCsvChunks(file, signal, checkpoint.chunk_byte_limit)) {
    signal.throwIfAborted()
    if (++ordinal > checkpoint.chunk_count) {
      await sendChunk(id, ordinal, csv, signal)
    } else {
      // Verify the saved boundary without re-sending the original prefix.
      prefixRecords += recordCount
      if (ordinal === checkpoint.chunk_count && prefixRecords !== checkpoint.record_count) {
        throw new Error('The saved upload does not match this CSV chunk layout. No new chunks were sent.')
      }
    }
  }
  if (ordinal < checkpoint.chunk_count) throw new Error('The CSV ends before its saved upload checkpoint.')
  if (!ordinal) throw new Error('Include at least one record below the header.')
  await api.sealUpload(id, ordinal, signal)
}

export function ResumableCsv() {
  const [selectedJob, setSelectedJob] = useState(() => window.localStorage.getItem(resultStorageKey) ?? '')
  const [revision, refresh] = useState(0)
  const active = useResource(api.activeUpload, 1500, revision, false)
  const job = selectedJob || active.value?.job_id || ''
  const [chunk, selectChunk] = useState(1)
  const { progress, result } = useUploadResources(job, chunk)
  const actions = useUploadActions(job, id => {
    rememberUpload(id)
    setSelectedJob(id)
  }, () => {
    selectChunk(1)
    refresh(value => value + 1)
  })
  const current = progress.value
  const notice = [actions.error, progress.error, active.error].find(Boolean)
  return <section className="panel">
    <h2>Resumable CSV analysis</h2>
    <p>Only one upload can be unfinished. Pick the same CSV to resume or discard the upload to start over.</p>
    <UploadControls current={current ?? active.value} waiting={active.loading && !job} actions={actions} />
    <UploadNotice notice={notice} savedJob={selectedJob} progressError={progress.error} dismiss={actions.dismiss} />
    {current && <UploadProgress current={current} chunk={chunk} selectChunk={selectChunk}
      retry={actions.retry} retrying={actions.phase !== 'idle'} />}
    {result.value && <UploadResult value={result.value} />}
  </section>
}

function UploadNotice({ notice, savedJob, progressError, dismiss }: {
  notice?: string; savedJob: string; progressError?: string; dismiss: () => void
}) {
  return <>
    {notice && <p role="alert">{notice}</p>}
    {savedJob && progressError && <button type="button" onClick={dismiss}>Close saved upload view</button>}
  </>
}

function useUploadActions(job: string, selectJob: (job: string) => void, refresh: () => void) {
  const [phase, setPhase] = useState<'idle' | 'fingerprint' | 'upload' | 'discard' | 'retry'>('idle')
  const [error, setError] = useState('')
  const operation = useRef<AbortController | null>(null)
  useEffect(() => () => operation.current?.abort(), [])

  async function run(action: (signal: AbortSignal) => Promise<void>, next: typeof phase) {
    if (operation.current) return
    const controller = new AbortController()
    operation.current = controller
    setPhase(next)
    setError('')
    try { await action(controller.signal) }
    catch (failure) { if (!controller.signal.aborted) setError(message(failure)) }
    finally {
      operation.current = null
      setPhase('idle')
    }
  }

  function upload(file: File) {
    if (!file.size || !file.name.toLowerCase().endsWith('.csv')) {
      setError('Choose a nonempty CSV file.')
      return
    }
    const id = job || crypto.randomUUID()
    void run(signal => uploadFromCheckpoint(file, id, signal, () => {
      selectJob(id)
      setPhase('upload')
    }), 'fingerprint')
  }

  function dismiss() {
    selectJob('')
    setError('')
    refresh()
  }

  function discard() {
    if (!window.confirm('Discard unscored data from this upload? Saved findings and the original CSV are kept.')) return
    void run(async signal => {
      await api.discardUpload(job, signal)
      selectJob(job)
      refresh()
    }, 'discard')
  }
  return {
    error, phase, upload, discard, dismiss,
    pause: () => operation.current?.abort(),
    retry: (ordinal: number) => run(async signal => { await api.retryUploadChunk(job, ordinal, signal) }, 'retry'),
  }
}

function UploadProgress({ current, chunk, selectChunk, retry, retrying }: {
  current: Awaited<ReturnType<typeof api.uploadProgress>>; chunk: number; selectChunk: (ordinal: number) => void
  retry: (ordinal: number) => Promise<void>; retrying: boolean
}) {
  return <>
      <p role="status">{current.record_count.toLocaleString()} records uploaded · {current.scored_records.toLocaleString()} scored
        {current.status === 'sealed' && ' · File received, scoring not finished'}
        {current.status === 'complete' && ' · Upload complete'}
        {current.status === 'discarded' && ' · Upload discarded'}</p>
      {current.failed_chunks.length > 0 && <ul aria-label="Failed chunks">
        {current.failed_chunks.map(ordinal => <li key={ordinal}>
          <button type="button" onClick={() => selectChunk(ordinal)}>Inspect failed chunk {ordinal}</button>{' '}
          <button type="button" disabled={retrying} onClick={() => void retry(ordinal)}>Retry chunk {ordinal}</button>
        </li>)}
      </ul>}
      {current.more_failures && <p>More failed chunks will appear as listed failures are retried.</p>}
      {current.chunk_count > 0 && <label>Result chunk
        <input type="number" min="1" max={current.chunk_count} value={chunk}
          onChange={event => selectChunk(Math.max(1, Math.min(current.chunk_count, Number(event.target.value) || 1)))} />
      </label>}
    </>
}

function UploadResult({ value }: { value: Awaited<ReturnType<typeof api.uploadChunkResult>> }) {
  return <div>
      <p>Records {value.first_record}–{value.first_record + value.record_count - 1} · {value.status}</p>
      {value.failure_code && <p>{value.failure_code === 'model_changed'
        ? 'The scoring model changed during this job.'
        : 'Scoring failed. You can retry this chunk.'}</p>}
      {value.predictions && <FlaggedResults predictions={value.predictions} recordCount={value.record_count} />}
    </div>
}


function FlaggedResults({ predictions, recordCount }: {
  predictions: NonNullable<Awaited<ReturnType<typeof api.uploadChunkResult>>['predictions']>
  recordCount: number
}) {
  const flagged = predictions.filter(prediction => prediction.label === 1)
  return <>
    <p>{flagged.length} suspected attacks across {recordCount} scored records.</p>
    {flagged.some(prediction => prediction.record_number !== undefined) && <ul aria-label="Flagged CSV rows">
      {flagged.map(prediction => prediction.record_number !== undefined && (
        <li key={prediction.record_number}>Data row {prediction.record_number}</li>
      ))}
    </ul>}
  </>
}

function useUploadResources(job: string, chunk: number) {
  const loadProgress = useCallback((signal: AbortSignal) => api.uploadProgress(job, signal), [job])
  const progress = useResource(job ? loadProgress : null, 1500)
  const loadChunk = useCallback((signal: AbortSignal) => api.uploadChunkResult(job, chunk, signal), [job, chunk])
  const result = useResource(job && chunk <= (progress.value?.chunk_count ?? 0) ? loadChunk : null, 1500)
  return { progress, result }
}

function UploadControls({ current, waiting, actions }: {
  current: Awaited<ReturnType<typeof api.activeUpload>> | undefined
  waiting: boolean
  actions: ReturnType<typeof useUploadActions>
}) {
  const { phase, upload } = actions
  const busy = phase !== 'idle'
  const available = !current || current.status === 'uploading'
  return <>
    {available && <label>Choose CSV file
      <input type="file" accept=".csv,text/csv" disabled={busy || waiting}
        onChange={event => {
          const file = event.currentTarget.files?.[0]
          event.currentTarget.value = ''
          if (file) upload(file)
        }} />
    </label>}
    {phase === 'fingerprint' && <p>Checking file identity before upload…</p>}
    <UploadActions status={current?.status} actions={actions} />
  </>
}

function UploadActions({ status, actions }: {
  status?: Awaited<ReturnType<typeof api.uploadProgress>>['status']
  actions: ReturnType<typeof useUploadActions>
}) {
  const { phase, pause, discard, dismiss } = actions
  if (phase === 'fingerprint' || phase === 'upload') {
    return <button type="button" onClick={pause}>Pause upload</button>
  }
  const busy = phase !== 'idle'
  if (status === 'complete' || status === 'discarded') {
    return <button type="button" disabled={busy} onClick={dismiss}>Start another upload</button>
  }
  return status ? <button type="button" disabled={busy} onClick={discard}>Discard upload</button> : null
}
