import { useCallback, useEffect, useRef, useState } from 'react'
import { api, ApiError } from './api'
import { message, useResource } from './shared'
import { fingerprintCsv, streamCsvChunks } from './streamCsvChunks'

const storageKey = 'sentinelai:active-upload'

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

export function ResumableCsv() {
  const [job, setJob] = useState(() => window.localStorage.getItem(storageKey) ?? '')
  const [phase, setPhase] = useState<'idle' | 'fingerprint' | 'upload'>('idle')
  const busy = phase !== 'idle'
  const [retrying, setRetrying] = useState(false)
  const [error, setError] = useState('')
  const [chunk, selectChunk] = useState(1)
  const operation = useRef<AbortController | null>(null)
  useEffect(() => () => operation.current?.abort(), [])

  const { progress, result } = useUploadResources(job, chunk)

  async function upload(file: File) {
    if (operation.current) return
    if (!file.size || !file.name.toLowerCase().endsWith('.csv')) {
      setError('Choose a nonempty CSV file.')
      return
    }
    const controller = new AbortController()
    operation.current = controller
    const signal = controller.signal
    const id = job || crypto.randomUUID()
    window.localStorage.setItem(storageKey, id)
    setJob(id)
    setPhase('fingerprint')
    setError('')
    let ordinal = 0
    try {
      const fingerprint = await fingerprintCsv(file, signal)
      await api.createUpload(id, fingerprint, signal)
      setPhase('upload')
      for await (const csv of streamCsvChunks(file, signal)) {
        signal.throwIfAborted()
        await sendChunk(id, ++ordinal, csv, signal)
      }
      if (!ordinal) throw new Error('Include at least one record below the header.')
      await api.sealUpload(id, ordinal, signal)
    } catch (failure) {
      if (!signal.aborted) setError(message(failure))
    } finally {
      operation.current = null
      setPhase('idle')
    }
  }

  async function retry(ordinal: number) {
    setRetrying(true)
    setError('')
    try { await api.retryUploadChunk(job, ordinal) }
    catch (failure) { setError(message(failure)) }
    finally { setRetrying(false) }
  }

  const current = progress.value
  const alert = error || progress.error
  const canForget = !!job && !busy
  return <section className="panel">
    <h2>Resumable CSV analysis</h2>
    <p>Upload a prepared CSV. To resume, choose the same file again.</p>
    <UploadControls phase={phase} busy={busy} canForget={canForget} sealed={current?.status === 'sealed'}
      upload={upload} pause={() => operation.current?.abort()} forget={() => {
        window.localStorage.removeItem(storageKey)
        setJob('')
        selectChunk(1)
        setError('')
      }} />
    {alert && <p role="alert">{alert}</p>}
    {current && <UploadProgress current={current} chunk={chunk} selectChunk={selectChunk} retry={retry} retrying={retrying} />}
    {result.value && <UploadResult value={result.value} />}
  </section>
}


function UploadProgress({ current, chunk, selectChunk, retry, retrying }: {
  current: Awaited<ReturnType<typeof api.uploadProgress>>; chunk: number; selectChunk: (ordinal: number) => void
  retry: (ordinal: number) => Promise<void>; retrying: boolean
}) {
  return <>
      <p role="status">{current.record_count.toLocaleString()} records uploaded · {current.scored_records.toLocaleString()} scored
        {current.status === 'sealed' && ' · Upload complete'}</p>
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
      {value.predictions && <p>{value.predictions.filter(prediction => prediction.label === 1).length} suspected attacks
        across {value.record_count} scored records.</p>}
    </div>
}


function useUploadResources(job: string, chunk: number) {
  const loadProgress = useCallback((signal: AbortSignal) => api.uploadProgress(job, signal), [job])
  const progress = useResource(job ? loadProgress : null, 1500)
  const loadChunk = useCallback((signal: AbortSignal) => api.uploadChunkResult(job, chunk, signal), [job, chunk])
  const result = useResource(job && chunk <= (progress.value?.chunk_count ?? 0) ? loadChunk : null, 1500)
  return { progress, result }
}

function UploadControls({ phase, busy, canForget, sealed, upload, pause, forget }: {
  phase: 'idle' | 'fingerprint' | 'upload'; busy: boolean; canForget: boolean; sealed: boolean
  upload: (file: File) => Promise<void>; pause: () => void; forget: () => void
}) {
  return <>
    <label>Choose CSV file
      <input type="file" accept=".csv,text/csv" disabled={busy || sealed}
        onChange={event => {
          const file = event.currentTarget.files?.[0]
          event.currentTarget.value = ''
          if (file) void upload(file)
        }} />
    </label>
    {phase === 'fingerprint' && <p>Checking file identity before upload…</p>}
    {busy && <button type="button" onClick={pause}>Pause upload</button>}
    {canForget && <button type="button" onClick={forget}>Forget job on this browser</button>}
  </>
}
