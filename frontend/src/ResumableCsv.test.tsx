import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ResumableCsv, uploadFromCheckpoint } from './ResumableCsv'
import { api, type UploadSummary } from './api'

vi.mock('./streamCsvChunks', () => ({
  fingerprintCsv: vi.fn(async () => 'fixture-digest'),
  streamCsvChunks: vi.fn(async function* () {
    for (let ordinal = 1; ordinal <= 50; ordinal++) yield { csv: `csv-${ordinal}`, recordCount: 100 }
  }),
}))

const summary: UploadSummary = {
  job_id: 'saved-job', status: 'uploading', chunk_count: 30, record_count: 3000,
  chunk_byte_limit: 10 * 1024 * 1024,
}

beforeEach(() => {
  const values = new Map<string, string>()
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => values.set(key, value),
    removeItem: (key: string) => values.delete(key),
  })
})
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

describe('Rule 2 resumable CSV screen', () => {
  it('uploads chunks 31–50, never resends 1–30, and seals the full file count', async () => {
    const claim = vi.spyOn(api, 'createUpload').mockResolvedValue(summary)
    const send = vi.spyOn(api, 'uploadChunk').mockResolvedValue(undefined)
    const seal = vi.spyOn(api, 'sealUpload').mockResolvedValue(undefined)
    const signal = new AbortController().signal
    await uploadFromCheckpoint(new File(['csv'], 'fixture.csv'), summary.job_id, signal, vi.fn())
    expect(claim).toHaveBeenCalledWith(summary.job_id, 'fixture-digest', signal)
    expect(send.mock.calls.map(([, number]) => number)).toEqual(Array.from({ length: 20 }, (_, i) => 31 + i))
    expect(send).toHaveBeenLastCalledWith(summary.job_id, 50, 'csv-50', signal)
    expect(seal).toHaveBeenCalledWith(summary.job_id, 50, signal)
  })

  it('does not send or seal anything if the saved prefix row count does not match', async () => {
    vi.spyOn(api, 'createUpload').mockResolvedValue({ ...summary, record_count: 2999 })
    const send = vi.spyOn(api, 'uploadChunk')
    const seal = vi.spyOn(api, 'sealUpload')
    const signal = new AbortController().signal
    await expect(uploadFromCheckpoint(new File(['csv'], 'fixture.csv'), summary.job_id, signal, vi.fn()))
      .rejects.toThrow('does not match this CSV chunk layout')
    expect(send).not.toHaveBeenCalled()
    expect(seal).not.toHaveBeenCalled()
  })

  it('finds a paused job from the server and requires confirmation before discarding', async () => {
    let discarded = false
    vi.spyOn(api, 'activeUpload').mockImplementation(async () => discarded ? null : summary)
    vi.spyOn(api, 'uploadProgress').mockImplementation(async () => ({
      ...summary, status: discarded ? 'discarded' : 'uploading', scored_records: 100,
      failed_chunks: [], more_failures: false,
    }))
    vi.spyOn(api, 'uploadChunkResult').mockResolvedValue({
      ordinal: 1, first_record: 1, record_count: 100, status: 'succeeded',
      model_version: 'fixture', failure_code: null, predictions: [],
    })
    const discard = vi.spyOn(api, 'discardUpload').mockImplementation(async () => {
      discarded = true
      return { ...summary, status: 'discarded' }
    })
    const confirm = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true)
    render(<ResumableCsv />)
    const button = await screen.findByRole('button', { name: 'Discard upload' })
    fireEvent.click(button)
    expect(discard).not.toHaveBeenCalled()
    fireEvent.click(button)
    await waitFor(() => expect(discard).toHaveBeenCalledWith('saved-job', expect.any(AbortSignal)))
    expect(confirm).toHaveBeenCalledTimes(2)
  })
})
