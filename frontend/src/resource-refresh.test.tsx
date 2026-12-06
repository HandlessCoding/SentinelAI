import { act, cleanup, renderHook, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useResource } from './shared'

afterEach(cleanup)

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}

describe('resource revisions', () => {
  it('reloads a stable loader and aborts and ignores the superseded response', async () => {
    const older = deferred<string>()
    const newer = deferred<string>()
    const load = vi.fn<(signal: AbortSignal) => Promise<string>>()
      .mockReturnValueOnce(older.promise)
      .mockReturnValueOnce(newer.promise)
    const { result, rerender } = renderHook(
      ({ revision }) => useResource(load, undefined, revision, false),
      { initialProps: { revision: 0 } },
    )
    rerender({ revision: 1 })
    expect(load).toHaveBeenCalledTimes(2)
    expect(load.mock.calls[0][0].aborted).toBe(true)
    expect(result.current).toEqual({ loading: true, value: undefined, error: undefined })
    await act(async () => { newer.resolve('new data') })
    await act(async () => { older.resolve('stale data') })
    expect(result.current.value).toBe('new data')
  })

  it('can retain the last good value after a failed refresh of the same loader', async () => {
    const load = vi.fn<(signal: AbortSignal) => Promise<string>>()
      .mockResolvedValueOnce('last good value')
      .mockRejectedValueOnce(new Error('offline'))
    const { result, rerender } = renderHook(
      ({ revision }) => useResource(load, undefined, revision),
      { initialProps: { revision: 0 } },
    )
    await waitFor(() => expect(result.current.value).toBe('last good value'))
    rerender({ revision: 1 })
    await waitFor(() => expect(result.current.error).toBe('offline'))
    expect(result.current.value).toBe('last good value')
  })
})
