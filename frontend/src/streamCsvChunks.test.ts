// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { streamCsvChunks } from './streamCsvChunks'

async function read(input: string) {
  const chunks: string[] = []
  for await (const chunk of streamCsvChunks(new Blob([input]), new AbortController().signal)) chunks.push(chunk)
  return chunks
}

describe('streamCsvChunks', () => {
  it('starts batching before the end and repeats the header', async () => {
    const input = 'value\r\n' + 'simple\r\n'.repeat(100) + '"quoted\nline, with ""quotes"""'
    expect(await read(input)).toEqual([
      'value\r\n' + 'simple\r\n'.repeat(100),
      'value\r\n"quoted\nline, with ""quotes"""',
    ])
  })

  it('splits on UTF-8 size and rejects an oversized single row', async () => {
    const row = 'é'.repeat(600_000) + '\n'
    expect(await read('value\n' + row + row)).toEqual(['value\n' + row, 'value\n' + row])
    await expect(read('value\n' + 'é'.repeat(1_100_000))).rejects.toThrow('too large')
  })

  it('rejects malformed end of file and respects cancellation', async () => {
    await expect(read('value\n"unfinished')).rejects.toThrow('quoted field')
    const controller = new AbortController()
    controller.abort()
    const iterator = streamCsvChunks(new Blob(['value\nexample']), controller.signal)
    await expect(iterator.next()).rejects.toMatchObject({ name: 'AbortError' })
  })
})
