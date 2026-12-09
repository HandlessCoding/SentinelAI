// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { fingerprintCsv, streamCsvChunks } from './streamCsvChunks'

async function read(input: string) {
  const chunks: string[] = []
  for await (const chunk of streamCsvChunks(new Blob([input]), new AbortController().signal)) chunks.push(chunk.csv)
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

it('fingerprints the original file and rejects a same-size change or cancellation', async () => {
  const prefix = 'a'.repeat(1024 * 1024)
  const controller = new AbortController()
  const original = await fingerprintCsv(new Blob([prefix, 'x']), controller.signal)
  expect(original).toMatch(/^[0-9a-f]{64}$/)
  expect(await fingerprintCsv(new Blob([prefix + 'x']), controller.signal)).toBe(original)
  expect(await fingerprintCsv(new Blob([prefix, 'y']), controller.signal)).not.toBe(original)
  controller.abort()
  await expect(fingerprintCsv(new Blob([prefix]), controller.signal)).rejects.toMatchObject({ name: 'AbortError' })
})
