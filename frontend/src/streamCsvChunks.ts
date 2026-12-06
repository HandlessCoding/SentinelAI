const MAX_BYTES = 2 * 1024 * 1024
const MAX_ROWS = 100
const encoder = new TextEncoder()

function appendRecord(row: string, fragment: string, maxBytes: number) {
  const next = row + fragment
  if (next.length > maxBytes) throw new Error('A CSV record is too large to upload.')
  return next
}

async function* csvRows(file: Blob, signal: AbortSignal, maxBytes: number) {
  const reader = file.stream().pipeThrough(new TextDecoderStream('utf-8', { fatal: true })).getReader()
  let row = ''
  let quoted = false
  try {
    while (true) {
      signal.throwIfAborted()
      const { value, done } = await reader.read()
      if (done) break
      let start = 0
      for (let index = 0; index < value.length; index++) {
        const character = value[index]
        if (character === '"') quoted = !quoted
        if (character !== '\n' || quoted) continue
        row = appendRecord(row, value.slice(start, index + 1), maxBytes)
        yield row
        row = ''
        start = index + 1
      }
      row = appendRecord(row, value.slice(start), maxBytes)
    }
    if (quoted) throw new Error('The CSV ends inside a quoted field.')
    if (row) yield row
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

export async function* streamCsvChunks(file: Blob, signal: AbortSignal, maxBytes = MAX_BYTES) {
  let header = ''
  let headerSize = 0
  let rows: string[] = []
  let size = 0
  for await (const row of csvRows(file, signal, maxBytes)) {
    if (!header) {
      header = row
      headerSize = encoder.encode(row).byteLength
      size = headerSize
      continue
    }
    const rowSize = encoder.encode(row).byteLength
    if (headerSize + rowSize > maxBytes) throw new Error('A CSV record is too large to upload.')
    if (rows.length === MAX_ROWS || size + rowSize > maxBytes) {
      yield { csv: header + rows.join(''), recordCount: rows.length }
      rows = []
      size = headerSize
    }
    rows.push(row)
    size += rowSize
    if (rows.length === MAX_ROWS) {
      yield { csv: header + rows.join(''), recordCount: rows.length }
      rows = []
      size = headerSize
    }
  }
  if (rows.length) yield { csv: header + rows.join(''), recordCount: rows.length }
}

export async function fingerprintCsv(file: Blob, signal: AbortSignal) {
  // A fixed block size makes this independent of the browser's stream chunking.
  const blockSize = 1024 * 1024
  const initial = new TextEncoder().encode('SentinelAI CSV fingerprint v1')
  let state = new Uint8Array(await crypto.subtle.digest('SHA-256', initial))
  for (let offset = 0; offset < file.size; offset += blockSize) {
    signal.throwIfAborted()
    const block = await file.slice(offset, offset + blockSize).arrayBuffer()
    const chained = new Uint8Array(state.length + block.byteLength)
    chained.set(state)
    chained.set(new Uint8Array(block), state.length)
    state = new Uint8Array(await crypto.subtle.digest('SHA-256', chained))
  }
  signal.throwIfAborted()
  return Array.from(state, byte => byte.toString(16).padStart(2, '0')).join('')
}
