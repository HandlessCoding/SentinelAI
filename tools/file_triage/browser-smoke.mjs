import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'

const edge = process.env.SENTINEL_TRIAGE_BROWSER
if (!edge) throw new Error('Set SENTINEL_TRIAGE_BROWSER to a Chromium executable.')
const origin = 'http://127.0.0.1:5188'
const tempRoot = await realpath(tmpdir())
const profile = await mkdtemp(join(tempRoot, 'sentinel-triage-browser-'))
const browser = spawn(edge, ['--headless=new', '--disable-background-networking',
  '--disable-component-update', '--no-first-run', '--remote-debugging-port=0',
  '--user-data-dir=' + profile, origin], { stdio: 'ignore', windowsHide: true })
let ws
try {
  let port
  for (let attempt = 0; attempt < 80 && !port; attempt += 1) {
    try {
      port = (await readFile(join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0].trim()
    } catch (error) {
      if (error.code !== 'ENOENT') throw error
      await delay(100)
    }
  }
  assert.ok(port, 'browser debugging port')
  const pages = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()
  const page = pages.find((item) => item.type === 'page' && item.url.startsWith(origin))
  assert.ok(page, 'local dashboard tab')
  ws = new WebSocket(page.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true })
    ws.addEventListener('error', reject, { once: true })
  })
  let nextId = 0
  const pending = new Map()
  ws.addEventListener('message', (event) => {
    const msg = JSON.parse(event.data)
    const callbacks = pending.get(msg.id)
    if (!callbacks) return
    pending.delete(msg.id)
    if (msg.error) callbacks.reject(new Error(msg.error.message))
    else callbacks.resolve(msg.result)
  })
  const command = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId
    pending.set(id, { resolve, reject })
    ws.send(JSON.stringify({ id, method, params }))
  })
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await command('Runtime.evaluate', { expression, returnByValue: true })
    assert.ok(!exceptionDetails, expression)
    return result.value
  }
  const poll = async (expression, attempts = 50) => {
    for (let i = 0; i < attempts; i += 1) {
      if (await evaluate(expression)) return
      await delay(100)
    }
    assert.fail(expression)
  }
  await poll("document.querySelector('button')?.textContent === 'Run file checks'")
  const choose = async (path) => {
    const { result } = await command('Runtime.evaluate', { expression: "document.querySelector('#fixture')" })
    assert.ok(result.objectId, 'file picker object')
    await command('DOM.setFileInputFiles', {
      objectId: result.objectId, files: [fileURLToPath(new URL(path, import.meta.url))],
    })
  }
  const expectedTools = process.env.SENTINEL_TRIAGE_SMOKE_TOOLS === '1'
  const expectedReporter = process.env.SENTINEL_TRIAGE_SMOKE_REPORTER === '1'
  for (const [filename, symbol] of [
    ['clock.pe.bin', 'GetTickCount'],
    ['process.pe.bin', 'GetCurrentProcessId'],
    ['constant.pe.bin', null],
  ]) {
    await choose('./fixtures/' + filename)
    assert.equal(await evaluate("document.querySelector('#report').textContent"), '')
    await evaluate("document.querySelector('button').click()")
    await poll("!document.querySelector('button').disabled && !!document.querySelector('#report h2')", 1300)
    const report = await evaluate("document.querySelector('#report').textContent")
    assert.ok(report.includes(filename))
    for (const heading of ['Observed', 'Inferred', 'Unverified']) assert.ok(report.includes(heading))
    for (const tool of ['capa', 'Ghidra']) {
      const outcome = expectedTools ? (symbol ? 'match' : 'no match') : 'unavailable'
      assert.ok(report.includes(tool + ' (' + outcome + ')'), report)
    }
    if (symbol && expectedTools) assert.ok(report.includes('may call ' + symbol))
    else assert.ok(report.includes('No inference from the tracked evidence.'))
    assert.match(report, /does not prove execution/)
    if (!expectedReporter) {
      assert.match(report, /local reporter is not enabled/)
    } else if (symbol && expectedTools) {
      assert.match(report, /Validated reporter findings/)
      assert.match(report, /Validated local reporter findings/)
    } else {
      assert.match(report, /No findings selected/)
      assert.doesNotMatch(report, /Validated reporter findings/)
    }
  }
  await choose('./fixtures/clock.c')
  await evaluate("document.querySelector('button').click()")
  await poll("document.querySelector('#status').textContent.includes('Only the three supplied fixtures')")
  assert.equal(await evaluate("document.querySelector('#report').textContent"), '')
  console.log('Browser passed: all three fixtures, explicit click, report limits, and rejection.')
} finally {
  ws?.close()
  browser.kill()
  if (browser.exitCode === null && browser.signalCode === null) {
    await Promise.race([new Promise((resolve) => browser.once('exit', resolve)), delay(2000)])
  }
  const resolvedProfile = await realpath(profile)
  assert.equal(dirname(resolvedProfile), tempRoot)
  assert.ok(basename(resolvedProfile).startsWith('sentinel-triage-browser-'))
  await rm(resolvedProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
}
