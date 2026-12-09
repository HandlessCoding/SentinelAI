import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { test } from 'node:test'

const appRequire = createRequire(process.env.SENTINEL_HANDOFF_FRONTEND_PACKAGE ??
  new URL('../../frontend/package.json', import.meta.url))
const { JSDOM } = appRequire('jsdom')
const incident = '550e8400-e29b-41d4-a716-446655440001'
const eligible = '550e8400-e29b-41d4-a716-446655440002'
const path = '/api/incidents/' + incident
const html = await readFile(new URL('./index.html', import.meta.url), 'utf8')
const source = await readFile(new URL('./handoff.js', import.meta.url), 'utf8')

test('pasted source details are never sent and attachment requires a new explicit confirmation', async () => {
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'http://127.0.0.1:5173/api/incident-handoff' })
  const { window } = dom
  const by = id => window.document.getElementById(id)
  const calls = []
  const prepared = {
    fixture: 'clock.pe.bin', path: 'do-not-send', observed: ['raw detail'], rea: 'reporter prose',
    checks: [
      { tool: 'capa', outcome: 'match', symbols: ['GetTickCount'], detail: 'raw NAS location' },
      { tool: 'Ghidra', outcome: 'failed', symbols: [], detail: 'diagnostic' },
    ],
  }
  const response = (value, status = 200) => ({ status, ok: status < 400, json: async () => value })
  try {
    window.fetch = async (url, options) => {
      calls.push([url, options])
      if (url === path) return response({ id: incident, title: '<b>Local</b>', alert_ids: [eligible] })
      if (url !== path + '/fixture-reports') throw Error('Unexpected destination')
      return response([], options ? 201 : 200)
    }
    window.eval(source)
    by('incident').value = incident
    by('load').requestSubmit()
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(by('handoff').hidden, false)
    assert.equal(by('target').textContent, '<b>Local</b>')
    assert.equal(by('target').querySelector('b'), null)
    by('alert').value = eligible
    by('report').value = JSON.stringify(prepared)
    by('handoff').requestSubmit()
    assert.equal(calls.filter(([, options]) => options?.method === 'POST').length, 0)
    by('confirmed').checked = true
    by('report').dispatchEvent(new window.Event('input'))
    assert.equal(by('confirmed').checked, false)
    by('confirmed').checked = true
    by('handoff').requestSubmit()
    await new Promise(resolve => setImmediate(resolve))
    const posts = calls.filter(([, options]) => options?.method === 'POST')
    assert.equal(posts.length, 1)
    assert.equal(posts[0][0], path + '/fixture-reports')
    assert.deepEqual(JSON.parse(posts[0][1].body), {
      alert_id: eligible, confirmed: true,
      report: {
        version: 'fixture-static-v1', fixture: 'clock.pe.bin',
        capa: { outcome: 'match', symbol: 'GetTickCount' },
        ghidra: { outcome: 'failed', symbol: null },
      },
    })
    assert.equal(by('confirmed').checked, false)
    assert.match(by('status').textContent, /^Fixture report attached/)
  } finally {
    window.close()
  }
})
