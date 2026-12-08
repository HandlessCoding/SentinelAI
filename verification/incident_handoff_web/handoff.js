const instance = (id) => document.getElementById(id)
const load = instance('load')
const handoff = instance('handoff')
const status = instance('status')
const alert = instance('alert')
const confirmed = instance('confirmed')
const attach = instance('attach')
const saved = instance('saved')
const report = instance('report')
const incidentField = instance('incident')
const fixtures = ['clock.pe.bin', 'process.pe.bin', 'constant.pe.bin']
const outcomes = ['match', 'no_match', 'unavailable', 'failed']
const symbols = ['GetTickCount', 'GetCurrentProcessId']
let incident = null
let generation = 0

function scopedCheck(checks, tool) {
  const matching = checks.filter((item) => item?.tool?.toLowerCase() === tool)
  if (matching.length !== 1 || !outcomes.includes(matching[0].outcome)) throw Error('Invalid fixture tool result.')
  const { outcome } = matching[0]
  const names = matching[0].symbols
  if (!Array.isArray(names) || names.length !== (outcome === 'match' ? 1 : 0) ||
      (names.length === 1 && !symbols.includes(names[0]))) throw Error('Invalid tracked fixture symbol.')
  return { outcome, symbol: names[0] ?? null }
}

function projectReport(raw) {
  let input
  try { input = JSON.parse(raw) } catch { throw Error('Paste a valid JSON fixture report.') }
  if (!fixtures.includes(input?.fixture) || !Array.isArray(input.checks) || input.checks.length !== 2) {
    throw Error('Use an already-generated report for an approved fixture.')
  }
  return {
    version: 'fixture-static-v1', fixture: input.fixture,
    capa: scopedCheck(input.checks, 'capa'), ghidra: scopedCheck(input.checks, 'ghidra'),
  }
}

async function api(path, options) {
  const response = await fetch('/api' + path, options)
  if (response.status === 401) throw Error('Sign in on the local SentinelAI dashboard and try again.')
  if (response.status === 404) throw Error('The incident or local handoff endpoint was not found.')
  if (response.status === 409) throw Error('Select an alert that still belongs to this incident.')
  if (response.status === 422) throw Error('The report or confirmation did not meet the local requirements.')
  if (!response.ok) throw Error('The local handoff service could not complete the request.')
  return response.json()
}

function showReports(rows) {
  saved.replaceChildren()
  if (!rows.length) rows = [null]
  for (const row of rows) {
    const item = document.createElement('li')
    item.textContent = row ? [
      row.report.fixture, 'Alert ' + row.alert_id, 'capa: ' + row.report.capa.outcome,
      'Ghidra: ' + row.report.ghidra.outcome, row.attached_by, row.attached_at,
    ].join(' · ') : 'No fixture reports attached.'
    saved.append(item)
  }
}

load.addEventListener('submit', async (event) => {
  event.preventDefault()
  const version = ++generation
  incident = null
  handoff.hidden = true
  saved.replaceChildren()
  confirmed.checked = false
  status.textContent = 'Loading incident…'
  const path = '/incidents/' + encodeURIComponent(incidentField.value.trim())
  try {
    const [result, rows] = await Promise.all([api(path), api(path + '/fixture-reports')])
    if (version !== generation) return
    incident = result.id
    instance('target').textContent = result.title
    alert.replaceChildren(new Option('Choose a flagged alert', ''))
    for (const id of result.alert_ids) alert.add(new Option(id, id))
    handoff.hidden = result.alert_ids.length === 0
    showReports(rows)
    status.textContent = handoff.hidden ? 'This incident has no flagged alert to attach a report to.' : 'Select a flagged alert and explicitly confirm the attachment.'
  } catch (error) {
    if (version === generation) status.textContent = error.message
  }
})

for (const control of [alert, report]) control.addEventListener('input', () => { confirmed.checked = false })

handoff.addEventListener('submit', async (event) => {
  event.preventDefault()
  if (!incident || !alert.value || !confirmed.checked || attach.disabled) return
  const version = generation
  const path = '/incidents/' + encodeURIComponent(incident) + '/fixture-reports'
  attach.disabled = true
  try {
    const reportSummary = projectReport(report.value)
    await api(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: alert.value, confirmed: true, report: reportSummary }),
    })
    if (version !== generation) return
    confirmed.checked = false
    status.textContent = 'Fixture report attached to the selected alert.'
    const rows = await api(path)
    if (version === generation) showReports(rows)
  } catch (error) {
    if (version === generation) status.textContent = error.message
  } finally {
    attach.disabled = false
  }
})

const start = new URLSearchParams(location.search).get('incident')
if (start && start.length === 36) {
  incidentField.value = start
  load.requestSubmit()
}
