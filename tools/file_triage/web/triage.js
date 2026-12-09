const form = document.querySelector('form')
const input = document.querySelector('#fixture')
const button = document.querySelector('button')
const status = document.querySelector('#status')
const report = document.querySelector('#report')

const outcomeLabels = {
  match: 'match',
  no_match: 'no match',
  unavailable: 'unavailable',
  failed: 'failed',
}

function addText(tag, text) {
  const element = document.createElement(tag)
  element.textContent = text
  report.append(element)
}

function addSection(title, items, empty) {
  addText('h3', title)
  if (!items.length) {
    addText('p', empty)
    return
  }
  const list = document.createElement('ul')
  for (const text of items) {
    const item = document.createElement('li')
    item.textContent = text
    list.append(item)
  }
  report.append(list)
}

function renderReport(data) {
  addText('h2', 'Static evidence: ' + data.fixture)
  for (const check of data.checks) {
    addText('p', check.tool + ' (' + outcomeLabels[check.outcome] + '): ' + check.detail)
  }
  addSection('Observed', data.observed.map(({ id, text }) => id + ': ' + text),
    'No tracked evidence was reported.')
  addSection('Inferred', data.inferred.map(({ text, references }) => text + ' (' + references.join(', ') + ')'),
    'No inference from the tracked evidence.')
  addSection('Unverified', data.unverified)
  if (data.rea_findings?.length) {
    addSection('Validated reporter findings',
      data.rea_findings.map(({ text, references }) => text + ' (' + references.join(', ') + ')'))
  }
  addText('p', 'Local reporter: ' + data.rea)
}

input.addEventListener('change', () => {
  status.textContent = ''
  report.replaceChildren()
})

form.addEventListener('submit', async (event) => {
  event.preventDefault()
  const file = input.files[0]
  if (!file || button.disabled) return
  report.replaceChildren()
  if (file.size > 256 * 1024) {
    status.textContent = 'File exceeds the 256 KiB fixture limit.'
    return
  }
  input.disabled = true
  button.disabled = true
  status.textContent = 'Running local file checks…'
  try {
    const response = await fetch('/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file,
    })
    const data = await response.json()
    if (!response.ok) {
      status.textContent = data.detail
      return
    }
    renderReport(data)
    status.textContent = data.checks.every((check) => check.status === 'complete')
      ? 'File checks complete.'
      : 'One or more checks could not complete.'
  } catch {
    status.textContent = 'The local dashboard could not finish these checks.'
  } finally {
    input.disabled = false
    button.disabled = false
  }
})
