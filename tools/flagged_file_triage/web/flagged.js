const form = document.querySelector('form')
const alert = document.querySelector('#alert')
const fixture = document.querySelector('#fixture')
const button = document.querySelector('button')
const status = document.querySelector('#status')
const report = document.querySelector('#report')

function element(tag, text) {
  const item = document.createElement(tag)
  item.textContent = text
  return item
}

function display(result) {
  report.append(element('h2', 'Static evidence: ' + result.fixture))
  for (const check of result.checks) {
    report.append(element('p', check.tool + ': ' + check.outcome + ' — ' + check.detail))
  }
  for (const [name, observations] of [
    ['Observed', result.observed.map(({id, text}) => id + ': ' + text)],
    ['Inferred', result.inferred.map(({text, references}) => text + ' (' + references.join(', ') + ')')],
    ['Unverified', result.unverified],
  ]) {
    report.append(element('h3', name))
    const list = document.createElement('ul')
    for (const text of observations) list.append(element('li', text))
    if (observations.length) report.append(list)
    else report.append(element('p', 'None reported.'))
  }
  const details = document.createElement('details')
  details.append(element('summary', 'View static report JSON'), element('pre', JSON.stringify(result, null, 2)))
  report.append(details)
}

form.addEventListener('change', () => {
  status.textContent = ''
  report.replaceChildren()
})

form.addEventListener('submit', async (event) => {
  event.preventDefault()
  const file = fixture.files[0]
  if (!file || !alert.value || button.disabled) return
  report.replaceChildren()
  if (file.size > 256 * 1024) {
    status.textContent = 'File exceeds the fixture limit.'
    return
  }

  for (const input of [alert, fixture, button]) input.disabled = true
  status.textContent = 'Running local file checks.'
  try {
    const response = await fetch('/checks/' + encodeURIComponent(alert.value), {
      method: 'POST',
      headers: {'Content-Type': 'application/octet-stream'},
      body: file,
    })
    const result = await response.json()
    if (!response.ok) {
      status.textContent = result.detail
      return
    }
    display(result.report)
    if (result.replayed) status.textContent = 'Reopened the previous result; no tools ran again.'
    else if (result.complete) status.textContent = 'File checks complete.'
    else status.textContent = 'One or more checks could not complete. Run them again to retry.'
  } catch {
    status.textContent = 'The local fixture dashboard could not finish these checks.'
  } finally {
    for (const input of [alert, fixture, button]) input.disabled = false
  }
})
