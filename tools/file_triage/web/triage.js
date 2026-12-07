const form = document.querySelector('form')
const input = document.querySelector('#fixture')
const button = document.querySelector('button')
const status = document.querySelector('#status')
const report = document.querySelector('#report')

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
    const title = document.createElement('h2')
    title.textContent = 'Static evidence'
    report.append(title)
    for (const check of data.checks) {
      const row = document.createElement('p')
      row.textContent = check.tool + ' (' + check.status + '): ' + check.detail
      report.append(row)
    }
    const limit = document.createElement('p')
    limit.textContent = 'Limit: ' + data.limit
    report.append(limit)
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
