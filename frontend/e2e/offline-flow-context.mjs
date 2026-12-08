import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { chromium } from '@playwright/test'

const ids = JSON.parse(await readFile(process.env.SENTINEL_CONTEXT_RESULT, 'utf8'))
const base = 'http://127.0.0.1:5173'
const browser = await chromium.launch({
  executablePath: process.env.SENTINEL_CONTEXT_EDGE,
  args: ['--disable-background-networking', '--no-proxy-server'],
  timeout: 15_000,
})
try {
  const context = await browser.newContext({ serviceWorkers: 'block' })
  await context.route('**/*', (route) =>
    new URL(route.request().url()).origin === base ? route.continue() : route.abort())
  const page = await context.newPage()
  page.setDefaultTimeout(12_000)
  await page.goto(base + '/#alerts/' + ids.dns, { waitUntil: 'domcontentloaded' })
  assert.equal((await page.request.get(base + '/api/alerts/' + ids.dns)).status(), 401)
  await page.getByLabel('Password', { exact: true }).fill(process.env.SENTINEL_CONTEXT_FIXTURE_PASSWORD)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  const panel = page.getByRole('region', { name: 'Offline connection evidence' })
  await panel.getByText('demo.example', { exact: true }).waitFor()
  await page.goto(base + '/#alerts/' + ids.tls)
  await panel.getByText('TLSv13 · Established', { exact: true }).waitFor()
  assert.equal(await panel.getByText('demo.example').count(), 0)
  await page.goto(base + '/#alerts/' + ids.unlinked)
  await panel.getByText('No verified connection evidence for this alert.', { exact: true }).waitFor()
  await page.keyboard.press('Escape')
  await panel.waitFor({ state: 'hidden' })
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByRole('heading', { name: 'Sign in' }).waitFor()
  assert.equal(await panel.count(), 0)
  console.log('SIGNED_IN_BROWSER_PASS: verified DNS, verified TLS, unrelated alert unavailable, sign-out hides evidence')
} finally {
  await browser.close()
}
