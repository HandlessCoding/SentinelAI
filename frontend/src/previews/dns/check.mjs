import assert from 'node:assert/strict'
import { chromium, expect } from '@playwright/test'

const browser = await chromium.launch({ channel: 'msedge' })
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } })
  const appErrors = []
  const unexpectedRequests = []
  page.on('pageerror', error => appErrors.push(error.message))
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.hostname !== '127.0.0.1' || url.pathname.startsWith('/api/')) unexpectedRequests.push(url.href)
  })
  await page.goto('http://127.0.0.1:5192/dns-preview.html')
  await expect(page.getByRole('heading', { name: 'SentinelAI DNS evidence preview' })).toBeVisible()
  const fixtures = [
    ['matched', 90], ['wrong-capture', 80], ['wrong-uid', 70], ['ambiguous', 60], ['connection-only', 50],
  ]
  for (const [id, score] of fixtures) {
    await page.getByRole('link', { name: id, exact: true }).click()
    const panel = page.getByRole('complementary', { name: 'Alert details' })
    await expect(panel.getByText(score.toFixed(1) + '%', { exact: true })).toBeVisible()
    const evidence = panel.getByRole('region', { name: 'DNS evidence' })
    if (id === 'matched') {
      await expect(evidence.getByText('demo.example', { exact: true })).toHaveCount(1)
      await expect(evidence.getByText('separate.example', { exact: true })).toHaveCount(0)
    } else await expect(evidence).toHaveCount(0)
    await panel.getByRole('link', { name: 'Close alert details' }).click()
    await expect(panel).toHaveCount(0)
  }
  await page.goto('http://127.0.0.1:5192/dns-preview.html#alerts/matched')
  await expect(page.getByRole('region', { name: 'DNS evidence' })).toBeVisible()
  assert.deepEqual(appErrors, [])
  assert.deepEqual(unexpectedRequests, [])
  console.log('Edge: 5 fixture scores, exact-match evidence, invalid matches, deep link, no API or remote requests.')
} finally {
  await browser.close()
}
