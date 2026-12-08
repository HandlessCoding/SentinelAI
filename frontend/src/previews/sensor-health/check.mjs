import assert from 'node:assert/strict'
import { chromium, expect } from '@playwright/test'

const statuses = ['Current', 'Quiet', 'Falling behind', 'Disconnected', 'Insufficient evidence', 'Insufficient evidence', 'Insufficient evidence']
const browser = await chromium.launch({ channel: 'msedge' })
try {
  for (const width of [390, 1280]) {
    const page = await browser.newPage({ viewport: { width, height: 844 } })
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    page.on('request', request => {
      const url = new URL(request.url())
      if (url.hostname !== '127.0.0.1' || url.pathname.startsWith('/api/')) errors.push(url.href)
    })
    await page.goto('http://127.0.0.1:5194/sensor-health-preview.html')
    await expect(page.getByRole('heading', { name: 'Is the sensor quiet or are we missing data?' })).toBeVisible()
    await expect(page.getByText('No sensors are connected', { exact: false })).toBeVisible()
    const cards = page.getByRole('article')
    await expect(cards).toHaveCount(statuses.length)
    for (const [index, status] of statuses.entries()) {
      await expect(cards.nth(index).getByText(status, { exact: true })).toBeVisible()
    }
    await expect(cards.nth(0).getByText('24', { exact: true })).toBeVisible()
    await expect(cards.nth(0).getByText('0', { exact: true })).toBeVisible()
    await expect(cards.nth(1).getByText('0', { exact: true })).toHaveCount(3)
    await expect(cards.nth(1).getByText('Verified in fixture')).toBeVisible()
    await expect(cards.nth(5).getByText('Unverified')).toBeVisible()
    await expect(cards.nth(6).getByText('Verified in fixture')).toBeVisible()
    await page.getByText('How these states are assigned').click()
    await expect(page.getByText('Quiet requires a complete window', { exact: false })).toBeVisible()
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true)
    assert.deepEqual(errors, [])
    await page.close()
  }
  console.log('Edge desktop and mobile: seven scenarios, zero-traffic distinction, policy disclosure, no overflow or API/external requests.')
} finally {
  await browser.close()
}
