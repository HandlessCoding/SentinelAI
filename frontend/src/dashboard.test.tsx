import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { Analyze } from './Analyze'
import { Alerts, Overview } from './Alerts'
import { Investigations } from './Investigations'
import { api, parseRecords, type Alert, type Incident } from './api'

const first: Alert = {
  id: 'a0000001-0000-0000-0000-000000000000', batch_id: 'batch-found', record_index: 0,
  classification: 'suspected_attack', attack_probability: .91, model_version: 'model-1',
  prediction_timestamp: '2026-11-21T12:00:00Z', investigation_status: 'unreviewed', incident_id: null,
}
const second: Alert = {
  ...first, id: 'a0000002-0000-0000-0000-000000000000', batch_id: 'other-batch',
  attack_probability: .75, investigation_status: 'open', incident_id: 'incident-1',
}
const incident: Incident = {
  id: 'incident-1', title: 'Test incident', description: 'Context', status: 'open',
  created_at: '2026-11-21T12:00:00Z', updated_at: '2026-11-21T12:00:00Z',
  alert_ids: [second.id], notes: [],
}
const emptyOverview = { total_alerts: 0, unreviewed_alerts: 0, active_incidents: 0, resolved_incidents: 0,
  trend: Array.from({ length: 7 }, (_, i) => ({ start: new Date(Date.UTC(2026, 11, i + 1, 12)).toISOString(), count: 0 })),
  recent_alerts: [] }
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })

beforeEach(() => { window.location.hash = '#overview' })
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('dashboard', () => {
  it('offers back to top after a viewport of scrolling without leaving the current dashboard route', async () => {
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      if (path === '/api/auth/session') return json({ required: false, authenticated: false })
      if (path.startsWith('/api/alerts/page?')) return json({ alerts: [], next_cursor: null })
      if (path === `/api/alerts/${first.id}`) return json(first)
      return json({ status: 'ok', model_version: 'model-1' })
    }))
    vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: true })))
    const scrollTo = vi.fn()
    vi.stubGlobal('scrollTo', scrollTo)
    window.location.hash = '#alerts'
    vi.stubGlobal('scrollY', 0)
    render(<App />)
    const heading = await screen.findByRole('heading', { name: 'Alerts' })
    expect(screen.queryByRole('button', { name: 'Back to top' })).toBeNull()

    vi.stubGlobal('scrollY', window.innerHeight)
    act(() => { window.dispatchEvent(new Event('scroll')) })
    fireEvent.click(screen.getByRole('button', { name: 'Back to top' }))
    expect(scrollTo).toHaveBeenCalledWith({ top: 0, behavior: 'instant' })
    expect(document.activeElement).toBe(heading)
    expect(window.location.hash).toBe('#alerts')

    act(() => {
      window.location.hash = `#alerts/${first.id}`
      window.dispatchEvent(new Event('hashchange'))
    })
    expect(await screen.findByRole('complementary', { name: 'Alert details' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Back to top' })).toBeNull()

    act(() => {
      window.location.hash = '#alerts'
      window.dispatchEvent(new Event('hashchange'))
    })
    expect(screen.getByRole('button', { name: 'Back to top' })).toBeTruthy()
    vi.stubGlobal('scrollY', 0)
    act(() => { window.dispatchEvent(new Event('scroll')) })
    expect(screen.queryByRole('button', { name: 'Back to top' })).toBeNull()
  })

  it('keeps alert workflows available during a frontend-first rollout', async () => {
    const fetcher = vi.fn(async (path: string) => {
      if (path === '/api/overview' || path.startsWith('/api/overview?')) return json({ detail: 'Not Found' }, 404)
      if (path.startsWith('/api/alerts/page?')) {
        return json({ detail: 'Invalid request fields or parameters.' }, 422)
      }
      if (path === '/api/alerts?limit=100&offset=0') return json([first, second])
      throw new Error(`Unexpected request: ${path}`)
    })
    vi.stubGlobal('fetch', fetcher)
    const signal = new AbortController().signal
    expect(await api.overview(signal)).toMatchObject({
      total_alerts: 2, unreviewed_alerts: 1, active_incidents: 1, recent_alerts: [first, second],
    })
    expect(await api.alertPage('q=other-batch', null, signal)).toEqual({ alerts: [second], next_cursor: null })
    expect(await api.alerts(signal)).toEqual([first, second])
    const callCount = fetcher.mock.calls.length
    await expect(api.alertPage('', 'invalid-cursor', signal)).rejects.toMatchObject({ status: 422 })
    expect(fetcher).toHaveBeenCalledTimes(callCount + 1)
  })

  it.each([true, false])('renders alert explanations with a compatible missing state (%s)', async (available) => {
    const alert = available ? {
      ...first, explanation: {
        method: 'forest_path_v1', baseline_probability: .50, other_contribution: -.01,
        factors: [{ feature: 'spkts', contribution: .45 }, { feature: 'dur', contribution: -.03 }],
      },
    } : first
    vi.stubGlobal('fetch', vi.fn(async (path: string) =>
      path.startsWith('/api/alerts/page?') ? json({ alerts: [first], next_cursor: null }) : json(alert)))
    render(<Alerts selected={first.id} revision={0} />)
    const panel = await screen.findByRole('region', { name: 'Why this score?' })
    if (available) {
      expect(within(panel).getByText('+45.0 pp')).toBeTruthy()
      expect(within(panel).getByText('-3.0 pp')).toBeTruthy()
      expect(within(panel).getByText('50.0%')).toBeTruthy()
    } else {
      expect(within(panel).getByText('Explanation unavailable for this alert.')).toBeTruthy()
    }
    expect(screen.getByRole('link', { name: 'Create incident' })).toBeTruthy()
  })

  it('preserves validation errors from the current API', async () => {
    const fetcher = vi.fn(async (path: string) => path === '/api/overview'
      ? json(emptyOverview)
      : json({ detail: 'Invalid request fields or parameters.' }, 422))
    vi.stubGlobal('fetch', fetcher)
    await expect(api.alertPage('min_probability=bad', null)).rejects.toMatchObject({ status: 422 })
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual([
      '/api/alerts/page?min_probability=bad', '/api/overview',
    ])
  })

  it('loads protected views only after sign-in and removes them after sign-out', async () => {
    let authenticated = false
    const fetcher = vi.fn(async (path: string, options?: RequestInit) => {
      if (path === '/api/auth/login') {
        expect(options?.body).toBe(JSON.stringify({ password: 'fixture password' }))
        authenticated = true
      }
      if (path === '/api/auth/logout') authenticated = false
      if (path.startsWith('/api/auth/')) return json({ required: true, authenticated })
      if (path.startsWith('/api/overview?')) return json(emptyOverview)
      if (path.startsWith('/api/alerts/page?')) return json({ alerts: [], next_cursor: null })
      return json({ status: 'ok', model_version: 'model-1' })
    })
    vi.stubGlobal('fetch', fetcher)
    render(<App />)
    fireEvent.change(await screen.findByLabelText('Password', { exact: true }), { target: { value: 'fixture password' } })
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual(['/api/auth/session'])
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Security overview' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Security overview' })).toBeNull()
  })

  it('keeps the incident edit form populated and retries a failed save with the same values', async () => {
    const fetcher = vi.fn(async (path: string, init?: RequestInit) => {
      if (path.startsWith('/api/incidents?')) return json({ incidents: [incident], next_cursor: null })
      if (init?.method === 'PATCH') return json({ detail: 'Could not save right now.' }, 503)
      return json(incident)
    })
    vi.stubGlobal('fetch', fetcher)
    const change = vi.fn()
    render(<Investigations selected={incident.id} mode="incidents" revision={0} change={change} />)
    const title = await screen.findByRole<HTMLInputElement>('textbox', { name: 'Title' })
    expect(title.value).toBe(incident.title)
    const description = screen.getByRole<HTMLTextAreaElement>('textbox', { name: 'Description' })
    expect(description.value).toBe(incident.description)
    const status = screen.getByRole<HTMLSelectElement>('combobox', { name: 'Status' })
    expect(status.value).toBe('open')
    fireEvent.change(title, { target: { value: '  Checked incident  ' } })
    fireEvent.change(description, { target: { value: '  ' } })
    fireEvent.change(status, { target: { value: 'resolved' } })
    const save = screen.getByRole<HTMLButtonElement>('button', { name: 'Save changes' })
    fireEvent.click(save)
    expect((await screen.findByRole('alert')).textContent).toBe('Could not save right now.')
    expect(title.value).toBe('  Checked incident  ')
    expect(change).not.toHaveBeenCalled()

    fetcher.mockImplementation(async () => json({ ...incident, status: 'resolved' }))
    fireEvent.click(save)
    expect((await screen.findByRole('status')).textContent).toBe('Incident updated.')
    expect(change).toHaveBeenCalledOnce()
    const edits = fetcher.mock.calls.filter(([, init]) => init?.method === 'PATCH')
    expect(edits.map(([path, init]) => [path, JSON.parse(String(init?.body))])).toEqual([
      ['/api/incidents/incident-1', { title: 'Checked incident', description: null, status: 'resolved' }],
      ['/api/incidents/incident-1', { title: 'Checked incident', description: null, status: 'resolved' }],
    ])
  })

  it('downloads distinct full and redacted incident reports', async () => {
    const privateIncident: Incident = {
      ...incident,
      notes: [{ id: 'note-1', incident_id: incident.id, author: 'Analyst', text: 'Private note', created_at: incident.created_at }],
    }
    vi.stubGlobal('fetch', vi.fn(async (path: string) => json(path.includes('/incidents?')
      ? { incidents: [incident], next_cursor: null } : privateIncident)))
    const createObjectURL = vi.fn((_blob: Blob) => 'blob:incident-report')
    const revokeObjectURL = vi.fn()
    vi.stubGlobal('URL', class extends URL {
      static createObjectURL = createObjectURL
      static revokeObjectURL = revokeObjectURL
    })
    const filenames: string[] = []
    const download = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      filenames.push(this.download)
    })
    try {
      render(<Investigations selected={incident.id} mode="incidents" revision={0} change={vi.fn()} />)
      const button = await screen.findByRole('button', { name: 'Download incident report' }, { timeout: 500 })
      expect(download).not.toHaveBeenCalled()
      fireEvent.click(button)
      expect(download).toHaveBeenCalledOnce()
      expect(createObjectURL).toHaveBeenCalledOnce()
      const [[blob]] = createObjectURL.mock.calls
      expect(blob.type).toBe('application/json;charset=utf-8')
      const readBlob = (file: Blob) => new Promise<string>((resolve, reject) => {
        const reader = new FileReader()
        reader.onload = () => resolve(String(reader.result))
        reader.onerror = reject
        reader.readAsText(file)
      })
      expect(JSON.parse(await readBlob(blob))).toEqual({
        schema_version: 1,
        id: 'incident-1',
        status: 'open',
        created_at: '2026-11-21T12:00:00Z',
        updated_at: '2026-11-21T12:00:00Z',
        suspected_alert_ids: ['a0000002-0000-0000-0000-000000000000'],
      })
      fireEvent.click(screen.getByRole('button', { name: 'Download redacted handoff' }))
      expect(filenames).toEqual(['incident-report.json', 'incident-handoff-redacted.json'])
      expect(createObjectURL).toHaveBeenCalledTimes(2)
      expect(JSON.parse(await readBlob(createObjectURL.mock.calls[1][0]))).toEqual({
        schema_version: 1,
        report_kind: 'redacted_incident_handoff',
        status: 'open',
        timeline: { opened_hour: 0, last_update_hour: 0, note_events: [{ note: 1, hour: 0 }] },
        linked_alerts: [{ alert: 1 }],
        evidence: { scope: 'linked_alert_references_only', raw_content_included: false },
      })
      expect(screen.getByText(/Review before sharing/)).toBeTruthy()
      await waitFor(() => expect(revokeObjectURL).toHaveBeenCalledWith('blob:incident-report'))
    } finally {
      download.mockRestore()
    }
  })

  it('shows the server summary without requesting alert pages', async () => {
    const summary = { ...emptyOverview, total_alerts: 3, unreviewed_alerts: 1,
      active_incidents: 1, recent_alerts: [first, second] }
    const fetcher = vi.fn(async (path: string) => {
      if (path === '/api/auth/session') return json({ required: false, authenticated: false })
      if (path.startsWith('/api/overview?')) return json(summary)
      return json({ status: 'ok', model_version: 'model-1' })
    })
    vi.stubGlobal('fetch', fetcher)
    render(<App />)
    await screen.findByText('Total alerts')
    const calls = fetcher.mock.calls.map(([path]) => path)
    expect(calls.filter(path => path.startsWith('/api/overview?'))).toHaveLength(1)
    expect(calls.some(path => path.startsWith('/api/alerts'))).toBe(false)
    const query = new URL(calls.find(path => path.startsWith('/api/overview?'))!, 'http://localhost').searchParams
    expect(query.getAll('day_start')).toHaveLength(8)
    expect(within(screen.getByText('Total alerts').closest('article')!).getByText('3')).toBeTruthy()
    expect(within(screen.getByText('Active incidents').closest('article')!).getByText('1')).toBeTruthy()
    expect(screen.getByRole('img', { name: '2 linked alerts and 1 unreviewed alerts' })).toBeTruthy()
  })

  it('shows an explicit empty state for an empty store', () => {
    render(<Overview summary={emptyOverview} />)
    expect(screen.getByText('No alerts to show')).toBeTruthy()
  })

  it('loads only the first alert page, retries a later page, and starts fresh when filters change', async () => {
    let failOnce = true
    const fetcher = vi.fn(async (path: string) => {
      const query = new URL(path, 'http://localhost').searchParams
      if (query.has('status')) return json({ alerts: [], next_cursor: null })
      if (query.has('q')) return json({ alerts: [first], next_cursor: null })
      if (query.has('cursor')) {
        if (failOnce) {
          failOnce = false
          return json({ detail: 'Database unavailable.' }, 503)
        }
        return json({ alerts: [second], next_cursor: null })
      }
      return json({ alerts: [first], next_cursor: 'second' })
    })
    vi.stubGlobal('fetch', fetcher)
    render(<Alerts revision={0} />)
    expect(await screen.findByText('#A0000001')).toBeTruthy()
    expect(fetcher).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('Could not load more alerts')).toBeTruthy()
    expect(screen.getByText('#A0000001')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('#A0000002')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
    fireEvent.change(screen.getByLabelText('Search alerts'), { target: { value: 'batch-found' } })
    expect(await screen.findByText('1 alert loaded')).toBeTruthy()
    expect(screen.queryByText('#A0000002')).toBeNull()
    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'open' } })
    expect(await screen.findByText('No alerts to show')).toBeTruthy()
    expect(fetcher.mock.calls.at(-1)?.[0]).toBe('/api/alerts/page?limit=50&q=batch-found&status=open')
  })

  it('rejects a cursor cycle and deduplicates overlapping alert pages', async () => {
    const fetcher = vi.fn(async (path: string) => {
      const cursor = new URL(path, 'http://localhost').searchParams.get('cursor')
      if (cursor === 'third') return json({ alerts: [], next_cursor: 'second' })
      if (cursor === 'second') return json({ alerts: [first, second], next_cursor: 'third' })
      return json({ alerts: [first], next_cursor: 'second' })
    })
    vi.stubGlobal('fetch', fetcher)
    render(<Alerts revision={0} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('2 alerts loaded')).toBeTruthy()
    expect(screen.getAllByText('#A0000001')).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(await screen.findByText('Alert pages stopped advancing. Refresh to try again.')).toBeTruthy()
    expect(screen.getByText('2 alerts loaded')).toBeTruthy()
  })

  it('ignores a late alert page after changing filters', async () => {
    let finish = (_response: Response) => {}
    let previous: AbortSignal | null | undefined
    const deferred = new Promise<Response>(resolve => { finish = resolve })
    vi.stubGlobal('fetch', vi.fn(async (path: string, options: RequestInit) => {
      const params = new URL(path, 'http://localhost').searchParams
      if (params.has('cursor')) {
        previous = options.signal
        return deferred
      }
      if (params.has('status')) return json({ alerts: [first], next_cursor: null })
      return json({ alerts: [first], next_cursor: 'next' })
    }))
    render(<Alerts revision={0} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Load more' }))
    fireEvent.change(screen.getByLabelText('Filter by status'), { target: { value: 'unreviewed' } })
    expect(previous?.aborted).toBe(true)
    expect(await screen.findByText('#A0000001')).toBeTruthy()
    await act(async () => finish(json({ alerts: [second], next_cursor: null })))
    expect(screen.queryByText('#A0000002')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
  })

  it('shows an API failure and recovers on retry', async () => {
    let online = false
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      if (path === '/api/auth/session') return json({ required: false, authenticated: false })
      if (!online) throw new TypeError('Failed to fetch')
      if (path.startsWith('/api/overview?')) return json(emptyOverview)
      if (path.includes('/alerts/page?')) return json({ alerts: [], next_cursor: null })
      return json({ status: 'ok', model_version: 'model-1' })
    }))
    render(<App />)
    expect(await screen.findByText('API offline')).toBeTruthy()
    expect(await screen.findByText('Could not load overview')).toBeTruthy()
    online = true
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('API connected')).toBeTruthy()
    expect(await screen.findByText('No alerts to show')).toBeTruthy()
  })

  it('previews on /predict and reuses the same analysis key for unchanged records', async () => {
    const fetcher = vi.fn(async (path: string, options: RequestInit) => {
      const records = JSON.parse(String(options.body)).records
      expect(records).toHaveLength(3)
      expect(Object.keys(records[0])).toHaveLength(42)
      if (path === '/api/predict') {
        return json({ model_version: 'model-1', decision_threshold: .5,
          predictions: records.map(() => ({ label: 1, classification: 'attack', attack_probability: .91 })) })
      }
      return json({ batch_id: first.batch_id, record_count: 3, alert_ids: [first.id] })
    })
    vi.stubGlobal('fetch', fetcher)
    render(<Analyze refresh={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: 'Load synthetic example' }))
    expect(screen.getByText(/Synthetic example loaded/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Preview predictions' }))
    expect(await screen.findAllByText('91.0%')).toHaveLength(3)
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual(['/api/predict'])
    fireEvent.click(screen.getByRole('button', { name: 'Analyze and save alerts' }))
    expect(await screen.findByText('Batch saved')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Analyze and save alerts' }))
    await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(3))
    const analysisCalls = fetcher.mock.calls.filter(([path]) => path === '/api/analyze')
    const keys = analysisCalls.map(([, options]) => new Headers(options.headers).get('Idempotency-Key'))
    expect(keys[0]).toBeTruthy()
    expect(keys[0]).toBe(keys[1])
  })

  it('splits large JSON, then retries a partial save with the original batch keys', async () => {
    const requests: { size: number; key: string | null }[] = []
    vi.stubGlobal('fetch', vi.fn(async (_path: string, options: RequestInit) => {
      const size = JSON.parse(String(options.body)).records.length
      const key = new Headers(options.headers).get('Idempotency-Key')
      requests.push({ size, key })
      if (requests.length === 2) return json({ detail: 'Temporary outage' }, 503)
      return json({ batch_id: `batch-${size}`, record_count: size, alert_ids: [] })
    }))
    render(<Analyze refresh={vi.fn()} />)
    fireEvent.change(screen.getByLabelText('Network records JSON'), {
      target: { value: JSON.stringify(Array.from({ length: 101 }, () => ({}))) },
    })
    const save = screen.getByRole('button', { name: 'Analyze and save alerts' })
    fireEvent.click(save)
    expect(await screen.findByText(/Saving stopped at record 101/)).toBeTruthy()
    fireEvent.click(save)
    await waitFor(() => expect(screen.getAllByText('Batch saved')).toHaveLength(2))
    expect(requests.map(r => r.size)).toEqual([100, 1, 100, 1])
    expect(requests.slice(0, 2)).toEqual(requests.slice(2))
    expect(requests[0].key).not.toEqual(requests[1].key)
  })

  it('opens a case from an alert and posts notes to the chosen incident', async () => {
    const fetcher = vi.fn(async (path: string, options: RequestInit) => {
      if (path.includes('/incidents?')) return json({ incidents: [incident], next_cursor: null })
      if (path.includes('/alerts/page?')) return json({ alerts: [first], next_cursor: null })
      return json(path.endsWith('/notes') ? { id: 'note-1' } : { ...incident, alert_ids: [first.id] },
        options.method === 'POST' ? 201 : 200)
    })
    vi.stubGlobal('fetch', fetcher)
    const refresh = vi.fn()
    const createView = render(<Investigations selected="new" initialAlert={first.id} mode="incidents" revision={0} change={refresh} />)
    fireEvent.change(await screen.findByLabelText('Title'), { target: { value: 'Case from alert' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create incident' }))
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1))
    const [createPath, createOptions] = fetcher.mock.calls.find(([, options]) => options.method === 'POST')!
    expect(createPath).toBe('/api/incidents')
    expect(JSON.parse(String(createOptions.body))).toEqual({ title: 'Case from alert', description: null, alert_ids: [first.id] })

    createView.unmount()
    render(<Investigations selected={incident.id} mode="notes" revision={0} change={refresh} />)
    fireEvent.change(await screen.findByLabelText('Analyst name'), { target: { value: 'Example analyst' } })
    fireEvent.change(screen.getByLabelText('Investigation note'), { target: { value: 'Reviewed evidence.' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add note' }))
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(2))
    const [notePath, noteOptions] = fetcher.mock.calls.at(-1)!
    expect(notePath).toBe('/api/incidents/incident-1/notes')
    expect(JSON.parse(String(noteOptions.body))).toEqual({ author: 'Example analyst', text: 'Reviewed evidence.' })
  })

  it('loads active cases directly, retries the next page and switches to resolved cases', async () => {
    const older = { ...incident, id: 'incident-2', title: 'Older active case' }
    const resolved = { ...incident, id: 'incident-3', title: 'Resolved case', status: 'resolved' }
    let more = 0
    const fetcher = vi.fn(async (path: string) => {
      if (path.includes('/incidents?status=resolved')) return json({ incidents: [resolved], next_cursor: null })
      if (path.includes('cursor=next')) return ++more === 1 ? json({ detail: 'Temporarily unavailable' }, 503)
        : json({ incidents: [older], next_cursor: null })
      if (path.includes('/incidents?')) return json({ incidents: [incident], next_cursor: 'next' })
      if (path.endsWith('/incident-1')) return json(incident)
      if (path.endsWith('/incident-3')) return json(resolved)
      throw new Error('Unexpected request: ' + path)
    })
    vi.stubGlobal('fetch', fetcher)
    render(<Investigations mode="incidents" revision={0} change={vi.fn()} />)
    expect(await screen.findByRole('link', { name: /Test incident/ })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Load more incidents' }))
    expect(await screen.findByText('Could not load more incidents')).toBeTruthy()
    expect(screen.getByRole('link', { name: /Test incident/ })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Load more incidents' }))
    expect(await screen.findByRole('link', { name: /Older active case/ })).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Incident filter'), { target: { value: 'resolved' } })
    expect(await screen.findByRole('link', { name: /Resolved case/ })).toBeTruthy()
    expect(screen.queryByRole('link', { name: /Older active case/ })).toBeNull()
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual(expect.arrayContaining([
      '/api/incidents?status=active', '/api/incidents?status=active&cursor=next', '/api/incidents?status=resolved',
    ]))
    expect(fetcher.mock.calls.some(([path]) => path.includes('/alerts') || path.endsWith('/incident-2'))).toBe(false)
  })

  it('keeps linked incidents available when a direct link is stale', async () => {
    let detailLoads = 0
    const fetcher = vi.fn(async (path: string) => {
      if (path.endsWith('/incident-1')) return json(incident)
      if (path.includes('/incidents?')) return json({ incidents: [incident], next_cursor: null })
      return ++detailLoads === 1 ? json({ detail: 'Incident not found.' }, 404)
        : json({ ...incident, id: 'obsolete', title: 'Recovered incident' })
    })
    vi.stubGlobal('fetch', fetcher)
    const change = vi.fn()
    render(<Investigations selected="obsolete" mode="incidents" revision={0} change={change} />)
    expect(await screen.findByRole('link', { name: /Test incident/ })).toBeTruthy()
    expect(await screen.findByText('Could not load incident')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Retry incident' }))
    expect(await screen.findByRole('heading', { name: 'Recovered incident' })).toBeTruthy()
    expect(screen.getByRole('link', { name: /Test incident/ })).toBeTruthy()
    expect(fetcher.mock.calls.filter(([path]) => path.endsWith('/incident-1'))).toHaveLength(0)
    expect(change).not.toHaveBeenCalled()
  })

  it('loads a selected linked incident while another inventory request is pending', async () => {
    vi.stubGlobal('fetch', vi.fn(async (path: string) => {
      if (path.endsWith('/incident-1')) return json(incident)
      return new Promise<Response>(() => {})
    }))
    render(<Investigations
      selected={incident.id} mode="incidents" revision={0} change={vi.fn()} />)
    expect(await screen.findByRole('heading', { name: incident.title })).toBeTruthy()
    expect(screen.getByText('Loading incident queue')).toBeTruthy()
  })

  it('refreshes after a delayed create without changing the newer route or clearing its draft', async () => {
    let complete = (_response: Response) => {}
    const pending = new Promise<Response>(resolve => { complete = resolve })
    let queueLoads = 0
    let finishRefresh = (_response: Response) => {}
    const pendingRefresh = new Promise<Response>(resolve => { finishRefresh = resolve })
    const created = { ...incident, id: 'incident-2', title: 'Newly persisted incident', updated_at: '2026-11-21T13:00:00Z' }
    vi.stubGlobal('fetch', vi.fn(async (path: string, options: RequestInit) => {
      if (path === '/api/auth/session') return json({ required: false, authenticated: false })
      if (path.includes('/alerts/page?')) return json({ alerts: [first], next_cursor: null })
      if (path.includes('/incidents?')) {
        return ++queueLoads === 1 ? json({ incidents: [incident], next_cursor: null }) : pendingRefresh
      }
      if (path === '/api/incidents' && options.method === 'POST') return pending
      if (path.endsWith('/incident-1')) return json(incident)
      if (path.endsWith('/incident-2')) return json(created)
      return json({ status: 'ok', model_version: 'model-1' })
    }))
    window.location.hash = '#incidents/new/' + first.id
    render(<App />)
    fireEvent.change(await screen.findByLabelText('Title'), { target: { value: 'Pending incident' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create incident' }))
    window.location.hash = '#notes'
    fireEvent.change(await screen.findByLabelText('Investigation note'), { target: { value: 'Unsaved draft' } })
    complete(json(created, 201))
    await waitFor(() => expect(queueLoads).toBe(2))
    expect(window.location.hash).toBe('#notes')
    expect(screen.getByDisplayValue('Unsaved draft')).toBeTruthy()
    finishRefresh(json({ incidents: [created, incident], next_cursor: null }))
    expect(await screen.findByRole('link', { name: /Newly persisted incident/ })).toBeTruthy()
    expect(screen.getByDisplayValue('Unsaved draft')).toBeTruthy()
  })
})

describe('request helpers', () => {
  it('keeps the incident list compatible with a POST-only older API', async () => {
    const fetcher = vi.fn(async (path: string) => {
      if (path.includes('/incidents?')) return json({ detail: 'Method Not Allowed' }, 405)
      if (path.includes('/alerts/page?')) return json({ alerts: [second], next_cursor: null })
      return json(incident)
    })
    vi.stubGlobal('fetch', fetcher)
    const result = await api.incidentPage('active', null)
    expect(result.incidents.map(item => item.id)).toEqual([incident.id])
    expect(result.next_cursor).toBeNull()
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual([
      '/api/incidents?status=active', '/api/alerts/page?limit=100', '/api/incidents/incident-1',
    ])
  })

  it('does not treat a real incident list failure as an old API', async () => {
    const fetcher = vi.fn(async () => json({ detail: 'Database temporarily unavailable' }, 503))
    vi.stubGlobal('fetch', fetcher)
    await expect(api.incidentPage('active', null)).rejects.toMatchObject({ status: 503 })
    expect(fetcher).toHaveBeenCalledOnce()
  })

  it('follows alert cursors and returns all rows', async () => {
    const page = Array.from({ length: 100 }, (_, i) => ({ ...first, id: String(i) }))
    const fetcher = vi.fn(async (path: string) => json(path.includes('cursor=')
      ? { alerts: [second], next_cursor: null }
      : { alerts: page, next_cursor: 'next=' }))
    vi.stubGlobal('fetch', fetcher)
    expect(await api.alerts()).toHaveLength(101)
    expect(fetcher.mock.calls.map(([path]) => path)).toEqual([
      '/api/alerts/page?limit=100', '/api/alerts/page?limit=100&cursor=next%3D',
    ])
  })

  it('rejects malformed or oversized JSON before making a request', () => {
    expect(() => parseRecords('{')).toThrow('valid JSON')
    expect(() => parseRecords('{"records":[null]}')).toThrow('record objects')
    expect(parseRecords(JSON.stringify(Array.from({ length: 101 }, () => ({}))))).toHaveLength(101)
    expect(() => parseRecords(JSON.stringify(Array.from({ length: 2_501 }, () => ({}))))).toThrow('1 to 2,500')
    expect(parseRecords('{"records":[{"service":"-"}]}')).toEqual([{ service: '-' }])
  })
})
