import { describe, expect, it } from 'vitest'
import type { Incident } from './api'
import { redactedIncidentReport } from './redactedIncidentReport'

const incident: Incident = {
  id: 'private-case-id',
  title: 'secret-title',
  description: 'secret-description',
  status: 'investigating',
  created_at: '2026-12-08T12:00:00Z',
  updated_at: '2026-12-08T14:52:00Z',
  alert_ids: ['raw-alert-identifier'],
  notes: [
    {
      id: 'private-note',
      incident_id: 'private-case-id',
      author: 'person@example.com',
      text: 'raw evidence from 192.0.2.50',
      created_at: '2026-12-08T13:30:00Z',
    },
  ],
}

describe('redacted incident handoff', () => {
  it('exports only explicit fields, aliases and relative hours', () => {
    const report = redactedIncidentReport({ ...incident, hidden: 'secret-extra' } as Incident)
    expect(report).toEqual({
      schema_version: 1,
      report_kind: 'redacted_incident_handoff',
      status: 'investigating',
      timeline: { opened_hour: 0, last_update_hour: 2, note_events: [{ note: 1, hour: 1 }] },
      linked_alerts: [{ alert: 1 }],
      evidence: { scope: 'linked_alert_references_only', raw_content_included: false },
    })
    expect(JSON.stringify(report)).not.toMatch(/private|secret|example|192\.0\.2|raw-alert|2026-12/)
  })

  it('reports missing or invalid chronology without exposing unexpected values', () => {
    const report = redactedIncidentReport({
      ...incident,
      created_at: 'not-a-date',
      alert_ids: [],
      status: 'unexpected' as Incident['status'],
    })
    expect(report.status).toBe('unknown')
    expect(report.linked_alerts).toEqual([])
    expect(report.timeline).toEqual({
      opened_hour: null,
      last_update_hour: null,
      note_events: [{ note: 1, hour: null }],
    })
  })
})
