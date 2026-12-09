import type { Incident } from './api'

function elapsedHour(timestamp: string, start: number) {
  const elapsed = Date.parse(timestamp) - start
  return Number.isFinite(elapsed) && elapsed >= 0 ? Math.floor(elapsed / 3_600_000) : null
}

export function redactedIncidentReport(incident: Incident) {
  const start = Date.parse(incident.created_at)
  // Only emit enumerated values and relative metadata. Never spread a source record.
  const status =
    incident.status === 'open' || incident.status === 'investigating' || incident.status === 'resolved'
      ? incident.status
      : 'unknown'
  const notes = incident.notes
    .map((note) => elapsedHour(note.created_at, start))
    .sort((a, b) => (a ?? Infinity) - (b ?? Infinity))
  return {
    schema_version: 1,
    report_kind: 'redacted_incident_handoff',
    status,
    timeline: {
      opened_hour: Number.isFinite(start) ? 0 : null,
      last_update_hour: elapsedHour(incident.updated_at, start),
      note_events: notes.map((hour, i) => ({ note: i + 1, hour })),
    },
    linked_alerts: incident.alert_ids.map((_, i) => ({ alert: i + 1 })),
    evidence: {
      scope: 'linked_alert_references_only',
      raw_content_included: false,
    },
  }
}
