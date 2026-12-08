import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { AlertDetailsContent } from './AlertDetailsContent'
import type { AlertDetail } from './api'

const alert: AlertDetail = {
  id: 'fixture-alert', batch_id: 'fixture-batch', record_index: 1, classification: 'suspected_attack',
  attack_probability: 0.91, model_version: 'fixture', prediction_timestamp: '2026-12-08T00:00:00Z',
  investigation_status: 'unreviewed', incident_id: null,
}
afterEach(cleanup)
describe('offline connection evidence', () => {
  it('preserves legacy backend detail and distinguishes missing evidence in the preview', () => {
    const { rerender } = render(<AlertDetailsContent alert={alert} />)
    expect(screen.queryByRole('region', { name: 'Offline connection evidence' })).toBeNull()
    rerender(<AlertDetailsContent alert={{ ...alert, offline_flow_evidence: null }} />)
    expect(screen.getByText('No verified connection evidence for this alert.')).toBeTruthy()
  })
  it('renders the verified DNS result and does not turn a failed handshake into unknown', () => {
    render(<AlertDetailsContent alert={{
      ...alert, offline_flow_evidence: {
        dns_queries: ['demo.example'], tls: { version: null, established: false },
      },
    }} />)
    const panel = screen.getByRole('region', { name: 'Offline connection evidence' })
    expect(within(panel).getByText('demo.example')).toBeTruthy()
    expect(within(panel).getByText('Version unknown · Not established')).toBeTruthy()
    expect(screen.getByText('91.0%')).toBeTruthy()
  })
})
