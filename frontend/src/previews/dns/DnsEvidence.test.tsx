import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, test } from 'vitest'
import { DnsEvidence } from './DnsEvidence'
import fixtures from './fixture-output.json'

afterEach(cleanup)

test('prints the unique exact-connection question as non-verdict evidence', () => {
  const match = fixtures.find(row => row.id === 'matched')
  expect(match?.dns_queries).toEqual(['demo.example'])
  render(<DnsEvidence queries={match?.dns_queries} />)
  expect(screen.getByRole('region', { name: 'DNS evidence' }).textContent).toContain('demo.example')
  expect(screen.getByText(/not proof of an attack/)).toBeTruthy()
})

test('renders no DNS section for unmatched or ambiguous alerts', () => {
  const other = fixtures.filter(row => row.id !== 'matched')
  expect(other.map(row => row.dns_queries)).toEqual([undefined, undefined, undefined, undefined])
  const view = render(<DnsEvidence queries={other[0].dns_queries} />)
  expect(screen.queryByRole('region', { name: 'DNS evidence' })).toBeNull()
  view.rerender(<DnsEvidence queries={[]} />)
  expect(screen.queryByRole('region', { name: 'DNS evidence' })).toBeNull()
})
