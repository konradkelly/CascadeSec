import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ControlMapping } from './ControlMapping'

describe('ControlMapping', () => {
  it('shows each control with its title and its excerpt, and no rationale it was not given', () => {
    // Mapped by lookup (docs/completion.md phase 2 step 5): nothing per finding.
    render(
      <ControlMapping
        mappings={[
          {
            framework: 'NIST-800-53-r5',
            control_id: 'SC-7',
            title: 'Boundary Protection',
            citation_span: 'Monitor and control communications at the external managed interfaces to the system',
          },
          { framework: 'CIS-AWS-1.4', control_id: '5.2', title: 'No ingress from 0.0.0.0/0' },
        ]}
      />,
    )

    expect(screen.getByText('Boundary Protection')).toBeInTheDocument()
    expect(screen.getByText('No ingress from 0.0.0.0/0')).toBeInTheDocument()
    expect(
      screen.getByText('"Monitor and control communications at the external managed interfaces to the system"'),
    ).toBeInTheDocument()
    expect(document.querySelector('.control-item__rationale')).toBeNull()
  })

  it('says why a finding with a fix and no control has none', () => {
    // Drafted without a control (C11): the reason is still on the record.
    render(<ControlMapping mappings={[]} unmappedReason="no-control" />)

    expect(screen.getByText('No control mapped: No control in the loaded frameworks.')).toBeInTheDocument()
    expect(screen.queryByText('Not yet mapped to a framework control.')).toBeNull()
  })
})
