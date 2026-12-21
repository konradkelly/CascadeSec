import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { Finding } from '../types/finding'
import { FindingsTable } from './FindingsTable'

function finding(overrides: Partial<Finding>): Finding {
  return { pk: 'PR#p', sk: 'FINDING#f', finding_id: 'f', source: 'kics', rule_id: 'a227ec01-f97a', file: 'a.yaml',
           status: 'mapped', ...overrides }
}

describe('FindingsTable', () => {
  it("gives each row its rule's name, shortened with the whole on hover", () => {
    const paragraph = 'VPC Flow Logs is a feature that enables you to capture information. '.repeat(5).trim()
    render(
      <MemoryRouter>
        <FindingsTable
          prId="p"
          findings={[
            finding({ finding_id: 'a', title: 'S3 Bucket Without Versioning' }),
            finding({ finding_id: 'b', source: 'trivy', rule_id: 'AWS-0178', title: paragraph }),
          ]}
          statusFilter="all"
          onStatusFilterChange={vi.fn()}
        />
      </MemoryRouter>,
    )

    const kics = screen.getByRole('link', { name: /S3 Bucket Without Versioning/ })
    expect(kics).toHaveTextContent('a227ec01-f97a')
    expect(screen.getByText('S3 Bucket Without Versioning')).not.toHaveAttribute('title')
    expect(screen.getByTitle(paragraph)).toHaveTextContent(/^VPC Flow Logs .*…$/)
  })
})
