import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Finding, ProposedFix } from '../types/finding'
import { FindingDetailPage } from './FindingDetailPage'

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ actor: 'reviewer@example.test', logout: vi.fn() }),
}))

const getFinding = vi.fn()
vi.mock('../api/client', () => ({
  ApiClientError: class extends Error {},
  getFinding: (...args: unknown[]) => getFinding(...args),
  getFixContent: () => Promise.resolve({ content: 'corrected\n' }),
  listEvents: () => Promise.resolve({ events: [] }),
  listFindings: () => Promise.resolve({ findings: [] }),
  postReview: vi.fn(),
}))

function finding(status: Finding['status'], fix: ProposedFix): Finding {
  return {
    pk: 'PR#p',
    sk: 'FINDING#f1',
    finding_id: 'f1',
    source: 'trivy',
    rule_id: 'AWS-0086',
    file: 's3.tf',
    line_range: [1, 3],
    severity: 'HIGH',
    status,
    target_type: 'terraform',
    control_mappings: [{ framework: 'NIST-800-53-r5', control_id: 'AC-3' }],
    proposed_fix: { diff: '--- a/s3.tf\n+++ b/s3.tf\n@@ -1 +1 @@\n-a\n+b\n', rationale: 'Block public ACLs.', ...fix },
  } as Finding
}

async function page(f: Finding) {
  getFinding.mockResolvedValue(f)
  render(
    <MemoryRouter initialEntries={['/prs/p/findings/f1']}>
      <Routes>
        <Route path="/prs/:prId/findings/:findingId" element={<FindingDetailPage />} />
      </Routes>
    </MemoryRouter>,
  )
  await screen.findByText('Remediation rationale')
}

beforeEach(() => getFinding.mockReset())

describe('FindingDetailPage, the heading', () => {
  it("is the rule's name, with the id below it", async () => {
    // A KICS rule id is a UUID, which names nothing.
    const id = 'b2e8752c-3497-4255-98d2-e4ae5b46bbf5'
    await page({
      ...finding('fix-proposed', { self_check_passed: true, cleared: true }),
      source: 'kics',
      rule_id: id,
      title: 'S3 Bucket Without Server-side-encryption',
    })

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(/^S3 Bucket Without Server-side-encryption$/)
    expect(screen.getByText(id)).toBeInTheDocument()
  })

  it('names the inputs a passed fix adds, without holding it', async () => {
    await page(finding('fix-proposed', { self_check_passed: true, cleared: true, required_inputs: ['ssh_cidrs'] }))

    expect(screen.getByText(/This fix adds an input with no default/)).toBeInTheDocument()
    expect(screen.getByText('ssh_cidrs')).toBeInTheDocument()
    expect(screen.getByText('What this fix passed.')).toBeInTheDocument()
  })

  it('is the rule id on a record from before titles were kept', async () => {
    await page(finding('fix-proposed', { self_check_passed: true, cleared: true }))

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('AWS-0086')
    expect(screen.getAllByText('AWS-0086')).toHaveLength(1)
  })
})

describe('FindingDetailPage, a fix at each stage', () => {
  it('shows an approved edit as not re-checked, never as a failed fix', async () => {
    // review-api's edit: self-check reset, cleared false, agent's diff kept.
    await page(
      finding('resolved', {
        agent_diff: 'original',
        self_check_passed: false,
        cleared: false,
        self_check_new_findings: [],
        scan_errors: [],
      }),
    )

    expect(screen.getByText('Approved, edited, not re-checked')).toBeInTheDocument()
    expect(screen.getAllByText(/Not re-checked/).length).toBeGreaterThan(0)
    expect(screen.queryByText(/the fix did not clear it/)).toBeNull()
    expect(screen.queryByText(/Resolved/)).toBeNull()
  })

  it('says what a passing fix passed, and what none stated means', async () => {
    await page(finding('fix-proposed', { self_check_passed: true, cleared: true }))

    expect(screen.getByText('What this fix passed.')).toBeInTheDocument()
    expect(screen.getByText(/none stated is not the same as none needed/)).toBeInTheDocument()
  })

  it('names the commit once the committer records it', async () => {
    await page(
      finding('resolved', {
        self_check_passed: true,
        committed: { sha: 'c0ffee1234567890', request_id: 'r1', at: '2026-11-29T10:00:00Z' },
      }),
    )

    expect(screen.getByText('Committed in c0ffee1')).toBeInTheDocument()
  })

  it('still tells the reviewer not to apply a fix the scanner rejected', async () => {
    await page(finding('needs-human-only', { self_check_passed: false, cleared: false }))

    expect(screen.getByText(/the fix did not clear it/)).toBeInTheDocument()
    expect(screen.queryByText('What this fix passed.')).toBeNull()
  })
})
