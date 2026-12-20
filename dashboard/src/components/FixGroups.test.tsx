import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Finding } from '../types/finding'
import { FixGroups } from './FixGroups'

vi.mock('../auth/AuthProvider', () => ({
  useAuth: () => ({ actor: 'reviewer@example.test', logout: vi.fn() }),
}))

const postReview = vi.fn()
vi.mock('../api/client', () => ({
  postReview: (...args: unknown[]) => postReview(...args),
}))

function finding(overrides: Partial<Finding> & { finding_id: string; file: string }): Finding {
  return {
    pk: 'PR#p',
    sk: `FINDING#${overrides.finding_id}`,
    source: 'trivy',
    rule_id: 'KSV-0118',
    status: 'fix-proposed',
    target_type: 'kubernetes',
    control_mappings: [{ framework: 'CIS-Kubernetes-2.0', control_id: '5.6.3' }],
    proposed_fix: { diff: '+x', self_check_passed: true, applies_after: [] },
    ...overrides,
  }
}

function renderGroups(findings: Finding[], onReviewed = vi.fn()) {
  render(
    <MemoryRouter>
      <FixGroups prId="pr-1" findings={findings} onReviewed={onReviewed} />
    </MemoryRouter>,
  )
  return onReviewed
}

beforeEach(() => {
  postReview.mockReset()
  postReview.mockResolvedValue({})
})

describe('FixGroups', () => {
  it('approves every verified fix in the group, one review each, and reloads', async () => {
    const onReviewed = renderGroups([
      finding({ finding_id: 'a', file: 'k8s/api.yaml' }),
      finding({ finding_id: 'b', file: 'k8s/web.yaml' }),
      finding({ finding_id: 'c', file: 'k8s/worker.yaml' }),
    ])

    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve 3 self-checked fixes' }))
    await user.click(screen.getByRole('button', { name: 'Confirm: approve 3' }))

    await waitFor(() => expect(onReviewed).toHaveBeenCalled())
    expect(postReview).toHaveBeenCalledTimes(3)
    expect(postReview.mock.calls.map((c) => c[1])).toEqual(['a', 'b', 'c'])
    // Each approval says it was one of a group, so the audit trail explains
    // itself without the page.
    expect(postReview.mock.calls[0][2]).toMatchObject({ action: 'approved' })
    expect(postReview.mock.calls[0][2].notes).toContain('one of 3 trivy KSV-0118 fixes on kubernetes')
    expect(await screen.findByText('3 fixes approved.')).toBeInTheDocument()
  })

  it('never bulk-approves a fix held for human review, and says it is held', async () => {
    renderGroups([
      finding({ finding_id: 'a', file: 'k8s/api.yaml' }),
      finding({ finding_id: 'b', file: 'k8s/web.yaml' }),
      finding({
        finding_id: 'held',
        file: 'k8s/worker.yaml',
        status: 'needs-human-only',
        proposed_fix: { diff: '+x', self_check_passed: false, dropped_resources: ['Service/worker'] },
      }),
    ])

    expect(await screen.findByRole('button', { name: 'Approve 2 self-checked fixes' })).toBeInTheDocument()
    expect(screen.getByText(/1 held for individual review/)).toBeInTheDocument()
  })

  it('leaves out a fix drafted on one that has not been accepted', async () => {
    // Second in its file's chain: review-api would 409 it, so offering it
    // would only turn the group approve into a partial failure.
    renderGroups([
      finding({ finding_id: 'a', file: 'k8s/api.yaml' }),
      finding({ finding_id: 'b', file: 'k8s/web.yaml' }),
      finding({
        finding_id: 'c',
        file: 'k8s/web.yaml',
        rule_id: 'KSV-0001',
        proposed_fix: { diff: '+y', self_check_passed: true, applies_after: [{ finding_id: 'b', diff_sha256: 'x' }] },
      }),
    ])

    expect(await screen.findByRole('button', { name: 'Approve 2 self-checked fixes' })).toBeInTheDocument()
    expect(screen.getByText('Waits on an earlier fix')).toBeInTheDocument()
  })

  it('warns on a group that only one scanner verified', async () => {
    // A group is the cheapest decision on the page: one approval covers
    // every fix in it. So the single-source caveat (multi-iac-spec §4) has
    // to reach the group header, not just the fixes inside it.
    renderGroups([
      finding({ finding_id: 'a', file: 'main.tofu', target_type: 'opentofu',
                control_mappings: [{ framework: 'CIS-AWS-1.4', control_id: '2.1.1' }] }),
      finding({ finding_id: 'b', file: 'net.tofu', target_type: 'opentofu',
                control_mappings: [{ framework: 'CIS-AWS-1.4', control_id: '2.1.1' }] }),
    ])

    // Both the header and each fix inside carry it, which is intended -- so
    // the header badge is addressed by its own class rather than by text.
    const header = document.querySelector('.fix-group__target')
    expect(header).toHaveTextContent('opentofu · Trivy only')
    expect(header).toHaveAttribute('title', expect.stringContaining('do not both parse opentofu'))
  })

  it('says nothing extra on a group both scanners verified', async () => {
    renderGroups([
      finding({ finding_id: 'a', file: 'a.yaml' }),
      finding({ finding_id: 'b', file: 'b.yaml' }),
    ])

    expect(screen.queryByText(/only$/)).toBeNull()
  })

  it("names the group's rule, its title and the controls it cites", async () => {
    renderGroups([
      finding({ finding_id: 'a', file: 'k8s/api.yaml', title: 'Root file system is not read-only' }),
      finding({ finding_id: 'b', file: 'k8s/web.yaml', source: 'kics', rule_id: 'c1', control_mappings: [] }),
    ])

    const trivy = screen.getByRole('region', { name: 'trivy KSV-0118 on kubernetes' })
    expect(within(trivy).getByText('Root file system is not read-only')).toBeInTheDocument()
    expect(within(trivy).getByText('Cites CIS-Kubernetes-2.0 5.6.3')).toBeInTheDocument()
    // Each fix links to its finding by its file, the one thing that differs.
    expect(within(trivy).getByRole('link', { name: 'k8s/api.yaml' })).toHaveAttribute('href', '/prs/pr-1/findings/a')
    const kics = screen.getByRole('region', { name: 'kics c1 on kubernetes' })
    expect(within(kics).getByText('Cites no control')).toBeInTheDocument()
  })

  it('offers no group action for a group of one', async () => {
    renderGroups([finding({ finding_id: 'a', file: 'k8s/api.yaml' })])

    expect(await screen.findByRole('table')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
  })

  it('reports which approvals failed and keeps the ones that succeeded', async () => {
    postReview
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce(new Error('prerequisite not accepted'))
    const onReviewed = renderGroups([
      finding({ finding_id: 'a', file: 'k8s/api.yaml' }),
      finding({ finding_id: 'b', file: 'k8s/web.yaml' }),
    ])

    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve 2 self-checked fixes' }))
    await user.click(screen.getByRole('button', { name: 'Confirm: approve 2' }))

    const outcome = await screen.findByText(/1 approved; 1 failed/)
    expect(within(outcome).getByText(/k8s\/web\.yaml \(prerequisite not accepted\)/)).toBeInTheDocument()
    expect(onReviewed).toHaveBeenCalled()
  })
})
