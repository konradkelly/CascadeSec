import { describe, expect, it } from 'vitest'
import type { Finding } from '../types/finding'
import { groupFixes, isBulkApprovable } from './fixGroups'

function finding(overrides: Partial<Finding> & { finding_id: string }): Finding {
  return {
    pk: 'PR#p',
    sk: `FINDING#${overrides.finding_id}`,
    source: 'trivy',
    rule_id: 'KSV-0118',
    file: 'k8s/base/api-deployment.yaml',
    status: 'fix-proposed',
    target_type: 'kubernetes',
    control_mappings: [{ framework: 'CIS-Kubernetes-2.0', control_id: '5.6.3' }],
    proposed_fix: { diff: '+x', self_check_passed: true },
    ...overrides,
  }
}

describe('groupFixes', () => {
  it('collapses the same rule across files', () => {
    // PugetScope's shape: one securityContext fix per Deployment.
    const groups = groupFixes([
      finding({ finding_id: 'c', file: 'k8s/base/frontend-deployment.yaml' }),
      finding({ finding_id: 'a', file: 'k8s/base/api-deployment.yaml' }),
      finding({ finding_id: 'b', file: 'k8s/base/api-deployment.yaml' }),
    ])

    expect(groups).toHaveLength(1)
    expect(groups[0].key).toBe('kubernetes|trivy:KSV-0118')
    expect(groups[0].file_count).toBe(2)
    // Ordered by file, then finding id within a file.
    expect(groups[0].findings.map((f) => f.finding_id)).toEqual(['a', 'b', 'c'])
  })

  it('keeps two rules apart even when they cite the same control', () => {
    // The reason for keying on the rule (docs/completion.md phase 2 step 5):
    // NIST SC-7 is cited for a public IP and for a public database, and one
    // approval must not cover both kinds of change.
    const sc7 = [{ framework: 'NIST-800-53-r5', control_id: 'SC-7' }]
    const groups = groupFixes([
      finding({ finding_id: 'ip', target_type: 'terraform', file: 'vm.tf', rule_id: 'AWS-0164', control_mappings: sc7 }),
      finding({ finding_id: 'db', target_type: 'terraform', file: 'db.tf', rule_id: 'AWS-0180', control_mappings: sc7 }),
    ])

    expect(groups.map((g) => g.rule_id).sort()).toEqual(['AWS-0164', 'AWS-0180'])
  })

  it("keeps two scanners' rules apart", () => {
    // The price of keying on the rule, paid only when both were drafted: if
    // the first fix passes and clears both, the second is superseded.
    const groups = groupFixes([
      finding({ finding_id: 'a' }),
      finding({ finding_id: 'b', source: 'checkov', rule_id: 'CKV_K8S_29' }),
    ])

    expect(groups.map((g) => g.key).sort()).toEqual(['kubernetes|checkov:CKV_K8S_29', 'kubernetes|trivy:KSV-0118'])
  })

  it('keeps the same rule on different target types apart', () => {
    // A Terraform fix and a Kubernetes fix are never the same diff; the
    // reviewer cannot approve one on the strength of the other.
    const groups = groupFixes([
      finding({ finding_id: 'a' }),
      finding({ finding_id: 'b', target_type: 'terraform', file: 'main.tf' }),
    ])

    expect(groups.map((g) => g.key).sort()).toEqual(['kubernetes|trivy:KSV-0118', 'terraform|trivy:KSV-0118'])
  })

  it('only groups findings that have a drafted fix', () => {
    const groups = groupFixes([
      finding({ finding_id: 'drafted' }),
      finding({ finding_id: 'held', status: 'needs-human-only' }),
      finding({ finding_id: 'sup', status: 'superseded' }),
      finding({ finding_id: 'nd', status: 'not-drafted' }),
      finding({ finding_id: 'mapped', status: 'mapped' }),
      finding({ finding_id: 'done', status: 'resolved' }),
    ])

    expect(groups[0].findings.map((f) => f.finding_id)).toEqual(['drafted', 'held'])
  })

  it('puts the most repeated group first', () => {
    const groups = groupFixes([
      finding({ finding_id: 'a', rule_id: 'once' }),
      finding({ finding_id: 'b', file: 'one.yaml' }),
      finding({ finding_id: 'c', file: 'two.yaml' }),
    ])

    expect(groups.map((g) => g.rule_id)).toEqual(['KSV-0118', 'once'])
  })

  it("carries the rule's title and every control its findings cite, once each", () => {
    const [group] = groupFixes([
      finding({ finding_id: 'a', file: 'a.yaml' }),
      finding({
        finding_id: 'b',
        file: 'b.yaml',
        title: 'Root file system is not read-only',
        control_mappings: [
          { framework: 'CIS-Kubernetes-2.0', control_id: '5.6.3' },
          { framework: 'NIST-800-53-r5', control_id: 'CM-6' },
        ],
      }),
    ])

    expect(group.title).toBe('Root file system is not read-only')
    expect(group.controls).toEqual(['CIS-Kubernetes-2.0 5.6.3', 'NIST-800-53-r5 CM-6'])
  })

  it('groups a fix with no control (C11) under its rule, citing none', () => {
    const [group] = groupFixes([finding({ finding_id: 'a', control_mappings: undefined })])

    expect(group.key).toBe('kubernetes|trivy:KSV-0118')
    expect(group.controls).toEqual([])
  })
})

describe('isBulkApprovable', () => {
  it('is only a scanner-verified fix-proposed fix', () => {
    expect(isBulkApprovable(finding({ finding_id: 'ok' }))).toBe(true)
    expect(isBulkApprovable(finding({ finding_id: 'held', status: 'needs-human-only' }))).toBe(false)
    expect(
      isBulkApprovable(finding({ finding_id: 'unverified', proposed_fix: { diff: '+x', self_check_passed: false } })),
    ).toBe(false)
    expect(
      isBulkApprovable(
        finding({
          finding_id: 'unparsed',
          proposed_fix: { diff: '+x', self_check_passed: true, scan_errors: ['bad.yaml'] },
        }),
      ),
    ).toBe(false)
  })
})
