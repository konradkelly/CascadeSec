import type { Finding } from '../types/finding'

/** Drafted fixes grouped by what they fix: the scanner's rule, on the kind
 *  of file.
 *
 *  Why this exists: Terraform findings cluster in a few files, Kubernetes
 *  findings repeat across many. On PugetScope one securityContext edit is
 *  drafted fourteen times, once per Deployment, and the reviewer would make
 *  the same decision fourteen times (docs/multi-iac-spec.md §5). The pipeline
 *  is deliberately left drafting every one -- the self-check is per file and
 *  each diff is verified on its own file -- and the repetition is collapsed
 *  here instead, where the attention is spent.
 *
 *  Keyed on (target_type, source, rule_id). It keyed on the first control
 *  until phase 2 step 5 (docs/completion.md): a finding now carries every
 *  candidate control of its rule, so there is no first one, and one control
 *  spans unrelated changes -- NIST SC-7 covers public IPs, endpoints and
 *  databases alike -- which put them under one approval. A rule is one kind
 *  of change. The cost is small: when a fix passes its self-check and clears
 *  another scanner's rule too, that finding is superseded and has no card.
 *  One edit shows as two groups when the first draft failed and the second
 *  rule was drafted as well, or when files were fixed through different
 *  scanners' rules. */
export interface FixGroup {
  key: string
  target_type: string
  source: string
  rule_id: string
  /** The scanner's name for the rule, from the first finding that has one;
   *  a KICS rule id alone is a UUID. */
  title?: string
  /** The controls the group's findings cite, each once, in first-seen
   *  order: "CIS-AWS-1.4 2.1.5". Empty for a rule with no control (C11). */
  controls: string[]
  findings: Finding[]
  /** Distinct files the group's fixes touch. */
  file_count: number
}

/** Findings with a drafted fix behind them. Superseded, not-drafted and
 *  resolved ones have nothing to approve; raw and mapped ones nothing yet. */
export const DRAFTED_STATUSES = new Set<Finding['status']>(['fix-proposed', 'needs-human-only'])

export function groupFixes(findings: Finding[]): FixGroup[] {
  const groups = new Map<string, FixGroup>()
  for (const finding of findings) {
    if (!DRAFTED_STATUSES.has(finding.status)) continue
    const target_type = finding.target_type ?? 'unknown'
    const key = `${target_type}|${finding.source}:${finding.rule_id}`
    let group = groups.get(key)
    if (!group) {
      group = { key, target_type, source: finding.source, rule_id: finding.rule_id, controls: [], findings: [], file_count: 0 }
      groups.set(key, group)
    }
    group.findings.push(finding)
  }
  for (const group of groups.values()) {
    group.findings.sort((a, b) => a.file.localeCompare(b.file) || a.finding_id.localeCompare(b.finding_id))
    group.file_count = new Set(group.findings.map((f) => f.file)).size
    group.title = group.findings.find((f) => f.title)?.title
    const controls = group.findings.flatMap((f) => (f.control_mappings ?? []).map((m) => `${m.framework} ${m.control_id}`))
    group.controls = Array.from(new Set(controls))
  }
  // Most repeated first: that is the group where one decision saves the most.
  return Array.from(groups.values()).sort(
    (a, b) => b.file_count - a.file_count || b.findings.length - a.findings.length || a.key.localeCompare(b.key),
  )
}

/** A fix the group action may approve on the reviewer's behalf: drafted,
 *  scanner-verified, and not held for anything. A needs-human-only fix is in
 *  the group so the reviewer sees it, but is never approved in bulk -- it is
 *  held because it deletes something or rests on a claim, and that is a
 *  per-fix judgement by construction. */
export function isBulkApprovable(finding: Finding): boolean {
  return (
    finding.status === 'fix-proposed' &&
    finding.proposed_fix?.self_check_passed === true &&
    !finding.proposed_fix.scan_errors?.length
  )
}
