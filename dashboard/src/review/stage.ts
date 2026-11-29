import type { Finding, FindingStatus, ProposedFix } from '../types/finding'

/** What each status is called on screen.
 *
 *  The stored value stays what review-api writes, and `resolved` is written
 *  when a reviewer approves or edits a fix, before anything is committed.
 *  Shown as "Resolved", it claimed more than had happened, so it is shown as
 *  the stage that has: approved, then committed (docs/completion.md phase 1
 *  step 6, C12). Whether the finding has gone is the scanner's to say, and
 *  is shown apart, as "No longer detected". */
export const STATUS_LABELS: Record<FindingStatus, string> = {
  raw: 'Raw',
  mapped: 'Mapped',
  'fix-proposed': 'Fix proposed',
  'needs-human-only': 'Needs human',
  superseded: 'Superseded',
  'not-drafted': 'Not drafted',
  resolved: 'Approved',
}

/** What a passing fix has been through, and what it has not. The gates hold
 *  only what the model says, so a fix that stated no assumptions and no
 *  work elsewhere has not shown that it needs none. */
export const PASSED_MEANS =
  'The rescan cleared the finding and found nothing new, and no gate held the fix. ' +
  'It stated no assumptions and no work needed outside this file; the gates hold only what ' +
  'the model states, so none stated is not the same as none needed.'

/** An edit is never scanned: review-api resets the self-check when it
 *  records one, and the scan of the pushed commit is the first to see it. */
export const NOT_RECHECKED_MEANS =
  'Edited by a reviewer. The scanner has not seen the edit; the scan of the commit it lands in is its check.'

/** A reviewer edited this fix. review-api keeps the agent's diff the first
 *  time and resets the self-check, and nothing scans the edit until the
 *  commit it lands in is pushed, so it stays unchecked however it is later
 *  decided. */
export function isEdited(fix?: ProposedFix | null): boolean {
  return Boolean(fix?.agent_diff)
}

/** The status as a stage: "Committed in <sha>" once github-committer has
 *  recorded the commit, "Approved, edited, not re-checked" for an approved
 *  edit, and the plain label otherwise. */
export function statusLabel(finding: Pick<Finding, 'status' | 'proposed_fix'>): string {
  if (finding.status === 'resolved') {
    const committed = finding.proposed_fix?.committed
    if (committed?.sha) return `Committed in ${committed.sha.slice(0, 7)}`
    if (isEdited(finding.proposed_fix)) return 'Approved, edited, not re-checked'
  }
  return STATUS_LABELS[finding.status] ?? finding.status
}
