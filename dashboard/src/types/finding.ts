/** Mirrors spec §5 FindingRecord + ReviewEvent shapes from review-api. */

export type FindingStatus =
  | 'raw'
  | 'mapped'
  | 'fix-proposed'
  | 'needs-human-only'
  /** Another fix on the same file already cleared this finding's rule, so no
   *  fix was drafted for it. Conditional on that fix surviving review: if it
   *  is rejected, this finding comes back. Not 'resolved', which means a human
   *  accepted something. */
  | 'superseded'
  /** The file's draft budget ran out before this finding was reached, so no
   *  fix was drafted and nothing has been decided about it. Its own status
   *  rather than 'mapped', so the count of what was not drafted is visible
   *  instead of reading as "still waiting". The next run picks it up again;
   *  once the drafted fixes are accepted, most come back superseded. */
  | 'not-drafted'
  | 'resolved'

/** Why a raw finding has no control, as mapping-agent recorded it. The
 *  first three come from corpus/rule_mappings.json's `unmapped` section,
 *  where someone judged the rule; `unreviewed` means the rule is in neither
 *  section, and is the only one that is work waiting. */
export type UnmappedReason = 'no-control' | 'hygiene' | 'not-fixable' | 'unreviewed'

export type ReviewAction = 'approved' | 'edited' | 'rejected'

/** What can appear in an audit trail. "reopened" and "committed" are never
 *  submitted by a person: the system writes "reopened" when an edit upstream,
 *  or a push under a fix, invalidates a fix that had already been drafted or
 *  accepted, and "committed" when github-committer lands a fix on the PR
 *  branch. Kept distinct from ReviewAction so neither can be posted to the
 *  review endpoint by mistake. */
export type AuditAction = ReviewAction | 'reopened' | 'committed'

/** One control a finding's rule maps to. Since mapping by lookup
 *  (docs/completion.md phase 2 step 5) it carries the control's title, and
 *  citation_span is the excerpt reviewed in corpus/frameworks/. rationale is
 *  only on findings a model mapped before then. */
export interface ControlMapping {
  framework: string
  control_id: string
  title?: string
  control_text_ref?: string
  citation_span?: string
  rationale?: string
}

/** Where a repository answer came from. The excerpt was checked against the
 *  cited lines by context-agent before the answer was accepted; a citation
 *  that did not verify was dropped, and an answer left without one became
 *  'unknown'. So what reaches the UI is verified, and it can be shown as
 *  fact rather than as a claim. */
export interface RepositoryCitation {
  file: string
  line_range: [number, number]
  excerpt: string
}

/** A question the draft asked about the rest of the repository instead of
 *  guessing, and what context-agent found. 'yes' and 'no' always carry at
 *  least one citation. 'unknown' means the repository does not say (or the
 *  question was never put to it -- the explanation says which); it holds
 *  the fix for review the way an assumption does, from here, and is not
 *  copied into `assumptions`, which are the model's own claims. */
export interface RepositoryQuestion {
  question: string
  answer: 'yes' | 'no' | 'unknown'
  explanation: string
  citations: RepositoryCitation[]
}

export interface ProposedFix {
  diff?: string
  /** True when the model returned no rationale with the fix. */
  rationale_missing?: boolean
  /** The file the fix edits, when it is not the finding's own: a CDK
   *  finding is on a synthesized template, and its fix is to the app's
   *  source (docs/sandbox-spec.md §9 step 3). */
  file?: string
  /** The agent's original diff, preserved the first time a reviewer edits the
   *  fix and never overwritten afterwards. Null/absent until an edit happens
   *  -- that's what lets the UI offer an "agent's original / reviewer's edit"
   *  toggle only when there's something to toggle to. */
  agent_diff?: string | null
  rationale?: string
  self_check_passed?: boolean
  self_check_new_findings?: string[]
  /** Whether the rescan confirmed the original finding is gone -- distinct
   *  from self_check_passed, which also requires no new findings. A fix can
   *  clear the original and still fail the self-check by introducing new
   *  ones; without this field that case is indistinguishable from a fix that
   *  missed the original entirely. Absent on records written before this
   *  field existed. */
  cleared?: boolean
  /** Suppression directives the agent tried to add (tfsec:ignore, checkov:skip
   *  and friends). Non-empty means the fix was refused before it was ever
   *  scanned: silencing a rule would pass the self-check by construction, so
   *  it can never be treated as a fix. */
  suppression_attempt?: string[]
  /** Resources the fix deletes outright rather than tightening. Deleting
   *  always satisfies the scanner, so these are held for review however clean
   *  the rescan came back. */
  dropped_resources?: string[]
  /** Facts the fix depends on that the agent could not verify: its own
   *  claims, worded as claims. Non-empty forces human review, as does an
   *  'unknown' in `questions`. */
  assumptions?: string[]
  /** Work the fix needs and this file does not do -- a grant on a role
   *  defined elsewhere, a destination for logs it turns on -- without which
   *  it applies cleanly and then breaks something or leaves the weakness in
   *  place. Not a claim like `assumptions`: something nobody has done yet.
   *  Non-empty forces human review. Absent on records written before the
   *  field existed. */
  required_elsewhere?: string[]
  /** Parameters or variables with no default that the fix adds, found from
   *  the file, not from what the model said. Not a gate: a missing value
   *  stops the deploy before anything changes. The value the deployer gives
   *  decides what the fix does, so it is shown. Absent on records written
   *  before 2026-12-21. */
  required_inputs?: string[]
  /** What the draft asked about the repository and what it was told, with
   *  citations. Absent on records written before context-agent existed;
   *  empty when the draft had nothing to ask. */
  questions?: RepositoryQuestion[]
  /** The fixes, in order, this one is drafted on top of -- empty means it
   *  applies to the pristine file. Every file in this project carries several
   *  findings, so most fixes are not independent: this diff will not apply
   *  cleanly unless these have been applied first. Preserved across a
   *  reviewer's edit, unlike the self-check fields, because editing a diff
   *  does not change what it is rooted on. */
  applies_after?: Prerequisite[]
  /** Set by the system when a prerequisite was edited after this fix was
   *  drafted on it, which sends the fix back to needs-human-only however it
   *  had been decided before. Explains why a fix the reviewer remembers
   *  resolving is open again. */
  stale_reason?: string
  /** Hash of the snapshot file the fix's chain was drafted on. A fix is a
   *  whole corrected file, so it can only replace that version; absent on
   *  fixes drafted before it was recorded, which can be neither posted nor
   *  committed. */
  base_sha256?: string | null
  /** Set once github-committer has landed the fix on the PR branch
   *  (write-back-spec §7), or found it already there. */
  committed?: { sha: string; request_id: string; at: string }
  /** Files the scanner could not parse when rescanning the fix. Non-empty means
   *  the fix was never actually verified -- an unparseable file produces no
   *  findings, which the self-check would otherwise read as the finding having
   *  been cleared. Distinct from a fix that was verified and failed, and the
   *  reviewer has to be told which one this is. */
  scan_errors?: string[]
}

/** One link in a fix chain: an earlier finding on the same file whose fix
 *  this one was drafted on top of.
 *
 *  diff_sha256 is a hash of that prerequisite's diff *as it stood when this
 *  fix was drafted*, which is what makes staleness detectable without either
 *  side reconstructing file content: if the reviewer edits the prerequisite,
 *  the hash stops matching and this fix is known to be rooted on something
 *  that no longer exists. Optional because records written before the chain
 *  carried hashes are still readable; absent means unverifiable, not fresh.
 */
export interface Prerequisite {
  finding_id: string
  diff_sha256?: string
}

/** Where a finding on a synthesized CDK template came from: the resource
 *  it is on, and the source line that made it. The app's own metadata, so a
 *  claim rather than a fact; it places the finding, and decides nothing. */
export interface CdkOrigin {
  app?: string | null
  stack?: string | null
  logical_id?: string | null
  construct_path?: string | null
  type?: string | null
  file?: string | null
  line?: number | null
  /** The lines that set a property on the resource, under CDK_DEBUG. */
  assignments?: { property: string; file: string; line: number }[]
}

export interface Finding {
  pk: string
  sk: string
  finding_id: string
  /** What to re-run to verify a fix: `terraform`, `opentofu`, `kubernetes`,
   *  `arm`, `bicep`, `cloudformation`, or `cdk` for a template the sandbox
   *  synthesized (see review/cdk.ts). Replaced `iac_type` on 2026-09-16
   *  (docs/multi-iac-spec.md §3.1); absent on records not re-scanned since.
   *  Some values are covered by only one of the two scanners -- see
   *  review/coverage.ts. */
  target_type?: string
  /** What kind of problem, and so which remediation path:
   *  `misconfiguration`, `secret`, `vulnerability`. Does not derive from
   *  `target_type` -- a secret in a .tfvars is `terraform` + `secret`. */
  finding_class?: string
  /** Only on a `cdk` finding: the source line behind it. */
  origin?: CdkOrigin | null
  source: string
  rule_id: string
  /** The scanner's own name for the rule. Absent on records written before
   *  iac-scanner kept it (2026-09-21). */
  title?: string
  file: string
  line_range?: [number | null, number | null]
  severity?: string
  /** "cascadesec" when `severity` is CascadeSec's rating from
   *  corpus/checkov_severity.json rather than the tool's: checkov rates none
   *  of its findings. Absent when the tool rated it. */
  severity_source?: string
  control_mappings?: ControlMapping[]
  status: FindingStatus
  /** Only on a raw finding mapping-agent examined and found no candidate
   *  for. Absent on a raw finding means it was never examined. */
  unmapped_reason?: UnmappedReason
  /** Set with status 'superseded': the finding whose fix cleared this one. */
  superseded_by?: string
  /** Set with status 'not-drafted': which budget ran out, and how far it got. */
  not_drafted_reason?: string
  proposed_fix?: ProposedFix | null
  created_at?: string
  updated_at?: string
  /** When a scan of this PR first stopped reporting this finding: the fix
   *  landed, the file went away, or a tool upgrade dropped the rule -- they
   *  are indistinguishable from here, so it is marked rather than deleted
   *  and the review trail stays. Cleared if it fires again. Absent means it
   *  was in the most recent scan. */
  no_longer_detected?: string
  /** When a scan last reported this finding. Absent on records written
   *  before the scanner started recording it. */
  last_seen_at?: string
}

export interface ReviewEvent {
  pk: string
  sk: string
  finding_id: string
  pr_id?: string
  /** The reviewer's email, "system", or "github:<login>" for an approval
   *  made by clicking Commit fixes on GitHub. */
  actor: string
  /** With a GitHub actor: the account's numeric id, which, unlike the
   *  login, cannot be renamed or reused. */
  github_user_id?: number
  action: AuditAction
  notes?: string
  /** The diff a reviewer submitted with an "edited" decision, stored verbatim
   *  on the event so the audit record is self-contained even if the finding
   *  itself is edited again later. */
  edited_diff?: string | null
  created_at: string
}

export interface FindingsListResponse {
  pr_id: string
  count: number
  findings: Finding[]
}

export interface EventsListResponse {
  finding_id: string
  count: number
  events: ReviewEvent[]
}

export interface ReviewResponse {
  finding_id: string
  action: ReviewAction
  status: string | null
  recorded_at: string
  /** Fixes this decision sent back to needs-human-only, because they were
   *  drafted on the diff it just replaced. Surfaced to the reviewer who caused
   *  it rather than left to appear in someone else's queue. */
  reopened_dependents?: string[]
}

export interface ApiError {
  error: string
}
