import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  ApiClientError,
  getFinding,
  getFixContent,
  listEvents,
  listFindings,
  postReview,
} from '../api/client'
import { AuditTrail } from '../components/AuditTrail'
import { ControlMapping } from '../components/ControlMapping'
import { RepositoryQuestions } from '../components/RepositoryQuestions'
import { DiffViewer } from '../components/DiffViewer'
import { ReviewActions } from '../components/ReviewActions'
import { RuleTitle } from '../components/RuleTitle'
import { SelfCheckBadge, humanGates } from '../components/SelfCheckBadge'
import { SeverityBadge } from '../components/SeverityBadge'
import { StatusBadge } from '../components/StatusBadge'
import {
  UNMET_EXPLANATION,
  findUnmetPrerequisites,
  normalizePrerequisite,
  type UnmetPrerequisite,
} from '../review/prerequisites'
import { CDK_EXPLAINER, cdkSource, isCdk } from '../review/cdk'
import { NOT_RECHECKED_MEANS, PASSED_MEANS, isEdited } from '../review/stage'
import type { Finding, ReviewEvent } from '../types/finding'

export function FindingDetailPage() {
  const { prId, findingId } = useParams<{ prId: string; findingId: string }>()
  const [finding, setFinding] = useState<Finding | null>(null)
  const [events, setEvents] = useState<ReviewEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [eventsLoading, setEventsLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [showAgentDiff, setShowAgentDiff] = useState(false)
  const [unmet, setUnmet] = useState<UnmetPrerequisite[]>([])
  // The corrected file, for the edit textarea. undefined until fetched and
  // when the fix has none stored; the edit button hides on undefined.
  const [fixContent, setFixContent] = useState<string | undefined>(undefined)

  const loadFinding = useCallback(async () => {
    if (!prId || !findingId) return
    setLoading(true)
    setError(null)
    try {
      const loaded = await getFinding(prId, findingId)
      setFinding(loaded)
      // Separate call, separate failure: a finding whose content is missing
      // is still reviewable (approve, reject), just not editable.
      if (loaded.proposed_fix?.diff) {
        try {
          setFixContent((await getFixContent(prId, findingId)).content)
        } catch {
          setFixContent(undefined)
        }
      } else {
        setFixContent(undefined)
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'Failed to load finding')
    } finally {
      setLoading(false)
    }
  }, [prId, findingId])

  const loadEvents = useCallback(async () => {
    if (!prId || !findingId) return
    setEventsLoading(true)
    try {
      const data = await listEvents(prId, findingId)
      setEvents(data.events)
    } catch {
      setEvents([])
    } finally {
      setEventsLoading(false)
    }
  }, [prId, findingId])

  useEffect(() => {
    loadFinding()
    loadEvents()
  }, [loadFinding, loadEvents])

  // Reads the whole PR partition to resolve the chain. Runs off `finding` so
  // it re-evaluates after a review lands: approving a prerequisite in another
  // tab should unblock this one on the next load, not stay stale.
  useEffect(() => {
    const chain = finding?.proposed_fix?.applies_after
    if (!prId || !chain || chain.length === 0) return

    let cancelled = false
    listFindings(prId)
      .then(async (data) => {
        const byId = new Map(data.findings.map((f) => [f.finding_id, f]))
        const result = await findUnmetPrerequisites(chain, byId)
        // Blocking on a stale computation would be worse than not blocking:
        // the server check still stands either way.
        if (!cancelled) setUnmet(result)
      })
      .catch(() => {
        if (!cancelled) setUnmet([])
      })

    return () => {
      cancelled = true
    }
  }, [prId, finding])

  async function handleReview(payload: {
    action: 'approved' | 'edited' | 'rejected'
    notes: string
    edited_content?: string
  }) {
    if (!prId || !findingId) return
    await postReview(prId, findingId, payload)
    setShowAgentDiff(false)
    await Promise.all([loadFinding(), loadEvents()])
  }

  if (!prId || !findingId) {
    return <p className="alert alert--error">Missing PR or finding ID.</p>
  }

  if (loading) {
    return <p className="muted">Loading finding…</p>
  }

  if (error || !finding) {
    return (
      <div className="page">
        <p className="alert alert--error">{error ?? 'Finding not found'}</p>
        <Link to={`/prs/${encodeURIComponent(prId)}`}>Back to findings list</Link>
      </div>
    )
  }

  const canReview = finding.status !== 'resolved'
  const awaitingRemediation = finding.status === 'raw' || finding.status === 'mapped'
  const chain = finding.proposed_fix?.applies_after ?? []
  // Derived rather than reset in the effect: state left over from the
  // previously-viewed finding must not block this one.
  const activeUnmet = chain.length > 0 ? unmet : []
  const blockedByChain = activeUnmet.length > 0
  // Any drafted diff is shown, including one the self-check rejected: a fix
  // held for review has a verified diff waiting for a decision, and a fix
  // that introduced one new finding is often one edit from passing -- the
  // reviewer can only make that edit if they can see it. The alerts above
  // say which case this is.
  const showDiff =
    Boolean(finding.proposed_fix?.diff) &&
    (finding.status === 'fix-proposed' ||
      finding.status === 'needs-human-only' ||
      finding.status === 'resolved')
  // A question the repository could not answer holds the fix just as an
  // assumption does, but it is a question, not a claim, and lives in the
  // questions record rather than being copied into assumptions. The alert
  // shows both, each as what it is.
  const assumptions = finding.proposed_fix?.assumptions ?? []
  // Work, not claims: what has to be done outside this file before the fix
  // does what it says. Its own alert, because the reviewer's job differs --
  // an assumption is checked, this is scheduled.
  const requiredElsewhere = finding.proposed_fix?.required_elsewhere ?? []
  const requiredInputs = finding.proposed_fix?.required_inputs ?? []
  const unanswered = (finding.proposed_fix?.questions ?? []).filter((q) => q.answer === 'unknown')

  return (
    <div className="page finding-page">
      <nav className="breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true"> / </span>
        <Link to={`/prs/${encodeURIComponent(prId)}`}>{prId}</Link>
        <span aria-hidden="true"> / </span>
        <span>{finding.finding_id}</span>
      </nav>

      <div className="finding-header">
        <div>
          <h1>
            {finding.title ? <RuleTitle title={finding.title} /> : <code>{finding.rule_id}</code>}
          </h1>
          <p className="finding-meta">
            <span>{finding.source}</span>
            {/* The heading is the rule's name; its id stays, because it is
                what looks the rule up. */}
            {finding.title && <code>{finding.rule_id}</code>}
            <span>·</span>
            {cdkSource(finding) && (
              <>
                <code>{cdkSource(finding)}</code>
                <span>·</span>
                <span>synthesized into</span>
              </>
            )}
            <code>{finding.file}</code>
            {finding.line_range?.[0] != null && (
              <>
                <span>·</span>
                <span>
                  {finding.line_range[1] != null && finding.line_range[1] !== finding.line_range[0]
                    ? `lines ${finding.line_range[0]}–${finding.line_range[1]}`
                    : `line ${finding.line_range[0]}`}
                </span>
              </>
            )}
          </p>
        </div>
        <div className="finding-header__badges">
          <SeverityBadge severity={finding.severity} source={finding.severity_source} />
          <StatusBadge status={finding.status} proposedFix={finding.proposed_fix} />
          <SelfCheckBadge proposedFix={finding.proposed_fix} targetType={finding.target_type} />
        </div>
      </div>

      {isCdk(finding) && (
        <div className="alert alert--info">
          <p>
            {CDK_EXPLAINER}
            {finding.origin?.construct_path && (
              <>
                {' '}
                The resource is <code>{finding.origin.construct_path}</code>
                {finding.origin.type && <> ({finding.origin.type})</>}.
              </>
            )}
          </p>
        </div>
      )}

      {finding.no_longer_detected && (
        <div className="alert alert--info">
          <p>
            <strong>No longer detected.</strong> The latest scan does not report this finding.
            Either the fix landed, the code went away, or the rule stopped matching — the scanner
            cannot tell which, so the finding is kept with its history rather than deleted. First
            absent {new Date(finding.no_longer_detected).toLocaleString()}.
          </p>
        </div>
      )}

      <section className="panel">
        <h2>Control mapping</h2>
        <ControlMapping mappings={finding.control_mappings} unmappedReason={finding.unmapped_reason} />
      </section>

      {finding.status === 'superseded' && (
        <section className="panel">
          <h2>Superseded</h2>
          <p>
            No fix was drafted for this finding: another fix on the same file already cleared the
            rule it fires on, and the scanner confirmed it no longer reports.
          </p>
          {finding.superseded_by && (
            <p>
              Cleared by{' '}
              <Link
                to={`/prs/${encodeURIComponent(prId)}/findings/${encodeURIComponent(finding.superseded_by)}`}
              >
                {finding.superseded_by}
              </Link>
              . That fix is still a proposal — if it is rejected, this finding comes back and will
              be remediated on its own.
            </p>
          )}
        </section>
      )}

      {(finding.proposed_fix?.rationale || finding.proposed_fix?.diff) && (
        <section className="panel">
          <h2>Remediation rationale</h2>
          {finding.proposed_fix.rationale?.trim() ? (
            <p>{finding.proposed_fix.rationale}</p>
          ) : (
            // Said, not hidden: a passing fix with nothing here read as if
            // the section had never existed.
            <p className="muted">
              No rationale given: the model returned none with this fix. Read the diff below
              for what it changes.
            </p>
          )}

          {finding.proposed_fix.suppression_attempt &&
            finding.proposed_fix.suppression_attempt.length > 0 && (
              <div className="alert alert--error">
                <p>
                  <strong>This fix tried to silence the scanner, not fix the finding.</strong> It
                  was rejected before being scanned — a suppression comment would clear the rule
                  without changing anything, and would otherwise have passed the self-check.
                </p>
                <ul>
                  {finding.proposed_fix.suppression_attempt.map((line) => (
                    <li key={line}>
                      <code>{line}</code>
                    </li>
                  ))}
                </ul>
                <p>
                  If the flagged configuration really is intentional, that's a human decision to
                  record here — not something the agent may assert for you.
                </p>
              </div>
            )}

          {finding.proposed_fix.stale_reason && (
            <div className="alert alert--warn">
              <p>
                <strong>This fix was reopened by the system.</strong>{' '}
                {finding.proposed_fix.stale_reason}
              </p>
            </div>
          )}

          {finding.proposed_fix.applies_after &&
            finding.proposed_fix.applies_after.length > 0 && (
              <div className="alert alert--warn">
                <p>
                  <strong>
                    This fix is drafted on top of{' '}
                    {finding.proposed_fix.applies_after.length} earlier fix
                    {finding.proposed_fix.applies_after.length === 1 ? '' : 'es'} to the same file.
                  </strong>{' '}
                  The diff below assumes those are already applied — on their own they do not
                  apply cleanly, and approving this one without them lands a change whose context
                  never existed. Review them first:
                </p>
                <ul>
                  {finding.proposed_fix.applies_after
                    .map(normalizePrerequisite)
                    .map((entry) => {
                      const blocker = activeUnmet.find((u) => u.finding_id === entry.finding_id)
                      return (
                        <li key={entry.finding_id}>
                          <Link
                            to={`/prs/${encodeURIComponent(prId)}/findings/${encodeURIComponent(entry.finding_id)}`}
                          >
                            {entry.finding_id}
                          </Link>
                          {blocker && <> — {UNMET_EXPLANATION[blocker.reason]}</>}
                        </li>
                      )
                    })}
                </ul>
              </div>
            )}

          {finding.proposed_fix.scan_errors &&
            finding.proposed_fix.scan_errors.length > 0 && (
              <div className="alert alert--error">
                <p>
                  <strong>The scanner could not parse this fix, so nothing was verified.</strong>{' '}
                  A file that does not parse produces no findings — which looks identical to a
                  finding that was cleared. The self-check was stopped rather than allowed to read
                  that silence as success.
                </p>
                <ul>
                  {finding.proposed_fix.scan_errors.map((f) => (
                    <li key={f}>
                      <code>{f}</code>
                    </li>
                  ))}
                </ul>
                <p>
                  The diff below is the agent's attempt, unverified. Treat it as a starting point,
                  not a proposal that passed anything.
                </p>
              </div>
            )}

          {finding.proposed_fix.dropped_resources &&
            finding.proposed_fix.dropped_resources.length > 0 && (
              <div className="alert alert--warn">
                <p>
                  <strong>This fix deletes infrastructure rather than tightening it.</strong>{' '}
                  Removing a resource always satisfies the scanner, because the thing that raised
                  the finding is gone — but it may remove something the running system depends on.
                  The scanner cannot tell the difference.
                </p>
                <ul>
                  {finding.proposed_fix.dropped_resources.map((r) => (
                    <li key={r}>
                      <code>{r}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}

          {requiredElsewhere.length > 0 && (
            <div className="alert alert--warn">
              <p>
                <strong>This fix needs changes outside this file.</strong> It applies cleanly
                without them, and the rescan cannot see what is missing — but until they are
                made, it breaks something or leaves the weakness in place:
              </p>
              <ul>
                {requiredElsewhere.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
          )}

          {requiredInputs.length > 0 && (
            <div className="alert alert--info">
              <p>
                <strong>
                  This fix adds {requiredInputs.length === 1 ? 'an input' : 'inputs'} with no default.
                </strong>{' '}
                The deploy stops until {requiredInputs.length === 1 ? 'it is' : 'each is'} given a value, so
                nothing changes by accident, but the value decides what the fix allows. Check the rationale
                for what to set:
              </p>
              <ul>
                {requiredInputs.map((name) => (
                  <li key={name}>
                    <code>{name}</code>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(assumptions.length > 0 || unanswered.length > 0) && (
            <div className="alert alert--warn">
              <p>
                <strong>This fix rests on facts the agent could not check.</strong>{' '}
                {finding.proposed_fix.questions?.length ? (
                  <>
                    It saw this one file and what it asked the repository (below) — not the
                    running system.
                  </>
                ) : (
                  <>
                    It saw only this one file — not the rest of the repository, nor the running
                    system.
                  </>
                )}{' '}
                Verify each of these before approving:
              </p>
              {assumptions.length > 0 && (
                <ul>
                  {assumptions.map((a) => (
                    <li key={a}>{a}</li>
                  ))}
                </ul>
              )}
              {unanswered.length > 0 && (
                <>
                  <p>
                    <strong>Asked, and the repository does not say</strong> — settle these from
                    the running system:
                  </p>
                  <ul>
                    {unanswered.map((q) => (
                      <li key={q.question}>
                        {q.question}
                        {q.explanation && <span className="muted"> — {q.explanation}</span>}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          )}

          {isEdited(finding.proposed_fix) && (
            <div className="alert alert--info">
              <p>
                <strong>Not re-checked.</strong> {NOT_RECHECKED_MEANS}
              </p>
            </div>
          )}

          {finding.proposed_fix.self_check_passed === true && (
            <div className="alert alert--info">
              <p>
                <strong>What this fix passed.</strong> {PASSED_MEANS}
              </p>
            </div>
          )}

          {/* Shown when the scanner itself rejected the fix. A clean rescan
              held by a human gate is not that, and says so through the badge
              and the assumptions / deletion alerts instead -- but a fix can
              be held by a gate *and* have introduced a new finding, and then
              the reviewer needs to see both. An edit is neither: it was
              never scanned, and says so above. */}
          {finding.proposed_fix.self_check_passed === false &&
            !isEdited(finding.proposed_fix) &&
            !finding.proposed_fix.suppression_attempt?.length &&
            !finding.proposed_fix.scan_errors?.length &&
            humanGates(finding.proposed_fix).length === 0 && (
            <div className="alert alert--warn">
              {/* cleared distinguishes two different failures: the fix missed
                  the original finding, or it cleared the original but
                  introduced new ones. The second is often one edit away from
                  passing; the first is not. Reporting both as a single
                  generic "self-check failed" understates the second case. */}
              {finding.proposed_fix.cleared === false ? (
                <p>
                  <strong>The rescan still reports this finding</strong> — the fix did not clear it.
                  Do not apply as-is.
                </p>
              ) : finding.proposed_fix.cleared === true ? (
                <p>
                  <strong>The rescan confirmed this finding cleared</strong>, but the fix introduced
                  new findings. Do not apply as-is without addressing them.
                </p>
              ) : (
                <p>The scanner did not confirm this fix. Do not apply as-is.</p>
              )}
              {finding.proposed_fix.self_check_new_findings &&
                finding.proposed_fix.self_check_new_findings.length > 0 && (
                  <>
                    <strong>New findings from self-check:</strong>
                    <ul>
                      {finding.proposed_fix.self_check_new_findings.map((id) => (
                        <li key={id}>
                          <code>{id}</code>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
            </div>
          )}
        </section>
      )}

      {finding.proposed_fix?.questions && finding.proposed_fix.questions.length > 0 && (
        <section className="panel">
          <h2>What the agent checked in the repository</h2>
          <p className="muted">
            Questions the draft asked instead of assuming. A <strong>yes</strong> or{' '}
            <strong>no</strong> cites the file and lines it rests on, verified against the
            snapshot before it was accepted; <strong>unknown</strong> means the repository does
            not say, and that question stays an assumption above.
          </p>
          <RepositoryQuestions questions={finding.proposed_fix.questions} />
        </section>
      )}

      {finding.status === 'needs-human-only' && !showDiff && (
        <section className="panel">
          <h2>Proposed fix</h2>
          <div className="alert alert--warn">
            No diff was drafted for this finding. Review the rationale and address it manually.
          </div>
        </section>
      )}

      {showDiff && (
        <section className="panel">
          <div className="panel__header">
            <h2>Proposed diff</h2>
            {finding.proposed_fix?.agent_diff && (
              <button
                type="button"
                className="btn btn--secondary btn--small"
                onClick={() => setShowAgentDiff((shown) => !shown)}
              >
                {showAgentDiff ? "Show reviewer's edit" : "Show agent's original"}
              </button>
            )}
          </div>
          <DiffViewer
            diff={
              showAgentDiff && finding.proposed_fix?.agent_diff
                ? finding.proposed_fix.agent_diff
                : finding.proposed_fix?.diff
            }
            fileName={finding.file}
          />
        </section>
      )}

      {canReview && (
        <ReviewActions
          disabled={awaitingRemediation || blockedByChain}
          // Reject stays live on a chain block, but not while remediation
          // hasn't run: there is no fix to refuse yet.
          allowReject={!awaitingRemediation && blockedByChain}
          disabledReason={
            awaitingRemediation
              ? 'Remediation has not run for this finding yet, so there is no proposed fix to accept or refuse. Review unlocks at status fix-proposed or needs-human-only.'
              : blockedByChain
                ? `This fix is drafted on top of ${activeUnmet
                    .map((u) => `${u.finding_id} (${UNMET_EXPLANATION[u.reason]})`)
                    .join(', ')}. Accepting it would record a decision that cannot be carried out, so approve and edit are held until that is settled. You can still reject it.`
                : undefined
          }
          currentContent={fixContent}
          onSubmit={handleReview}
        />
      )}

      {finding.status === 'resolved' && (
        <p className="alert alert--success">This finding has been resolved.</p>
      )}

      <section className="panel">
        <h2>Audit trail</h2>
        <AuditTrail events={events} loading={eventsLoading} />
      </section>
    </div>
  )
}
