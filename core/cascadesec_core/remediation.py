"""The drafting loop: for each file with open findings, draft a fix, prove it
by scanning the corrected file, apply the gates, and draft the next one on
top of it. Every runtime runs this one, over the Runtime it builds (fixes.py).

Moved from remediation-agent (portable-runtime-spec §12 phase 3), whose
module docstring says how a run is started and continued.
"""

import collections
import logging
import typing

from cascadesec_core import cdk
from cascadesec_core.chain import (diff_sha256, flagged_lines, group_by_file, keep_json_layout, remediation_order,
                                   unified_diff)
from cascadesec_core.drafting import fix_prompt, not_looked_up
from cascadesec_core.fixes import (chain_root, findings_on_file, open_findings, put_fixed_file, reopen_stale_fixes,
                                   self_check, snapshot, write_not_drafted, write_result, write_superseded)
from cascadesec_core.gates import (count_pairs, count_resource_triples, evaluate_self_check, find_added_suppressions,
                                   find_dropped_resources, is_position)
from cascadesec_core.mapping import DETECTION_ONLY_TARGET_TYPES, awaits_fix
from cascadesec_core.resources import required_inputs

logger = logging.getLogger(__name__)


class _Outcome(typing.NamedTuple):
    """What one finding's remediation produced.

    final_passed is the verdict written to the record; scanner_verified is
    the narrower question of whether the rescan proved this fix cleared its
    finding without introducing new ones. They differ whenever a
    human-review gate (a deleted resource, a declared assumption) overrides
    a clean rescan, and only the second one decides whether this fix becomes
    the base for the next finding in the file -- see remediate().
    """
    final_passed: bool
    scanner_verified: bool
    content: str | None
    rescan_counts: "collections.Counter | None"
    # The same counts per (source, rule_id, resource), for every rescan
    # finding that names its resource -- see count_resource_triples.
    # rescan_counts says how many times a rule fires; this says on what.
    rescan_triples: "collections.Counter | None"
    # This fix's diff, kept so the next fix in the file can record a hash of
    # it in its own applies_after. Only set when scanner_verified, for the
    # same reason content is: an unverified fix never becomes a base.
    diff: str | None


def remediate(rt, event):
    """Draft fixes for a PR's open findings, or one file's. `event` names them,
    and is also a continuation: when the result's `remaining` is not zero,
    pass the result back in to go on from where this run stopped. The caller's
    own module says what else it may carry."""
    pr_id = event["pr_id"]
    only_file = event.get("file")
    # A CDK app's source file: its findings are on synthesized templates,
    # and verifying a fix to it means synthesizing again (cdk.py;
    # docs/sandbox-spec.md §9 step 3).
    if cdk.is_cdk_source(only_file):
        return cdk.remediate_source(rt, event)
    resume_from = event.get("resume_from")
    if resume_from and not only_file:
        # A fix belongs to one file, so a chain can only be resumed per file.
        raise ValueError("resume_from requires file")

    # A finding on a synthesized CDK template is fixed in its app's source,
    # by the CDK path, which the pipeline reaches with the source file as
    # `file`. Never here, by the template's name: the template is not a
    # file anyone wrote, and this path has no re-synth to verify against.
    awaiting = [f for f in open_findings(rt, pr_id, only_file)
                if f.get("target_type") not in DETECTION_ONLY_TARGET_TYPES]

    # Counters start from the previous continuation's, so the number the
    # state machine reports for a file is the file's total, not the last
    # invocation's share of it. A first invocation carries none of these.
    fix_proposed_count = event.get("fix_proposed_count", 0)
    needs_human_count = event.get("needs_human_only_count", 0)
    superseded_count = event.get("superseded_count", 0)
    not_drafted_count = event.get("not_drafted_count", 0)
    error_count = event.get("error_count", 0)
    # How many of this invocation's findings were left untouched, and the fix
    # the next invocation should root at. Both stay at their defaults unless
    # the time budget stops the loop.
    remaining = 0
    resume_at = None

    groups = list(group_by_file(awaiting))
    # A file can have nothing open and still need drafting: a fix on it may
    # be stale, which only the file's own records can say (below). The
    # pipeline asks for such a file by name (github-gateway's select_files).
    if only_file and not groups:
        groups = [(only_file, [])]

    for file_path, findings in groups:
        if remaining:
            # Out of time on an earlier file (whole-PR mode only; per-file
            # mode has one file). Counted so the caller knows work is left.
            remaining += len(findings)
            continue
        try:
            on_file = findings_on_file(rt, pr_id, file_path)
            # Before the root is chosen, so a reopened accepted fix is not
            # chosen as it, and its findings are drafted in this run. Not on
            # a continuation: the first invocation already did it, and the
            # chain it resumes was drafted on the snapshot this run read. A
            # push landing meanwhile replaces the snapshot, and reopening
            # the resume root then would unpick the chain mid-run.
            reopened = [] if resume_from else reopen_stale_fixes(rt, pr_id, file_path, on_file)
            # A reopened finding whose rule has since been triaged out goes
            # back to raw and stays there.
            findings = sorted(findings + [f for f in reopened if awaits_fix(f)],
                              key=remediation_order)
            if not findings:
                continue
            base_content, baseline_counts, baseline_triples, applies_after, base_sha256 = chain_root(
                rt, pr_id, file_path, resume_from, on_file=on_file,
            )
            # The scanner's line numbers refer to this, not to the chain's
            # content -- see flagged_lines.
            original_content = snapshot(rt, pr_id, file_path)
        except Exception:
            # Nothing in this file can be remediated without its base, and the
            # failure is the file's, not any one finding's.
            logger.exception("could not establish the chain root for %s", file_path)
            error_count += len(findings)
            continue
        # (source, rule_id) -> the fix that took it to zero in this run. Rules
        # overlap between and within the two scanners, so one fix routinely
        # clears more than its own finding: on demo-1, CKV_AWS_145 wants KMS
        # and aws-s3-enable-bucket-encryption wants any encryption, so a KMS
        # fix satisfies both.
        cleared_by = {}
        # (source, rule_id, resource) -> the fix that stopped the rule firing
        # on that resource. The per-resource form of cleared_by, for files
        # where one rule fires on several resources and a fix settles one of
        # them at a time -- see count_resource_triples.
        resolved_by = {}
        # Drafts this run has already spent on this file. In per-file mode the
        # counters carried in from a continuation are this file's, so the
        # budget spans continuations; in whole-PR mode they are the PR's, and
        # the budget is per invocation.
        drafted = (fix_proposed_count + needs_human_count) if only_file else 0

        for index, finding in enumerate(findings):
            # Yield rather than be killed. A timeout mid-finding would lose
            # the model call in flight and, worse, leave no return value, so
            # the state machine could not tell where the chain got to. The
            # check is before the finding starts because that is the only
            # point where stopping costs nothing.
            if rt.time_left_ms() < rt.reserve_ms:
                remaining = len(findings) - index
                resume_at = applies_after[-1]["finding_id"] if applies_after else None
                logger.info(
                    "yielding on %s with %d finding(s) left; chain resumes at %s",
                    file_path, remaining, resume_at,
                )
                break

            # An earlier fix in this file already removed this rule, so there
            # is nothing left to fix. Remediating anyway is not just wasted:
            # the model is handed a file where the issue is already gone,
            # returns it unchanged, and evaluate_self_check compares a rescan
            # count of 0 against a baseline of 0 -- `0 < 0` is False, so a
            # finding that is genuinely resolved would be written up as a fix
            # that failed to clear it.
            target = (finding.get("source"), finding.get("rule_id"))
            # cleared_by only knows about fixes drafted in this run. A rule the
            # accepted chain already took to zero -- which is what a baseline
            # of 0 means when there is a root -- was cleared by that chain, and
            # the root is the fix whose content was just rescanned to prove it.
            # Observed live before this existed: two findings an approved fix
            # had cleared were drafted anyway, the model returned the file
            # unchanged saying the rule was already satisfied, and the empty
            # diff was scored `cleared=False`.
            if target not in cleared_by and applies_after and baseline_counts[target] == 0:
                cleared_by[target] = applies_after[-1]["finding_id"]
            superseded_by = cleared_by.get(target)
            # The same question per resource, for the rule that is still
            # firing elsewhere in the file. Only asked when the baseline
            # names resources at all: a rescan from a scanner without the
            # field would leave the set empty, and "not in an empty set"
            # would supersede everything behind the first fix. Nor when the
            # finding's resource is a position, which any fix above it
            # moves: the rule would look gone from a resource it still
            # fires on (is_position).
            triple = target + (finding.get("resource"),)
            if (superseded_by is None and finding.get("resource") and not is_position(finding)
                    and baseline_triples):
                if triple not in resolved_by and applies_after and triple not in baseline_triples:
                    resolved_by[triple] = applies_after[-1]["finding_id"]
                superseded_by = resolved_by.get(triple)
            if superseded_by is not None:
                logger.info(
                    "finding %s superseded by %s", finding["finding_id"], superseded_by,
                )
                write_superseded(rt, finding, superseded_by)
                superseded_count += 1
                continue

            # Checked after the supersede, not before: a superseded finding
            # costs nothing, and telling it "over budget" would hide that an
            # earlier fix already resolved it.
            if drafted >= rt.max_drafts_per_file:
                logger.info(
                    "finding %s not drafted: %d of %d drafts spent on %s",
                    finding["finding_id"], drafted, rt.max_drafts_per_file, file_path,
                )
                write_not_drafted(rt, finding, drafted)
                not_drafted_count += 1
                continue

            try:
                outcome = _remediate_finding(
                    rt, pr_id, finding, base_content, baseline_counts, list(applies_after),
                    flagged_lines(original_content, finding), base_sha256=base_sha256,
                    baseline_triples=baseline_triples,
                )
            except Exception:
                # One finding's failure shouldn't abandon the rest of the file.
                # The status is unchanged, so a re-run retries this finding. The
                # chain is not advanced, so the next finding is drafted against
                # the same base as this one was.
                logger.exception("remediation failed for finding %s", finding.get("finding_id"))
                error_count += 1
                continue

            drafted += 1
            if outcome.final_passed:
                fix_proposed_count += 1
            else:
                needs_human_count += 1

            # scanner_verified, not final_passed: a fix held for human review
            # because it deletes a resource or rests on an assumption is still
            # a coherent edit that cleared its finding, and the next fix should
            # build on it. A fix the scanner rejected -- suppression, unparseable,
            # didn't clear, introduced new findings -- is not, and would poison
            # every fix after it in this file.
            if outcome.scanner_verified:
                # Record what this fix took to zero before the baseline moves,
                # so a later finding on one of those rules can be told which
                # fix resolved it rather than just that it is gone.
                for pair, previous in baseline_counts.items():
                    if previous > 0 and outcome.rescan_counts[pair] == 0:
                        cleared_by[pair] = finding["finding_id"]
                # Keys, not Counter subtraction: a resource is resolved when
                # the rule stops firing on it at all. Subtracting counts
                # would call one of two instances on it resolved, and
                # supersede the finding on the other.
                for triple in baseline_triples.keys() - outcome.rescan_triples.keys():
                    resolved_by[triple] = finding["finding_id"]

                base_content = outcome.content
                baseline_counts = outcome.rescan_counts
                baseline_triples = outcome.rescan_triples
                # The hash is what makes staleness detectable at review time:
                # review-api compares it against the prerequisite's *current*
                # diff, so a reviewer editing an earlier fix invalidates every
                # fix drafted on top of it without either side reconstructing
                # file content. See docs/fix-chain-review-spec.md §2.
                applies_after.append({
                    "finding_id": finding["finding_id"],
                    "diff_sha256": diff_sha256(outcome.diff),
                })

    result = {
        "pr_id": pr_id,
        "fix_proposed_count": fix_proposed_count,
        "needs_human_only_count": needs_human_count,
        "superseded_count": superseded_count,
        "not_drafted_count": not_drafted_count,
        "error_count": error_count,
        # Non-zero means "invoke me again with this output as the input".
        "remaining": remaining,
    }
    if only_file:
        result["file"] = only_file
        # Only meaningful per file: a whole-PR invocation that ran out of time
        # reports how much is left, and a re-invoke roots where it always did.
        if remaining and resume_at:
            result["resume_from"] = resume_at
    return result


def _remediate_finding(rt, pr_id, finding, base_content, baseline_counts, applies_after, flagged="",
                       base_sha256=None, baseline_triples=None):
    finding_id = finding["finding_id"]
    file_path = finding["file"]

    # base_content is the file as the previous accepted fix in this file left
    # it, not the pristine snapshot, so the model is shown what it is actually
    # editing and the diff is minimal against that.
    remediation = rt.draft(fix_prompt(finding, base_content, flagged=flagged, can_ask=bool(rt.ask)),
                           finding_id, "draft")
    questions = remediation.get("questions") or []
    answers = []
    if questions and rt.ask:
        # The draft above was made without knowing these. Ask, then draft
        # again with the answers in front of the model.
        answers = rt.ask(pr_id, questions)
        remediation = rt.draft(fix_prompt(finding, base_content, answers, flagged=flagged), finding_id,
                               "redraft" if answers else "draft")
        # A redraft may not ask again: there is no second lookup, so whatever
        # it still wants to know is recorded as asked and unanswered.
        answers += [not_looked_up(q, "Asked after the lookup; there is no second one.")
                    for q in remediation.get("questions") or []]
    elif questions:
        answers = [not_looked_up(q, "No context-agent is deployed to answer it.") for q in questions]
    corrected_content = keep_json_layout(base_content, remediation["corrected_file_content"], file_path)
    rationale = remediation["rationale"]
    # The model's own claims, and nothing else. A question the repository
    # could not settle is not folded in here as a question-shaped "fact":
    # it stays in the questions record as unknown, and holds the fix from
    # there (below). One list, one meaning -- and no duplicate when the model
    # has already restated the unanswered question as the claim it relies on.
    assumptions = list(remediation.get("assumptions") or [])
    required_elsewhere = list(remediation.get("required_elsewhere") or [])
    unanswered = [a["question"] for a in answers if a["answer"] == "unknown"]

    diff_text = unified_diff(base_content, corrected_content, file_path)
    # Not a gate: a missing value stops the deploy loudly. Recorded so the
    # reviewer sees what the deployer will be asked for, whether or not the
    # model mentioned it (decided 2026-12-21).
    new_inputs = sorted(required_inputs(corrected_content, file_path)
                        - required_inputs(base_content, file_path))

    # Gate before the self-check, not after: a suppression would *pass* the
    # self-check by construction, so there is no point scanning it.
    suppressions = find_added_suppressions(diff_text)
    if suppressions:
        logger.warning(
            "remediation for finding %s tried to suppress the scanner rather than fix it: %s",
            finding_id, suppressions,
        )
        write_result(
            rt, finding, diff_text, rationale,
            self_check_passed=False, self_check_new_findings=[], cleared=False,
            suppression_attempt=suppressions, applies_after=applies_after,
            questions=answers, base_sha256=base_sha256,
        )
        return _Outcome(False, False, None, None, None, None)

    put_fixed_file(rt, pr_id, finding_id, file_path, corrected_content)
    rescan_findings, scan_errors = self_check(rt, pr_id, finding_id)

    # The scanner could not parse what the agent wrote. An unparseable file
    # yields no findings, and evaluate_self_check reads no findings as "the
    # rule stopped firing" -- so a fix that breaks the syntax outright would
    # otherwise come back self_check_passed=True, exactly the false pass the
    # suppression gate above exists to prevent. Nothing was proven here, so
    # there is no verdict to compute: return before evaluating.
    if scan_errors:
        logger.warning(
            "remediation for finding %s did not parse: %s", finding_id, scan_errors,
        )
        write_result(
            rt, finding, diff_text, rationale,
            self_check_passed=False, self_check_new_findings=[], cleared=False,
            assumptions=assumptions, scan_errors=scan_errors,
            applies_after=applies_after, questions=answers, base_sha256=base_sha256,
        )
        return _Outcome(False, False, None, None, None, None)

    self_check_passed, self_check_new_findings, cleared = evaluate_self_check(
        finding, rescan_findings, baseline_counts, baseline_triples
    )
    # Kept so an accepted fix can hand its own finding set to the next fix in
    # this file as that fix's baseline.
    rescan_counts = count_pairs(rescan_findings)
    scanner_verified = self_check_passed

    # A clean rescan proves the finding is gone. It says nothing about whether
    # the infrastructure still works, and these two cases are exactly where
    # that gap bites: a deleted resource always scans clean, and a fix resting
    # on an unverifiable claim scans clean whether or not the claim is true.
    # Both stay proposals a human has to weigh, so the verdict is overridden
    # even when the scanner is satisfied. Scanned first regardless -- the
    # rescan result is still worth showing the reviewer.
    # A record from before the target_type split has none, and was Terraform
    # by construction: nothing else was admitted to the scanner then.
    dropped_resources = find_dropped_resources(
        base_content, corrected_content, finding.get("target_type", "terraform")
    )
    # An unanswered question is the third gate: "we looked and the
    # repository does not say" is still something the fix may rest on, and
    # the model is not trusted to decide that it does not.
    # Work the fix needs outside this file is the fourth: applied without it,
    # the fix breaks something or leaves the weakness, however clean the scan.
    if dropped_resources or assumptions or unanswered or required_elsewhere:
        logger.info(
            "finding %s held for human review (dropped=%s, assumptions=%s, unanswered=%s, "
            "required_elsewhere=%s)",
            finding_id, dropped_resources, assumptions, unanswered, required_elsewhere,
        )
        self_check_passed = False

    write_result(
        rt, finding, diff_text, rationale, self_check_passed, self_check_new_findings, cleared,
        dropped_resources=dropped_resources, assumptions=assumptions,
        applies_after=applies_after, questions=answers, base_sha256=base_sha256,
        required_elsewhere=required_elsewhere, required_inputs=new_inputs,
    )
    return _Outcome(
        self_check_passed,
        scanner_verified,
        corrected_content if scanner_verified else None,
        rescan_counts if scanner_verified else None,
        count_resource_triples(rescan_findings) if scanner_verified else None,
        diff_text if scanner_verified else None,
    )
