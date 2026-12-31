"""The findings a remediation run reads and the fixes it writes, through the
RecordStore and BlobStore ports: what is open, where a file's chain starts,
which fixes have gone stale, and the record each outcome leaves.

Moved from remediation-agent (portable-runtime-spec §12 phase 3).
"""

import json
import logging
import typing
from datetime import datetime, timezone

from cascadesec_core.chain import content_sha256, diff_sha256, stale_reason
from cascadesec_core.gates import count_pairs, count_resource_triples
from cascadesec_core.mapping import awaits_fix, reopened_status
from cascadesec_core.records import Conflict, StatusIs

logger = logging.getLogger(__name__)


class Runtime(typing.NamedTuple):
    """What remediation is given to work with. Each runtime builds its own;
    nothing here says which one it is.

    records, blobs   the ports (records.py, blobs.py)
    draft            draft(prompt, finding_id, call) -> the model's draft, as
                     drafting.parse returns it. `call` names which request
                     this is, for whatever the runtime counts
    scan             scan(label, prefix) -> (findings, scan errors) for the
                     files under a blob prefix, recording nothing. It raises
                     if the scan did not happen: no findings has to mean the
                     scanner looked and found none
    ask              ask(pr_id, questions) -> answers about the repository, in
                     question order, or None when nothing can answer
    max_drafts_per_file
    time_left_ms     milliseconds before this run is cut off; without a limit,
                     infinity, and the loop never yields
    reserve_ms       what one finding may take. Less than this left, and the
                     loop stops and says where to resume
    """
    records: object
    blobs: object
    draft: typing.Callable
    scan: typing.Callable
    ask: typing.Callable | None = None
    max_drafts_per_file: int = 8
    time_left_ms: typing.Callable = lambda: float("inf")
    reserve_ms: int = 0


def _now():
    return datetime.now(timezone.utc).isoformat()


def read_text(rt, key):
    return rt.blobs.get(key).decode("utf-8")


def read_json(rt, key):
    return json.loads(read_text(rt, key))


def snapshot(rt, pr_id, file_path):
    """A file as the scanner read it."""
    return read_text(rt, f"scans/{pr_id}/{file_path}")


def put_fixed_file(rt, pr_id, finding_id, file_path, content):
    rt.blobs.put(f"{self_check_prefix(pr_id, finding_id)}{file_path}", content.encode("utf-8"))


def self_check(rt, pr_id, finding_id, prefix=None):
    """(findings, scan errors) from scanning a fix's corrected file, or
    `prefix` when what is scanned is not the file itself. A scanner that
    crashed or timed out raises, which leaves the finding's status as it was
    for a re-run to retry: nothing was learned about this fix either way."""
    return rt.scan(f"{pr_id}-self-check-{finding_id}", prefix or self_check_prefix(pr_id, finding_id))


def self_check_prefix(pr_id, finding_id):
    """Where one fix's corrected file lives, and the prefix the self-check
    scans.

    Not under `scans/<pr_id>/`: the scanner lists that recursively and takes
    every .tf under it, so a copy there would be read as source by the next
    scan. Not under `scans/` at all any more: that prefix expires at 90 days,
    an S3 lifecycle rule cannot exempt a sub-prefix, and this file is no
    longer scratch -- it is the fix's content, read back as the base for every
    fix drafted on top of it and overwritten by a reviewer's edit. review-api's
    _content_key must build the identical key.
    """
    return f"fixes/{pr_id}/{finding_id}/"


def findings_of(rt, pr_id):
    """Every finding on a PR, in every status, in the order of their ids."""
    return rt.records.query(f"PR#{pr_id}", "FINDING#")


def findings_on_file(rt, pr_id, file_path):
    return [f for f in findings_of(rt, pr_id) if f.get("file") == file_path]


def open_findings(rt, pr_id, only_file=None):
    """Findings that await a fix (awaits_fix): something to draft, or to
    supersede if a fix already cleared it."""
    return [f for f in findings_of(rt, pr_id)
            if (not only_file or f.get("file") == only_file) and awaits_fix(f)]


def chain_root(rt, pr_id, file_path, resume_from=None, on_file=None):
    """Where this file's chain starts: (content, finding counts by rule,
    finding counts by rule and resource, applies_after, base_sha256).

    base_sha256 is the hash of the snapshot file the whole chain descends
    from. A chain rooted at a fix inherits the fix's own, so every link
    records the same one; a fix from before it was recorded has none, and
    neither does anything drafted on it. github-gateway compares it with the
    file at the PR head before posting a chain's corrected file, because
    posting it over any other version reverts what changed in between
    (docs/write-back-spec.md §8).

    The pristine snapshot, unless a fix on this file has already been accepted
    -- then the chain starts from the *last* accepted fix's corrected file, so
    everything drafted now is drafted on top of what a reviewer has already
    said yes to. That is what makes a reopened dependent recoverable: after a
    reviewer edits f1, f2 is reopened and redrafted here against
    the edited f1, not against a snapshot that never had f1 in it.
    docs/reviewer-edit-spec.md §2.3.

    Accepted means status "resolved", which is trustworthy now that a
    rejection retracts it (review-api). Among several resolved fixes on one
    file the last is the one with the longest chain: applies_after is
    cumulative, so the longest one has every other applied already.

    Two accepted fixes are not roots (write-back-spec §7). A committed one:
    its content is on the branch, so the snapshot already has it, and
    rooting on the stored copy would redraft on a file without whatever was
    pushed after it. And a stale one, whose base is not the snapshot: the
    handler reopens those before calling this (reopen_stale_fixes), so
    they are no longer "resolved" here.

    resume_from overrides that: it names the fix a previous invocation of
    this same run stopped after (see handler), and the chain roots there
    regardless of its status. A fix drafted ten minutes ago and not yet
    reviewed is exactly as good a base as it was when the previous invocation
    built on it -- rooting at the accepted fix instead would redraft the rest
    of the file as competing rewrites of the same lines, which is the problem
    the chain exists to prevent.

    The counts for the root are the finding set of its content. For the
    snapshot that is the original scan, already in the table. For a fix it is
    a rescan: the fix's own self-check counts are stale if a reviewer edited
    it, and the difference is exactly the case this exists for, so it is not
    worth the two code paths to skip the invoke when it would be safe.
    """
    if on_file is None:
        on_file = findings_on_file(rt, pr_id, file_path)
    if resume_from:
        root = next((f for f in on_file if f["finding_id"] == resume_from), None)
        if root is None or not (root.get("proposed_fix") or {}).get("diff"):
            raise RuntimeError(f"resume_from {resume_from} is not a drafted fix on {file_path}")
    else:
        accepted = [
            f for f in on_file
            if f.get("status") == "resolved" and (f.get("proposed_fix") or {}).get("diff")
            and not f["proposed_fix"].get("committed")
        ]
        if not accepted:
            # The original scan's counts, across every status. Counts rather
            # than a set: one file often carries several instances of the same
            # rule (three open-ingress rules in one security group, say), and
            # the self-check has to distinguish "one of them was fixed" from
            # "none".
            counts = count_pairs(on_file)
            content = snapshot(rt, pr_id, file_path)
            return content, counts, count_resource_triples(on_file), [], content_sha256(content)
        root = max(accepted, key=lambda f: len(f["proposed_fix"].get("applies_after") or []))

    root_id = root["finding_id"]
    logger.info(
        "chain for %s roots at %s fix %s",
        file_path, "resumed" if resume_from else "accepted", root_id,
    )

    key = f"{self_check_prefix(pr_id, root_id)}{file_path}"
    content = read_text(rt, key)

    rescan_findings, scan_errors = self_check(rt, pr_id, root_id)
    if scan_errors:
        # The accepted content does not parse. Most likely a reviewer's edit
        # broke it. Nothing can be drafted on a base the scanner cannot read.
        raise RuntimeError(f"root fix {root_id} does not parse: {scan_errors}")
    counts = count_pairs(rescan_findings)

    chain = list(root["proposed_fix"].get("applies_after") or [])
    chain.append({"finding_id": root_id, "diff_sha256": diff_sha256(root["proposed_fix"]["diff"])})
    return (content, counts, count_resource_triples(rescan_findings), chain,
            root["proposed_fix"].get("base_sha256"))


def reopen_stale_fixes(rt, pr_id, file_path, on_file):
    """Reopen this file's stale fixes, and return every finding reopened.
    Each goes back to mapped, or to raw if it never had a control
    (reopened_status).

    A fix's corrected file is a whole file, so it may only replace the
    version it was drafted on (write-back-spec §5.3). Once the PR's head has
    moved under it, it can be neither posted nor committed, and a chain
    rooted on it would carry the old file forward. Before this, a stale fix
    stayed fix-proposed or resolved for good: Draft fixes drafts only
    findings that await a fix, so "run Draft fixes again" -- the hold message's advice --
    did nothing (write-back-spec §8). The whole chain goes together, since
    every link records the same base.

    A finding one of these fixes superseded goes back too, as review-api's
    _reopen_dependents does after an edit: the redraft has to clear its rule
    again for it to stay superseded.

    Each reopen is conditional on the status it was read with, so a
    reviewer's decision made meanwhile is not overwritten, and writes a
    system ReviewEvent: a machine is undoing what a person may have
    approved, and that does not happen off the books. `on_file` is updated
    in place, so the chain root that follows sees the new statuses.
    """
    candidates = [f for f in on_file if f.get("status") in ("fix-proposed", "resolved")]
    if not candidates:
        return []
    snapshot_sha256 = content_sha256(snapshot(rt, pr_id, file_path))
    now = _now()
    reopened = []

    for finding in candidates:
        reason = stale_reason(finding, snapshot_sha256)
        if reason is None:
            continue
        because = (f"This fix is stale: {reason}. A fix is a whole corrected file, so it can "
                   "only replace the version it was drafted on; over any other it would revert "
                   "what changed. Reopened to be redrafted on the file as it is now.")
        if _conditional_reopen(rt, finding, now, {"proposed_fix.stale_reason": because}):
            _write_system_event(rt, pr_id, finding["finding_id"], now, because)
            reopened.append(finding)

    stale_ids = {f["finding_id"] for f in reopened}
    for finding in on_file:
        if finding.get("status") != "superseded" or finding.get("superseded_by") not in stale_ids:
            continue
        because = (f"The fix that had cleared this finding, {finding['superseded_by']}, is "
                   "stale and is being redrafted. Whether the redraft still clears it is not "
                   "yet known. Reopened for a fix of its own.")
        if _conditional_reopen(rt, finding, now, remove=("superseded_by",)):
            _write_system_event(rt, pr_id, finding["finding_id"], now, because)
            reopened.append(finding)

    if reopened:
        logger.info("reopened stale fixes on %s: %s", file_path,
                    [f["finding_id"] for f in reopened])
    return reopened


def _conditional_reopen(rt, finding, now, extra=None, remove=()):
    """Move one finding back to mapped, or raw (reopened_status), if its
    status is still what was read (G3). Returns whether it moved; updates the
    record in place if so."""
    reopened = reopened_status(finding)
    try:
        rt.records.update(finding["pk"], finding["sk"], set={"status": reopened, "updated_at": now, **(extra or {})},
                          remove=remove, condition=StatusIs(finding["status"]))
    except Conflict:
        logger.info("finding %s changed while being reopened; left as it is", finding["finding_id"])
        return False
    finding["status"] = reopened
    for name in remove:
        finding.pop(name, None)
    return True


def _write_system_event(rt, pr_id, finding_id, now, notes):
    """The ReviewEvent for a reopen. Same shape and key as review-api's
    _write_system_event, so the audit trail reads it like any other."""
    rt.records.put({
        "pk": f"PR#{pr_id}#FINDING#{finding_id}",
        "sk": f"EVENT#{now}#system",
        "finding_id": finding_id,
        "pr_id": pr_id,
        "actor": "system",
        "action": "reopened",
        "notes": notes,
        "edited_diff": None,
        "created_at": now,
    })


def write_superseded(rt, finding, superseded_by):
    """Record that another fix in this file already cleared this finding.

    No proposed_fix is written, because none was drafted -- there was nothing
    left to draft against. That also makes review-api refuse an approve or
    edit on this finding (it 409s when proposed_fix is absent), which is the
    right refusal: the decision to make is on the superseding fix, not here.

    Not "resolved": that status means a human accepted something. This is the
    scanner reporting the rule no longer fires, and it holds only for as long
    as the superseding fix does -- if that fix is rejected, this finding comes
    back. superseded_by is stored so that reversal can find it.
    """
    rt.records.update(finding["pk"], finding["sk"], set={
        "status": "superseded",
        "superseded_by": superseded_by,
        "updated_at": _now(),
    })


def write_not_drafted(rt, finding, drafted, reason=None):
    """Record that the file's draft budget ran out before this finding.

    Like superseded, no proposed_fix is written and review-api refuses an
    approve or edit on it. Unlike superseded, nothing has been decided about
    it -- so the status is its own, not folded into `mapped` where it would
    read as "still waiting" and never surface as the count spec §8.1 asks
    for. The next run queries it back up with the mapped ones.
    """
    rt.records.update(finding["pk"], finding["sk"], set={
        "status": "not-drafted",
        "not_drafted_reason": reason or f"file draft budget reached ({drafted} of {rt.max_drafts_per_file})",
        "updated_at": _now(),
    })


def write_result(
    rt, finding, diff_text, rationale, self_check_passed, self_check_new_findings, cleared,
    suppression_attempt=None, dropped_resources=None, assumptions=None, scan_errors=None,
    applies_after=None, questions=None, base_sha256=None, file=None, required_elsewhere=None,
    required_inputs=None,
):
    # The file the fix edits, when it is not the finding's own: a CDK
    # finding is on a synthesized template, and its fix is to the app's
    # source. Readers of a fix take its file from here first.
    edited = {"file": file} if file else {}
    rt.records.update(finding["pk"], finding["sk"], set={
        "proposed_fix": {
            "diff": diff_text,
            "rationale": rationale,
            # Said, rather than left for a reader to notice the absence:
            # the model returned no explanation.
            "rationale_missing": not str(rationale or "").strip(),
            "self_check_passed": self_check_passed,
            "self_check_new_findings": self_check_new_findings,
            "cleared": cleared,
            # Non-empty means the fix was refused before it was ever
            # scanned, because it tried to silence the rule. Surfaced so a
            # reviewer sees why rather than an unexplained failed check.
            "suppression_attempt": suppression_attempt or [],
            # Resources the fix deletes outright, and facts it depends on
            # but couldn't verify. Either one forces human review no
            # matter how clean the rescan came back.
            "dropped_resources": dropped_resources or [],
            "assumptions": assumptions or [],
            # Changes outside the file the fix needs to work once
            # applied. Also forces human review.
            "required_elsewhere": required_elsewhere or [],
            # Parameters or variables with no default the fix adds: the
            # deployer must give each a value. Not a gate; shown.
            "required_inputs": required_inputs or [],
            # The fixes, in order, that this one is drafted on top of --
            # empty means it applies to the pristine file. Every file in
            # this project carries several findings, so most fixes are not
            # independent: applying this diff without these first will not
            # apply cleanly, and approving it without them lands a fix
            # whose context never existed. Each entry is
            # {finding_id, diff_sha256}; the hash is what lets review-api
            # tell "prerequisite was edited" from "prerequisite is intact".
            "applies_after": applies_after or [],
            # The snapshot file this fix's chain descends from, hashed.
            # The corrected file is a whole file, so it may only replace
            # that exact version: over any other it reverts whatever
            # changed in between. None when the chain's root predates it.
            "base_sha256": base_sha256,
            # Files the scanner couldn't parse. Non-empty means the fix was
            # never actually verified -- distinct from a fix that was
            # verified and failed, which is what a reviewer would otherwise
            # assume from self_check_passed=False.
            "scan_errors": scan_errors or [],
            # What the draft asked about the repository and what it was
            # told, citations included. Distinct from assumptions, which
            # are the model's own claims: these were put to the
            # repository. An unknown here holds the fix on its own, the
            # same way an assumption does; it is not copied into
            # assumptions as a question-shaped fact.
            "questions": questions or [],
            **edited,
        },
        "status": "fix-proposed" if self_check_passed else "needs-human-only",
        "updated_at": _now(),
    })
