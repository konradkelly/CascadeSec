"""Fixing a CDK app's source (docs/sandbox-spec.md §9 step 3).

A finding on a synthesized CDK template is fixed in the app's source: the
file holding its resource's creation line. What differs from
remediation.py, each measured or decided in the spec:

  - The unit is a resource, not a finding. One edit to a bucket's
    constructor cleared all 16 of its findings, so one draft covers all
    of a resource's mapped findings. The fix is held on the first finding
    it cleared; the others it cleared are superseded by it.
  - The self-check is a re-synth, which the sandbox runs and nothing here
    waits on (spec §7). A draft is stored and the result carries a
    `sandbox` request; the caller runs it and calls again with
    `sandbox_result`, and the run resumes: scan the new templates, compare
    by (source, rule, construct path).
  - New findings get one redraft. A CDK fix routinely creates a helper
    resource -- a key, a log group -- and that resource's findings are
    handed back to the model once. Whatever is still new after that holds
    the fix, as everywhere else.
  - The chain is built only of fixes that passed outright. A held fix is
    drafted on it but never under the next one (_judge).

The continuation carries what has to survive a yield: which resources this
run has finished (`done`), the chain the next draft builds on, and the
draft awaiting its re-synth (`pending`). What is too big for the state --
the draft's rationale, assumptions and diff -- is stored beside the fix.

Moved from remediation-agent (portable-runtime-spec §12 phase 3).
"""

import collections
import json
import logging

from cascadesec_core.blobs import NotFound
from cascadesec_core.chain import content_sha256, diff_sha256, severity_rank, unified_diff
from cascadesec_core.drafting import as_int, cdk_prompt, not_looked_up
from cascadesec_core.fixes import (findings_of, put_fixed_file, read_json, read_text, reopen_stale_fixes, self_check,
                                   self_check_prefix, write_not_drafted, write_result, write_superseded)
from cascadesec_core.gates import count_triples, find_added_suppressions
from cascadesec_core.mapping import awaits_fix

logger = logging.getLogger(__name__)

SOURCE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs")
# Per re-synth: the sandbox's per-phase limit (terraform step_functions.tf
# uses the same for detection).
RESYNTH_TIMEOUT_SECONDS = 600
MAX_ATTEMPTS = 2
# The resource as CDK synthesized it, shown to the model. A bucket is a few
# hundred characters; a Lambda's inline policy can be long.
EXCERPT_CHARS = 8000
COUNTERS = ("fix_proposed_count", "needs_human_only_count", "superseded_count",
            "not_drafted_count", "error_count")


def is_cdk_source(file_path):
    return bool(file_path) and file_path.endswith(SOURCE_SUFFIXES)


def remediate_source(rt, event):
    """Fix one CDK source file, a resource at a time, from an event and back
    to one, as remediation.remediate does for every other language."""
    pr_id, source = event["pr_id"], event["file"]
    counts = {k: event.get(k, 0) for k in COUNTERS}
    carry = {"synth": event.get("synth") or [], "cdk_runs": event.get("cdk_runs") or []}
    state = dict(event.get("cdk") or {})
    done = set(state.get("done") or [])

    def finish(remaining=0, sandbox=None):
        out = {"pr_id": pr_id, "file": source, **counts, "remaining": remaining, **carry,
               "cdk": {**state, "done": sorted(done)}}
        if sandbox:
            out["sandbox"] = sandbox
        return out

    on_source = _findings_on(rt, pr_id, source)
    if not on_source:
        return finish()
    app = on_source[0]["origin"].get("app")
    run = _run_for(carry, app)
    if not event.get("cdk"):
        # This run's first look at the file. A fix drafted on an older
        # version of it can neither land nor be built on: reopened, to be
        # redrafted with the rest (as remediation.py does).
        reopen_stale_fixes(rt, pr_id, source, on_source)
    open_now = [f for f in on_source if awaits_fix(f) and not f.get("no_longer_detected")]
    if run is None:
        # Nothing to re-synthesize on: the app did not synthesize in this
        # run (the sandbox was off, or the app failed). Retried next run.
        for f in open_now:
            write_not_drafted(rt, f, 0, reason="its CDK app did not synthesize in this run")
        counts["not_drafted_count"] += len(open_now)
        return finish()

    if not state.get("chain"):
        content = read_text(rt, f"scans/{pr_id}/{source}")
        state["chain"] = {"content_key": f"scans/{pr_id}/{source}", "base_sha256": content_sha256(content),
                          "applies_after": [], "templates_prefix": f"scans/{pr_id}/",
                          "templates": list(run["templates"]), "baseline_key": None}
    state.setdefault("drafts", 0)

    if event.get("sandbox_result") is not None and state.get("pending"):
        step = _judge(rt, pr_id, source, run, state, on_source, event["sandbox_result"], counts)
        if step.get("sandbox"):
            return finish(remaining=1, sandbox=step["sandbox"])
        done.add(state["pending"]["path"])
        state["pending"] = None

    groups = _groups(open_now, done)
    for index, (path, group) in enumerate(groups):
        if rt.time_left_ms() < rt.reserve_ms:
            return finish(remaining=sum(len(g) for _, g in groups[index:]))
        done.add(path)
        if not path:
            # About the template as a whole -- KICS's Access Analyzer check --
            # so there is no construct to edit.
            for f in group:
                write_not_drafted(rt, f, 0, reason="it is about the stack as a whole, not one resource to fix")
            counts["not_drafted_count"] += len(group)
            continue
        if state["drafts"] >= rt.max_drafts_per_file:
            for f in group:
                write_not_drafted(rt, f, state["drafts"])
            counts["not_drafted_count"] += len(group)
            continue
        try:
            step = _draft(rt, pr_id, source, run, state, path, group, attempt=1)
        except Exception:
            logger.exception("drafting a CDK fix for %s in %s failed", path, source)
            counts["error_count"] += len(group)
            continue
        if step.get("refused"):
            counts["needs_human_only_count"] += 1
            counts["not_drafted_count"] += len(group) - 1
            continue
        state["pending"] = step["pending"]
        done.discard(path)  # not finished until it is judged
        return finish(remaining=1, sandbox=step["sandbox"])
    return finish()


def _findings_on(rt, pr_id, source):
    """Every CDK finding whose resource was made in `source`, any status."""
    return [f for f in findings_of(rt, pr_id) if f.get("target_type") == "cdk"
            and isinstance(f.get("origin"), dict) and f["origin"].get("file") == source]


def _run_for(carry, app):
    """This run's synth of `app`: the run whose fetch to reuse, the project
    it ran, and the templates it wrote. None if it did not synthesize."""
    synth = next((s for s in carry["synth"] if s.get("app_dir") == app and s.get("status") == "ok"), None)
    project = next((r for r in carry["cdk_runs"] if r.get("app_dir") == app), None)
    if not synth or not project or not synth.get("run_id"):
        return None
    return {"app_dir": app, "run_id": synth["run_id"], "project_key": project["project_key"],
            "templates": synth.get("templates") or []}


def _groups(findings, done):
    """[(construct path, findings)], in the order their resources appear in
    the file, each group's findings most severe first. A finding with no
    construct path is grouped under "" and never drafted."""
    groups = collections.defaultdict(list)
    for f in findings:
        path = f["origin"].get("construct_path") or ""
        if path not in done:
            groups[path].append(f)
    for group in groups.values():
        group.sort(key=lambda f: (severity_rank(f), f.get("source", ""), f.get("rule_id", ""), f["finding_id"]))
    return sorted(groups.items(), key=lambda kv: (as_int(kv[1][0]["origin"].get("line")) or 0, kv[0]))


def _sources_key(template_key):
    return template_key[: -len(".json")] + ".sources"


def _excerpt(rt, state, finding):
    """The resource as CDK synthesized it, from the chain's current templates."""
    chain, origin = state["chain"], finding["origin"]
    try:
        template = read_json(rt, chain["templates_prefix"] + finding["file"])
        resource = template.get("Resources", {}).get(origin.get("logical_id"))
    except (NotFound, ValueError):
        resource = None
    if resource is None:
        return "(not available)"
    text = json.dumps(resource, indent=1)
    return text if len(text) <= EXCERPT_CHARS else text[:EXCERPT_CHARS] + "\n... (truncated)"


def _draft(rt, pr_id, source, run, state, path, group, attempt, introduced=None, previous=None):
    """Draft (or redraft) one resource's fix, refuse it if it silences the
    scanner, and otherwise upload it and return the re-synth to run."""
    chain, lead0 = state["chain"], group[0]
    base = read_text(rt, chain["content_key"])
    shown = previous if previous is not None else base
    excerpt = _excerpt(rt, state, lead0)

    remediation = rt.draft(
        cdk_prompt(group, source, shown, excerpt, introduced=introduced, can_ask=bool(rt.ask)),
        lead0["finding_id"], "cdk-redraft" if introduced else "cdk-draft")
    state["drafts"] += 1
    questions = remediation.get("questions") or []
    answers = []
    if questions and rt.ask:
        answers = rt.ask(pr_id, questions)
        remediation = rt.draft(
            cdk_prompt(group, source, shown, excerpt, answers=answers, introduced=introduced),
            lead0["finding_id"], "cdk-redraft" if introduced else "cdk-answers")
        state["drafts"] += 1
        answers += [not_looked_up(q, "Asked after the lookup; there is no second one.")
                    for q in remediation.get("questions") or []]
    elif questions:
        answers = [not_looked_up(q, "No context-agent is deployed to answer it.") for q in questions]
    corrected = remediation["corrected_file_content"]
    diff_text = unified_diff(base, corrected, source)

    suppressions = find_added_suppressions(diff_text)
    if suppressions:
        logger.warning("CDK fix for %s tried to suppress the scanner: %s", path, suppressions)
        write_result(rt, lead0, diff_text, remediation["rationale"], self_check_passed=False,
                     self_check_new_findings=[], cleared=False, suppression_attempt=suppressions,
                     applies_after=chain["applies_after"], questions=answers,
                     base_sha256=chain["base_sha256"], file=source)
        for f in group[1:]:
            write_not_drafted(rt, f, state["drafts"], reason=f"the fix drafted for its resource ({lead0['finding_id']}) "
                                                             "tried to suppress the scanner")
        return {"refused": True}

    put_fixed_file(rt, pr_id, lead0["finding_id"], source, corrected)
    rt.blobs.put(
        f"{self_check_prefix(pr_id, lead0['finding_id'])}pending.json",
        json.dumps({"diff": diff_text, "rationale": remediation["rationale"],
                    "assumptions": list(remediation.get("assumptions") or []),
                    "required_elsewhere": list(remediation.get("required_elsewhere") or []),
                    "questions": answers}).encode("utf-8"),
    )
    return {
        "pending": {"path": path, "ids": [f["finding_id"] for f in group], "attempt": attempt},
        "sandbox": {
            "kind": "cdk-resynth", "phases": ["execute"], "timeout_seconds": RESYNTH_TIMEOUT_SECONDS,
            "pr_id": pr_id, "app_dir": run["app_dir"], "project_key": run["project_key"],
            "deps_run_id": run["run_id"], "finding_id": lead0["finding_id"], "patch_path": source,
            "attempt": attempt,
        },
    }


def _construct_paths(rt, prefix, templates):
    """Every resource's construct path in a set of synthesized templates,
    from the source maps beside them."""
    paths = set()
    for template in templates:
        try:
            source_map = read_json(rt, _sources_key(prefix + template))
        except (NotFound, ValueError):
            continue
        paths |= {r.get("path") for r in (source_map.get("resources") or {}).values()
                  if isinstance(r, dict) and r.get("path")}
    return paths


def _baseline(rt, pr_id, state, run, app):
    """The chain's current finding counts and construct paths: the app's
    scanned templates at the root, or the last verified fix's rescan."""
    chain = state["chain"]
    if chain.get("baseline_key"):
        saved = read_json(rt, chain["baseline_key"])
        return (collections.Counter({tuple(t[:3]): t[3] for t in saved["triples"]}), set(saved["paths"]))
    on_app = [f for f in findings_of(rt, pr_id) if f.get("target_type") == "cdk" and not f.get("no_longer_detected")
              and (f.get("origin") or {}).get("app") == app]
    return count_triples(on_app), _construct_paths(rt, chain["templates_prefix"], chain["templates"])


def _judge(rt, pr_id, source, run, state, on_source, result, counts):
    """The re-synth came back: scan it, and decide every finding of the
    pending resource -- or redraft once if the fix brought new findings."""
    pending, chain = state["pending"], state["chain"]
    by_id = {f["finding_id"]: f for f in on_source}
    group = [by_id[i] for i in pending["ids"] if i in by_id]
    lead0 = group[0]
    draft = read_json(rt, f"{self_check_prefix(pr_id, lead0['finding_id'])}pending.json")
    output_prefix = f"{self_check_prefix(pr_id, lead0['finding_id'])}synth-{pending['attempt']}/"

    def unverified(why):
        write_result(rt, lead0, draft["diff"], draft["rationale"], self_check_passed=False,
                     self_check_new_findings=[], cleared=False, assumptions=draft["assumptions"],
                     required_elsewhere=draft.get("required_elsewhere"), scan_errors=[why],
                     applies_after=chain["applies_after"], questions=draft["questions"],
                     base_sha256=chain["base_sha256"], file=source)
        for f in group[1:]:
            write_not_drafted(rt, f, state["drafts"], reason=f"the fix drafted for its resource "
                                                             f"({lead0['finding_id']}) could not be verified")
        counts["needs_human_only_count"] += 1
        counts["not_drafted_count"] += len(group) - 1
        return {}

    if not isinstance(result, dict) or result.get("status") != "ok":
        reason = (result or {}).get("reason") if isinstance(result, dict) else None
        status = (result or {}).get("status") if isinstance(result, dict) else "error"
        return unverified(f"the fixed app did not synthesize ({status}): {reason or 'no reason given'}")
    rescan, scan_errors = self_check(rt, pr_id, lead0["finding_id"], output_prefix)
    if scan_errors:
        return unverified(f"the rebuilt templates did not parse: {scan_errors}")

    baseline, baseline_paths = _baseline(rt, pr_id, state, run, run["app_dir"])
    rescan_counts = count_triples(rescan)
    rescan_paths = _construct_paths(rt, output_prefix, result.get("templates") or [])

    def triple(f):
        return (f["source"], f["rule_id"], f.get("resource") or "")

    cleared = {f["finding_id"]: rescan_counts[triple(f)] < baseline[triple(f)] for f in group}
    new = sorted(t for t, n in rescan_counts.items() if n > baseline.get(t, 0))

    if new and any(cleared.values()) and pending["attempt"] < MAX_ATTEMPTS \
            and state["drafts"] < rt.max_drafts_per_file:
        # One redraft, on top of this draft, told what it brought with it.
        titles = {triple(f): f.get("title") or "" for f in rescan}
        introduced = [f"{s} {r} on {res}" + (f": {titles.get((s, r, res))}" if titles.get((s, r, res)) else "")
                      for s, r, res in new]
        previous = read_text(rt, f"{self_check_prefix(pr_id, lead0['finding_id'])}{source}")
        logger.info("CDK fix for %s brought %d new finding(s); redrafting once", pending["path"], len(new))
        step = _draft(rt, pr_id, source, run, state, pending["path"], group, attempt=pending["attempt"] + 1,
                      introduced=introduced, previous=previous)
        if step.get("refused"):
            counts["needs_human_only_count"] += 1
            counts["not_drafted_count"] += len(group) - 1
            return {}
        state["pending"] = step["pending"]
        return {"sandbox": step["sandbox"]}

    # The fix is held on the first finding it cleared, so a reviewer finds
    # it on a finding it fixed.
    lead = next((f for f in group if cleared[f["finding_id"]]), lead0)
    if lead is not lead0:
        rt.blobs.put(f"{self_check_prefix(pr_id, lead['finding_id'])}{source}",
                     rt.blobs.get(f"{self_check_prefix(pr_id, lead0['finding_id'])}{source}"))
    verified = cleared[lead["finding_id"]] and not new
    dropped = sorted(baseline_paths - rescan_paths)
    unanswered = [a["question"] for a in draft["questions"] if a.get("answer") == "unknown"]
    # .get: a draft pending when this field arrived was saved without it.
    required_elsewhere = draft.get("required_elsewhere") or []
    passed = verified and not (dropped or draft["assumptions"] or unanswered or required_elsewhere)
    write_result(rt, lead, draft["diff"], draft["rationale"], passed,
                 [f"{s}:{r} on {res}" for s, r, res in new], cleared[lead["finding_id"]],
                 dropped_resources=dropped, assumptions=draft["assumptions"],
                 required_elsewhere=required_elsewhere,
                 applies_after=chain["applies_after"], questions=draft["questions"],
                 base_sha256=chain["base_sha256"], file=source)
    counts["fix_proposed_count" if passed else "needs_human_only_count"] += 1
    for f in group:
        if f is lead:
            continue
        if verified and cleared[f["finding_id"]]:
            write_superseded(rt, f, lead["finding_id"])
            counts["superseded_count"] += 1
        else:
            why = ("the fix for its resource did not clear it" if verified
                   else f"the fix drafted for its resource ({lead['finding_id']}) did not pass its self-check")
            write_not_drafted(rt, f, state["drafts"], reason=why)
            counts["not_drafted_count"] += 1

    if passed:
        # The next resource's fix is drafted on this one, against its rescan.
        # Only on a fix that passed outright (decided 2026-10-11, sandbox-spec
        # §10): the Terraform path also builds on one held for review, which
        # in a CDK file -- several resources, most fixes adding a helper that
        # trips a gate -- held every fix after the first held one with it
        # (cascadesec-testbed #4). A held fix branches from the chain instead:
        # drafted on what passed before it, built on by nothing. Approved and
        # committed later, it is stale against the file and redrafted.
        baseline_key = f"{self_check_prefix(pr_id, lead['finding_id'])}baseline.json"
        rt.blobs.put(baseline_key, json.dumps({
            "triples": [[*t, n] for t, n in rescan_counts.items()], "paths": sorted(rescan_paths),
        }).encode("utf-8"))
        state["chain"] = {
            "content_key": f"{self_check_prefix(pr_id, lead['finding_id'])}{source}",
            "base_sha256": chain["base_sha256"],
            "applies_after": chain["applies_after"] + [{"finding_id": lead["finding_id"],
                                                        "diff_sha256": diff_sha256(draft["diff"])}],
            "templates_prefix": output_prefix, "templates": result.get("templates") or [],
            "baseline_key": baseline_key,
        }
    return {}
