"""mapping-agent Lambda (spec §4.1, §4.4 step 4).

Maps a raw finding to the OWASP/CIS/NIST controls corpus/rule_mappings.json
offers for its rule, by lookup (docs/completion.md phase 2 step 5, C10). A
finding's controls are every candidate for its (source, rule_id), each
written with the control's title and its reviewed `excerpt` from
corpus/frameworks/ as the citation. No model is asked: phase 2 step 1 found
that the corpus offers each rule only controls that are right for every
finding it raises, so a model's pick never decided anything, and its
per-finding quotation was 98.0-99.7% faithful where a reviewed excerpt is
held to its text by corpus/test_corpus.py. A finding whose rule has no
candidate is left with status "raw" (spec's FindingRecord status enum has no
"unmapped" state); grow coverage by extending rule_mappings.json, not by
relaxing this Lambda.

A finding left raw for want of a candidate is tagged with *why*, as
`unmapped_reason`, so the dashboard can tell the backlog from the decided:
the reason rule_mappings.json's `unmapped` section records for its rule
(`no-control`, `hygiene`, `not-fixable`), or `unreviewed` when the rule is
in neither section -- nobody has looked at it yet, and that is the only one
of the four that is work waiting. The tag is cleared when a finding maps.

A raw finding is still drafted unless its reason is `hygiene` or
`not-fixable` (docs/completion.md phase 2 step 5, C11): mapping is a label,
not what decides whether a fix is worth drafting. The core's awaits_fix is
that rule, and remediation-agent drafts by its copy of it.

Event shape:
{ "pr_id": "manual-test-1" }
-- or, continuing a pass that yielded (see `remaining` below) --
{ "pr_id": "manual-test-1", "mapped_count": 38, "files": ["ec2.tf"] }
-- and on a GitHub run, limited to the PR's changed files --
{ "pr_id": "gh-1-2", "only_files": ["ec2.tf", "k8s/app.yaml"] }
-- plus the synthesized templates of the CDK apps the PR touches --
{ ..., "only_prefixes": ["infra/cdk.out/"] }

Returns {pr_id, mapped_count, skipped_count, error_count, files, remaining}.
skipped is a decision, no candidate; error is a fault in one finding's
mapping (a control the frameworks do not have, a write that failed), which
is logged and does not stop the others. Both leave the finding "raw".
"files" is the sorted set of files holding a finding to draft -- one mapped
in this pass, or one left raw for a reason C11 drafts anyway: the pipeline
(terraform/step_functions.tf) fans remediation out one file per invocation,
and this is its item list. A file is the unit, not a finding, because
remediation-agent chains the fixes within a file -- see its module docstring.

One write per finding, in sequence. When each was a model call of ~3s, a
PR could carry more than the function's timeout held (a 73-finding scan of
terragoat's ec2.tf and neighbours had 47 with candidates against 120s -- the
invocation was killed mid-loop and the pipeline failed with it,
2026-09-18). A write takes milliseconds, but the loop still yields before
the clock runs out, which costs nothing and keeps a very large PR safe: it
returns `remaining` > 0 and the state machine invokes again. No resume token is
needed, because each mapping is written as it is made and only "raw"
findings are queried, so the table is the cursor. `mapped_count` and
`files` are carried in on the event and accumulate across passes; skipped
and error counts are the last pass's own, since everything it counts is
still raw and was looked at again.
"""

import json
import logging
import os
from datetime import datetime, timezone

import boto3

# Vendored into the zip beside this file by terraform/lambda_mapping_agent.tf
# (portable-runtime-spec §8). Imported under the names this module used
# when it held them.
from cascadesec_core.mapping import DETECTION_ONLY_TARGET_TYPES
from cascadesec_core.mapping import awaits_fix as _awaits_fix
from cascadesec_core.mapping import candidates_for as _candidates_for
from cascadesec_core.mapping import unmapped_reason as _unmapped_reason

logger = logging.getLogger()
logger.setLevel(logging.INFO)

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE")
ARTIFACTS_BUCKET = os.environ.get("ARTIFACTS_BUCKET")

# Time a finding must have left before it starts, so the write in flight is
# never the one the timeout lands on. Default for a direct invoke; Terraform
# sets it.
FINDING_TIME_RESERVE_MS = int(os.environ.get("FINDING_TIME_RESERVE_SECONDS", "10")) * 1000

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")

# Cold-start caches -- corpus content doesn't change within a warm
# execution environment, so fetch each file at most once per container.
_rule_mappings = None
_unmapped_rules = None
_framework_cache = {}

_FRAMEWORK_FILES = {
    "CIS-AWS-1.4": "cis-aws-1.4.json",
    "OWASP-CloudNative": "owasp-cloud-native.json",
    "OWASP-CICD-Top10": "owasp-cicd-top10.json",
    "CIS-Kubernetes-2.0": "cis-kubernetes-2.0.json",
    "CIS-Azure-3.0": "cis-azure-3.0.json",
    "NIST-800-53-r5": "nist-800-53-r5.json",
}

def handler(event, context):
    pr_id = event["pr_id"]

    raw_findings = _query_raw_findings(pr_id)
    # A GitHub run maps only the files its PR changed (docs/ci-integration-
    # spec.md §6.1): the rest of the repository is scanned and counted, but
    # one model call per finding in files nobody touched is the cost a PR
    # from outside must not be able to run up. Absent or null -- a manual
    # run -- maps everything, as before. Findings left raw here stay raw
    # for the dashboard and for a later PR that touches their file.
    only_files = event.get("only_files")
    if only_files is not None:
        scope = set(only_files)
        # A CDK app's templates are not files the PR changed -- they did
        # not exist until the sandbox synthesized them -- so the PR names
        # them by where they are: under the cdk.out of an app it touches
        # (github-gateway's changed_prefixes, docs/sandbox-spec.md §9).
        prefixes = tuple(event.get("only_prefixes") or ())
        raw_findings = [f for f in raw_findings
                        if f["file"] in scope or (prefixes and f["file"].startswith(prefixes))]
    rule_mappings = _load_rule_mappings()

    # Carried over from the pass that yielded, if this is a continuation.
    mapped_count = event.get("mapped_count", 0)
    files = set(event.get("files", []))
    mapped_before = mapped_count
    skipped_count = 0
    error_count = 0
    remaining = 0

    for index, finding in enumerate(raw_findings):
        candidate_refs = _candidates_for(rule_mappings, finding)
        if not candidate_refs:
            # Written only when it changes: a yielded pass looks at every
            # still-raw finding again, and the reason is the same each time.
            reason = _unmapped_reason(_load_unmapped_rules(), finding)
            if finding.get("unmapped_reason") != reason:
                try:
                    _write_unmapped_reason(finding, reason)
                except Exception:
                    logger.exception("could not tag unmapped finding %s", finding.get("finding_id"))
                    error_count += 1
                    continue
                finding["unmapped_reason"] = reason
            skipped_count += 1
            # No control, but a fix all the same unless its rule was triaged
            # out (C11). Listed so the pipeline remediates its file.
            if _awaits_fix(finding) and finding.get("target_type") not in DETECTION_ONLY_TARGET_TYPES:
                files.add(finding["file"])
            continue

        # Yield rather than be killed: a timeout mid-pass loses the return
        # value, and the state machine cannot tell how far the pass got.
        if _time_left_ms(context) < FINDING_TIME_RESERVE_MS:
            remaining = len(raw_findings) - index
            logger.info("yielding with %d raw finding(s) unexamined", remaining)
            break

        try:
            _write_mapping(finding, [_load_control(c["framework"], c["control_id"])
                                     for c in candidate_refs])
        except Exception:
            # One finding's failure shouldn't abandon the rest of the PR. The
            # finding stays "raw", so a re-run retries it; skipped is for a
            # decision (no candidate), this is for a fault -- a corpus
            # reference that doesn't resolve, a control with no excerpt,
            # DynamoDB.
            logger.exception("mapping failed for finding %s", finding.get("finding_id"))
            error_count += 1
            continue

        mapped_count += 1
        # `files` is what remediation iterates. A CDK finding is mapped, so
        # its controls show, but there is no fix to draft for it until
        # remediation can re-synthesize (sandbox-spec §9 step 3).
        if finding.get("target_type") not in DETECTION_ONLY_TARGET_TYPES:
            files.add(finding["file"])

    if remaining and mapped_count == mapped_before:
        # A whole time budget spent without one mapping landing is a fault
        # (DynamoDB failing every write), not a workload. Asking for
        # another pass would repeat it indefinitely: the failed findings are
        # still raw and still first in the query. Stop, and say so; the
        # findings stay raw for a re-run once whatever it was is fixed.
        logger.error(
            "no finding mapped in this pass; not yielding with %d unexamined", remaining
        )
        remaining = 0

    return {
        "pr_id": pr_id,
        "mapped_count": mapped_count,
        "skipped_count": skipped_count,
        "error_count": error_count,
        "files": sorted(files),
        "remaining": remaining,
    }


def _time_left_ms(context):
    """Milliseconds before Lambda kills this invocation. Unbounded outside
    Lambda (the tests pass no context), where nothing is going to kill it."""
    if context is None:
        return float("inf")
    return context.get_remaining_time_in_millis()


def _query_all(table, **kwargs):
    """Query to exhaustion. A Query caps at 1MB of read items and applies
    FilterExpression only afterwards, so one page can return few (or zero)
    matches while more wait behind a continuation token."""
    items = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return items
        kwargs["ExclusiveStartKey"] = last_key


def _query_raw_findings(pr_id):
    table = dynamodb.Table(DYNAMODB_TABLE)
    return _query_all(
        table,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :sk_prefix)",
        FilterExpression="#status = :status",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":pk": f"PR#{pr_id}",
            ":sk_prefix": "FINDING#",
            ":status": "raw",
        },
    )


def _load_rule_mappings():
    global _rule_mappings, _unmapped_rules
    if _rule_mappings is None:
        obj = s3.get_object(Bucket=ARTIFACTS_BUCKET, Key="corpus/rule_mappings.json")
        corpus = json.loads(obj["Body"].read())
        _rule_mappings = corpus["mappings"]
        _unmapped_rules = corpus.get("unmapped", {})
    return _rule_mappings


def _load_unmapped_rules():
    _load_rule_mappings()
    return _unmapped_rules


def _load_control(framework, control_id):
    """One candidate as a finding records it: the control, its title, the
    reviewed excerpt it is cited by, and the corpus key its text came from.
    A control with no excerpt raises, and its finding stays raw:
    corpus/test_corpus.py fails on one, so this is a corpus deployed past
    its tests."""
    key = f"corpus/frameworks/{_FRAMEWORK_FILES[framework]}"
    if key not in _framework_cache:
        obj = s3.get_object(Bucket=ARTIFACTS_BUCKET, Key=key)
        _framework_cache[key] = json.loads(obj["Body"].read())
    control = next(c for c in _framework_cache[key]["controls"] if c["control_id"] == control_id)
    if not control.get("excerpt"):
        raise ValueError(f"{framework} {control_id} has no excerpt in {key}")
    return {
        "framework": framework,
        "control_id": control_id,
        "title": control["title"],
        "control_text_ref": key,
        "citation_span": control["excerpt"],
    }


def _write_mapping(finding, controls):
    """Every candidate, in the corpus's order. There is no per-finding
    rationale any more: the finding's own title says what is wrong, and
    each control's excerpt says what the framework asks."""
    table = dynamodb.Table(DYNAMODB_TABLE)
    table.update_item(
        Key={"pk": finding["pk"], "sk": finding["sk"]},
        # A finding tagged unmapped on an earlier run, mapped now that the
        # corpus has a candidate for it, must not keep the old reason.
        UpdateExpression=(
            "SET control_mappings = :cm, #status = :status, updated_at = :now "
            "REMOVE unmapped_reason"
        ),
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":cm": controls,
            ":status": "mapped",
            ":now": datetime.now(timezone.utc).isoformat(),
        },
    )


def _write_unmapped_reason(finding, reason):
    """Tag a finding that stays raw. Only the reason and updated_at: status
    is untouched. Whether remediation drafts it is the reason's to say
    (awaits_fix)."""
    table = dynamodb.Table(DYNAMODB_TABLE)
    table.update_item(
        Key={"pk": finding["pk"], "sk": finding["sk"]},
        UpdateExpression="SET unmapped_reason = :reason, updated_at = :now",
        ExpressionAttributeValues={
            ":reason": reason,
            ":now": datetime.now(timezone.utc).isoformat(),
        },
    )
