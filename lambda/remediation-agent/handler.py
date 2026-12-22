"""remediation-agent Lambda (spec §4.1, §4.4 step 5; docs/remediation-agent-spec.md).

For each finding under a PR that awaits a fix -- mapped, left undrafted by an
earlier run's budget, or raw on a rule not triaged hygiene or not-fixable
(docs/completion.md phase 2 step 5, C11; see _awaits_fix) -- drafts a
corrected version of the offending file via the Anthropic API, computes a unified diff against
the original in code, then proves the fix works by re-invoking
iac-scanner (persist=false) against the patched content and comparing
(source, rule_id) pairs before/after. self_check_passed is always computed
here, never asserted by the LLM -- that's the project's core integrity
guarantee.

Computing it from the rescan is only sound while the rescan actually happened.
A scanner that crashed, and a file the scanner could not parse, both report
zero findings, which the comparison would read as the finding having been
cleared. So a failed invocation is raised (the finding keeps its status for a
retry) and a reported parse error short-circuits to needs-human-only before
any verdict is computed.

A draft may ask questions instead of guessing. The model returns
`questions` -- facts about the rest of the repository it would otherwise
have had to declare as assumptions -- and context-agent answers them from the
snapshot with citations (docs/context-agent-spec.md). The fix is then
redrafted knowing the answers. A draft with no questions costs exactly what
it did before: one call. Whatever the repository could not settle comes back
as `unknown` and holds the fix for review just as an assumption does, so the
human-review gate is unchanged -- but from the questions record, where it
reads as what it is, not copied into assumptions as a question-shaped fact.

Findings are remediated one file at a time, in a stable order, each fix
drafted against the file as the previous accepted fix left it. Every file in
the live table carries between 3 and 22 findings, so drafting each fix from
the pristine snapshot produced N competing whole-file rewrites of the same
few lines -- two of which, on demo-1, created the same resource address with
different arguments. proposed_fix.applies_after records the chain a fix was
built on.

Event shape:
{
  "pr_id": "manual-test-1",
  "file": "main.tf",              # optional: only this file's findings (the
                                  # unit the pipeline's Map state fans out on)
  "resume_from": "<finding_id>"   # optional: root the chain at this fix
                                  # rather than at the last accepted one
}

The pipeline (terraform/step_functions.tf) invokes this once per file, and a
file can hold more findings than fit in one invocation: every finding is a
model call plus a self-check scan, so 900s is roughly four to seven of them.
Rather than be killed mid-write, the handler stops when the time left would
not safely cover another finding and returns `remaining` > 0 with
`resume_from` set to the last scanner-verified fix. The state machine feeds
that output straight back in as the next input -- a continuation token -- and
the chain carries on from where it stopped instead of restarting from the
snapshot. The counts are cumulative across continuations for the same reason.
"""

import collections
import difflib
import hashlib
import json
import logging
import os
import re
import time
import typing
from datetime import datetime, timezone

import anthropic
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE")
ARTIFACTS_BUCKET = os.environ.get("ARTIFACTS_BUCKET")
ANTHROPIC_SECRET_ARN = os.environ.get("ANTHROPIC_SECRET_ARN")
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-opus-5")
AGENT_NAME = "remediation-agent"
ENVIRONMENT = os.environ.get("ENVIRONMENT", "unknown")
METRIC_NAMESPACE = "IaCPosture"
IAC_SCANNER_FUNCTION_NAME = os.environ.get("IAC_SCANNER_FUNCTION_NAME")
# Unset means questions are not asked: the model is told not to raise any,
# and a draft that does anyway is used as-is, its questions recorded as
# asked-and-unanswered (which holds the fix). Lets the two components deploy
# independently.
CONTEXT_AGENT_FUNCTION_NAME = os.environ.get("CONTEXT_AGENT_FUNCTION_NAME")

# Time to leave on the clock before starting another finding: the
# self-check scan's timeout, context-agent's timeout, and two model calls
# (draft and redraft) at a worst case of ~2 minutes each. A finding that
# starts with this much left cannot be cut off by the Lambda timeout.
# Terraform sets it from the other functions' timeouts so the numbers cannot
# drift apart; the default here is only for a direct invoke without it.
FINDING_TIME_RESERVE_MS = int(os.environ.get("FINDING_TIME_RESERVE_SECONDS", "690")) * 1000

# How many fixes one run may draft for one file. Superseded findings are
# free and do not count; only a model call does. Past the budget a finding
# is written as not-drafted, with the reason, and picked up again by the
# next run -- where, once the drafted fixes are accepted, most of them are
# superseded at baseline 0 without a call, and the rest get a fresh budget.
#
# Sized from measurement, not guessed (multi-iac-spec §5, 2026-09-19): a
# PugetScope Deployment carries 22 mapped findings that need 5 distinct
# edits, one of which clears 16 of the 22. The budget is the backstop for
# the case where the model drafts them one field at a time instead -- ~16
# calls for the securityContext family alone -- not the expected path. It is
# per file because files are remediated in parallel (Map, concurrency 4) and
# this invocation cannot see the others.
MAX_DRAFTS_PER_FILE = int(os.environ.get("MAX_DRAFTS_PER_FILE", "8"))
# Which findings the budget goes to first (_severity_rank).
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")
secretsmanager = boto3.client("secretsmanager")
lambda_client = boto3.client("lambda")

# Cold-start cache -- the API key doesn't change within a warm execution
# environment, so fetch it at most once per container (same pattern as
# mapping-agent).
_anthropic_client = None

class _Outcome(typing.NamedTuple):
    """What one finding's remediation produced.

    final_passed is the verdict written to the record; scanner_verified is
    the narrower question of whether the rescan proved this fix cleared its
    finding without introducing new ones. They differ whenever a
    human-review gate (a deleted resource, a declared assumption) overrides
    a clean rescan, and only the second one decides whether this fix becomes
    the base for the next finding in the file -- see handler().
    """
    final_passed: bool
    scanner_verified: bool
    content: str | None
    rescan_counts: "collections.Counter | None"
    # The same counts per (source, rule_id, resource), for every rescan
    # finding that names its resource -- see _count_resource_triples.
    # rescan_counts says how many times a rule fires; this says on what.
    rescan_triples: "collections.Counter | None"
    # This fix's diff, kept so the next fix in the file can record a hash of
    # it in its own applies_after. Only set when scanner_verified, for the
    # same reason content is: an unverified fix never becomes a base.
    diff: str | None


REMEDIATION_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        # First, before the file. Structured output is generated in this
        # order, and with the file first the model wrote a whole corrected
        # file and then, in 27 of 154 fixes (18%, every language, Sept-Oct
        # 2026), left the explanation empty. Explaining the change before
        # writing it is the better order regardless; whether it closes the
        # gap is what the RationaleEmpty metric is for (_record_rationale).
        "rationale": {"type": "string"},
        "corrected_file_content": {"type": "string"},
        # Facts the fix depends on that couldn't be checked against the one
        # file the agent was given, AND whose falsity would break something.
        # Schema-required so the model has to answer rather than quietly fold
        # a guess into fluent prose. A non-empty list forces human review --
        # see _remediate_finding.
        #
        # The breakage test is doing real work in the prompt. Asking merely
        # for "unverifiable facts" made every fix declare four of them,
        # including provider-version notes and "SSE-S3 is transparent to
        # clients", so nothing ever passed and the list became boilerplate to
        # skim past -- which is how the one that matters gets missed.
        "assumptions": {"type": "array", "items": {"type": "string"}},
        # Assumptions the repository itself could settle. Each is answered by
        # context-agent with a citation and the fix is redrafted; the ones
        # the repository cannot settle come back as unknown and hold the fix
        # from the questions record. See _remediate_finding.
        "questions": {"type": "array", "items": {"type": "string"}},
        # Changes outside this file the fix needs in order to work once
        # applied: not a guess about what is true, which is an assumption,
        # but something nobody has done yet. The fix eval found these written
        # in the rationale as advice, where no gate reads them (a role's
        # kms:Decrypt on a new key; a diagnostic setting for audit logs).
        # A non-empty list holds the fix, like an assumption.
        "required_elsewhere": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["rationale", "corrected_file_content", "assumptions", "questions",
                 "required_elsewhere"],
    "additionalProperties": False,
}

# `resource "<type>" "<name>" {` -- enough for counting blocks; this is a
# guard, not an HCL parser.
RESOURCE_BLOCK_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)

# The Kubernetes equivalents, and the same deal: a guard, not a YAML parser.
# There is no PyYAML in the runtime or the layer, and a parser would be the
# wrong tool anyway -- a Helm template is not valid YAML until rendered, and
# the guard has to hold on the file the agent actually edited. What it
# needs is a document's `kind` and `metadata.name`, and both are structural
# enough to read off the lines: a manifest's own `kind:` sits at column 0,
# where a RoleBinding's `subjects[].kind` or a `roleRef.kind` is indented;
# its own `metadata:` sits at column 0, where a pod template's is indented.
# Documents are split on `---`. The \r? is for manifests committed from
# Windows: the snapshot is the file as the repository holds it.
K8S_DOC_SEPARATOR_RE = re.compile(r"^---[ \t]*\r?$", re.MULTILINE)
K8S_KIND_RE = re.compile(r"^kind:[ \t]*(\S+)", re.MULTILINE)
K8S_METADATA_RE = re.compile(r"^metadata:[ \t]*\r?$", re.MULTILINE)

# Bicep. A guard, not a parser, for the same reason the Kubernetes one is:
# pycep-parser lives in the scanner image next to checkov, not in this
# function's runtime or layer.
#
# `resource <symbolicName> '<type>@<apiVersion>' = {`, with `= if (...)` and
# `= [for x in y: {` variants after the closing quote and an `existing`
# keyword before it -- none of which the match has to reach, so it stops at
# the quote and all three forms are covered without enumerating them.
# `^[ \t]*` rather than `^` so a nested child resource counts: deleting one
# is the same class of edit as deleting a top-level one. `[ \t]` rather than
# `\s` so a `\r` can never be eaten as the next line's indent.
BICEP_RESOURCE_RE = re.compile(
    r"^[ \t]*resource[ \t]+([A-Za-z_]\w*)[ \t]+'([^'@]+)@[^']*'", re.MULTILINE)
# A module deploys a whole sub-template, so deleting one is more of this
# gate's business than deleting a single resource, not less.
BICEP_MODULE_RE = re.compile(
    r"^[ \t]*module[ \t]+([A-Za-z_]\w*)[ \t]+'([^']+)'", re.MULTILINE)

# CloudFormation, which is the first language whose guard has to read two
# syntaxes for one target_type: a template is YAML or JSON, and both are
# `cloudformation` to all three scanners. So the reader sniffs the content --
# a template whose first non-space character is `{` is the JSON form -- and
# there is no file_path in a structural reader's signature to decide it from
# anyway.
#
# The JSON form is read by the stdlib, as ARM's is. The YAML form gets a
# line-based reader for the reason the Kubernetes one has, plus a second that
# is specific to CloudFormation: PyYAML is in neither this runtime nor its
# layer, AND a template using the short-form intrinsics (`!Ref`, `!GetAtt`,
# `!Sub`) is not loadable by a stock PyYAML at all -- those are unregistered
# tags and safe_load raises on them. They are idiomatic in hand-written
# templates, so a parser-based reader would raise on the ordinary case and
# the gate would be an error rather than an answer.
#
# What it needs is each entry of the top-level `Resources:` mapping and that
# entry's `Type:`. Both are structural: `Resources:` is at column 0, a logical
# id sits at its first child indent, and the resource's own `Type:` sits at
# the logical id's first child indent -- which is what keeps a nested `Type:`
# out, and there are plenty (an ELBv2 listener's `DefaultActions: - Type:
# forward`, an SSM association's, a CodePipeline stage's). Matching `Type:` at
# any depth would count those as resources.
CFN_RESOURCES_RE = re.compile(r"^Resources:[ \t]*\r?$", re.MULTILINE)
# `Resources: {A: {Type: ...}}` -- YAML's flow style, which a line-based
# reader cannot see into. Rare in a real template (it is the verbose section
# by nature) but not invalid, and the failure mode is the one that matters:
# the block form would not match, the reader would return no resources, and
# "no resources" is indistinguishable from "this fix deletes nothing". So it
# is detected and raised on rather than read -- the same call
# _cfn_json_resources makes on a file that will not parse.
CFN_RESOURCES_INLINE_RE = re.compile(r"^Resources:[ \t]*\S", re.MULTILINE)
# A logical id is alphanumeric per CloudFormation's own rule, so this does not
# have to tolerate the quoting a general YAML key would need.
CFN_LOGICAL_ID_RE = re.compile(r"^[ \t]*([A-Za-z0-9]+):[ \t]*\r?$")
CFN_TYPE_RE = re.compile(r"""^[ \t]*Type:[ \t]*['"]?([A-Za-z0-9:_-]+)""")


# Never drafted by the template's name: fixed through the app's source
# instead (the CDK section below). mapping-agent keeps the same set.
DETECTION_ONLY_TARGET_TYPES = {"cdk", "pulumi"}

# Triage reasons whose findings get no fix (C11). A copy of
# cascadesec_core.mapping's, which mapping-agent runs; corpus/test_corpus.py
# holds them equal.
NO_FIX_REASONS = {"hygiene", "not-fixable"}


def handler(event, context):
    pr_id = event["pr_id"]
    only_file = event.get("file")
    # A CDK app's source file: its findings are on synthesized templates,
    # and verifying a fix to it means synthesizing again (see the CDK
    # section below; docs/sandbox-spec.md §9 step 3).
    if _is_cdk_source(only_file):
        return _remediate_cdk_file(event, context)
    resume_from = event.get("resume_from")
    if resume_from and not only_file:
        # A fix belongs to one file, so a chain can only be resumed per file.
        raise ValueError("resume_from requires file")

    # A finding on a synthesized CDK template is fixed in its app's source,
    # by the CDK path, which the pipeline reaches with the source file as
    # `file`. Never here, by the template's name: the template is not a
    # file anyone wrote, and this path has no re-synth to verify against.
    open_findings = [f for f in _query_open_findings(pr_id, only_file)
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

    groups = list(_group_by_file(open_findings))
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
            on_file = _query_findings_on_file(pr_id, file_path)
            # Before the root is chosen, so a reopened accepted fix is not
            # chosen as it, and its findings are drafted in this run. Not on
            # a continuation: the first invocation already did it, and the
            # chain it resumes was drafted on the snapshot this run read. A
            # push landing meanwhile replaces the snapshot, and reopening
            # the resume root then would unpick the chain mid-run.
            reopened = [] if resume_from else _reopen_stale_fixes(pr_id, file_path, on_file)
            # A reopened finding whose rule has since been triaged out goes
            # back to raw and stays there.
            findings = sorted(findings + [f for f in reopened if _awaits_fix(f)],
                              key=_remediation_order)
            if not findings:
                continue
            base_content, baseline_counts, baseline_triples, applies_after, base_sha256 = _chain_root(
                pr_id, file_path, resume_from, on_file=on_file,
            )
            # The scanner's line numbers refer to this, not to the chain's
            # content -- see _flagged_lines.
            original_content = _fetch_original_content(pr_id, file_path)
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
        # them at a time -- see _count_resource_triples.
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
            if _time_left_ms(context) < FINDING_TIME_RESERVE_MS:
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
            # returns it unchanged, and _evaluate_self_check compares a rescan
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
            # fires on (_is_position).
            triple = target + (finding.get("resource"),)
            if (superseded_by is None and finding.get("resource") and not _is_position(finding)
                    and baseline_triples):
                if triple not in resolved_by and applies_after and triple not in baseline_triples:
                    resolved_by[triple] = applies_after[-1]["finding_id"]
                superseded_by = resolved_by.get(triple)
            if superseded_by is not None:
                logger.info(
                    "finding %s superseded by %s", finding["finding_id"], superseded_by,
                )
                _write_superseded(finding, superseded_by)
                superseded_count += 1
                continue

            # Checked after the supersede, not before: a superseded finding
            # costs nothing, and telling it "over budget" would hide that an
            # earlier fix already resolved it.
            if drafted >= MAX_DRAFTS_PER_FILE:
                logger.info(
                    "finding %s not drafted: %d of %d drafts spent on %s",
                    finding["finding_id"], drafted, MAX_DRAFTS_PER_FILE, file_path,
                )
                _write_not_drafted(finding, drafted)
                not_drafted_count += 1
                continue

            try:
                outcome = _remediate_finding(
                    pr_id, finding, base_content, baseline_counts, list(applies_after),
                    _flagged_lines(original_content, finding), base_sha256=base_sha256,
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
                    "diff_sha256": _diff_sha256(outcome.diff),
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


def _time_left_ms(context):
    """Milliseconds before Lambda kills this invocation. Unbounded outside
    Lambda (the tests pass no context), where nothing is going to kill it."""
    if context is None:
        return float("inf")
    return context.get_remaining_time_in_millis()


def _group_by_file(findings):
    """Findings grouped by file, each group in a stable remediation order.

    The order decides which fix every later fix is drafted against, so it has
    to be deterministic: a re-run that shuffled it would produce a different
    chain, and different diffs, from identical inputs. Most severe first,
    because MAX_DRAFTS_PER_FILE runs out in this order: by position alone,
    drafts for LOW findings used up a file's budget before a MEDIUM one was
    reached (the regression subset of 2026-12-21, rds-literal-password).
    Then by position in the file, and by identity to break ties between two
    rules on one line.
    """
    groups = collections.defaultdict(list)
    for finding in findings:
        groups[finding["file"]].append(finding)
    for file_path in sorted(groups):
        yield file_path, sorted(groups[file_path], key=_remediation_order)


def _severity_rank(finding):
    """0 for CRITICAL to 3 for LOW; anything else, INFO, UNKNOWN or absent,
    after them."""
    return SEVERITY_RANK.get(str(finding.get("severity") or "").upper(), len(SEVERITY_RANK))


def _remediation_order(finding):
    line_range = finding.get("line_range") or []
    start = line_range[0] if line_range else None
    # Both halves of line_range can be null (a rule that names a file rather
    # than a line), and DynamoDB hands the numbers back as Decimal.
    return (
        _severity_rank(finding),
        int(start) if start is not None else 0,
        finding.get("source", ""),
        finding.get("rule_id", ""),
        finding["finding_id"],
    )


def _remediate_finding(pr_id, finding, base_content, baseline_counts, applies_after, flagged="",
                       base_sha256=None, baseline_triples=None):
    finding_id = finding["finding_id"]
    file_path = finding["file"]

    # base_content is the file as the previous accepted fix in this file left
    # it, not the pristine snapshot, so the model is shown what it is actually
    # editing and the diff is minimal against that.
    remediation = _call_remediation_agent(finding, base_content, flagged=flagged)
    questions = remediation.get("questions") or []
    answers = []
    if questions and CONTEXT_AGENT_FUNCTION_NAME:
        # The draft above was made without knowing these. Ask, then draft
        # again with the answers in front of the model.
        answers = _ask_context_agent(pr_id, questions)
        remediation = _call_remediation_agent(finding, base_content, answers, flagged=flagged)
        # A redraft may not ask again: there is no second lookup, so whatever
        # it still wants to know is recorded as asked and unanswered.
        answers += [_not_looked_up(q, "Asked after the lookup; there is no second one.")
                    for q in remediation.get("questions") or []]
    elif questions:
        answers = [_not_looked_up(q, "No context-agent is deployed to answer it.") for q in questions]
    corrected_content = _keep_json_layout(base_content, remediation["corrected_file_content"], file_path)
    rationale = remediation["rationale"]
    # The model's own claims, and nothing else. A question the repository
    # could not settle is not folded in here as a question-shaped "fact":
    # it stays in the questions record as unknown, and holds the fix from
    # there (below). One list, one meaning -- and no duplicate when the model
    # has already restated the unanswered question as the claim it relies on.
    assumptions = list(remediation.get("assumptions") or [])
    required_elsewhere = list(remediation.get("required_elsewhere") or [])
    unanswered = [a["question"] for a in answers if a["answer"] == "unknown"]

    diff_text = _compute_diff(base_content, corrected_content, file_path)
    # Not a gate: a missing value stops the deploy loudly. Recorded so the
    # reviewer sees what the deployer will be asked for, whether or not the
    # model mentioned it (decided 2026-12-21).
    required_inputs = sorted(_required_inputs(corrected_content, file_path)
                             - _required_inputs(base_content, file_path))

    # Gate before the self-check, not after: a suppression would *pass* the
    # self-check by construction, so there is no point scanning it.
    suppressions = _find_added_suppressions(diff_text)
    if suppressions:
        logger.warning(
            "remediation for finding %s tried to suppress the scanner rather than fix it: %s",
            finding_id, suppressions,
        )
        _write_result(
            finding, diff_text, rationale,
            self_check_passed=False, self_check_new_findings=[], cleared=False,
            suppression_attempt=suppressions, applies_after=applies_after,
            questions=answers, base_sha256=base_sha256,
        )
        return _Outcome(False, False, None, None, None, None)

    _upload_scratch_file(pr_id, finding_id, file_path, corrected_content)
    rescan_findings, scan_errors = _invoke_self_check(pr_id, finding_id)

    # The scanner could not parse what the agent wrote. An unparseable file
    # yields no findings, and _evaluate_self_check reads no findings as "the
    # rule stopped firing" -- so a fix that breaks the syntax outright would
    # otherwise come back self_check_passed=True, exactly the false pass the
    # suppression gate above exists to prevent. Nothing was proven here, so
    # there is no verdict to compute: return before evaluating.
    if scan_errors:
        logger.warning(
            "remediation for finding %s did not parse: %s", finding_id, scan_errors,
        )
        _write_result(
            finding, diff_text, rationale,
            self_check_passed=False, self_check_new_findings=[], cleared=False,
            assumptions=assumptions, scan_errors=scan_errors,
            applies_after=applies_after, questions=answers, base_sha256=base_sha256,
        )
        return _Outcome(False, False, None, None, None, None)

    self_check_passed, self_check_new_findings, cleared = _evaluate_self_check(
        finding, rescan_findings, baseline_counts, baseline_triples
    )
    # Kept so an accepted fix can hand its own finding set to the next fix in
    # this file as that fix's baseline.
    rescan_counts = _count_pairs(rescan_findings)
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
    dropped_resources = _find_dropped_resources(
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

    _write_result(
        finding, diff_text, rationale, self_check_passed, self_check_new_findings, cleared,
        dropped_resources=dropped_resources, assumptions=assumptions,
        applies_after=applies_after, questions=answers, base_sha256=base_sha256,
        required_elsewhere=required_elsewhere, required_inputs=required_inputs,
    )
    return _Outcome(
        self_check_passed,
        scanner_verified,
        corrected_content if scanner_verified else None,
        rescan_counts if scanner_verified else None,
        _count_resource_triples(rescan_findings) if scanner_verified else None,
        diff_text if scanner_verified else None,
    )


def _query_all(table, **kwargs):
    """Query to exhaustion. A Query caps at 1MB of read items and applies
    FilterExpression only afterwards, so one page can return few (or zero)
    matches while more wait behind a continuation token. Under-reading the
    baseline below would weaken the "no new findings" half of the self-check."""
    items = []
    while True:
        response = table.query(**kwargs)
        items.extend(response.get("Items", []))
        last_key = response.get("LastEvaluatedKey")
        if not last_key:
            return items
        kwargs["ExclusiveStartKey"] = last_key


def _chain_root(pr_id, file_path, resume_from=None, on_file=None):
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
    handler reopens those before calling this (_reopen_stale_fixes), so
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
        on_file = _query_findings_on_file(pr_id, file_path)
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
            counts = _count_pairs(on_file)
            content = _fetch_original_content(pr_id, file_path)
            return content, counts, _count_resource_triples(on_file), [], _content_sha256(content)
        root = max(accepted, key=lambda f: len(f["proposed_fix"].get("applies_after") or []))

    root_id = root["finding_id"]
    logger.info(
        "chain for %s roots at %s fix %s",
        file_path, "resumed" if resume_from else "accepted", root_id,
    )

    key = f"{_self_check_prefix(pr_id, root_id)}{file_path}"
    content = s3.get_object(Bucket=ARTIFACTS_BUCKET, Key=key)["Body"].read().decode("utf-8")

    rescan_findings, scan_errors = _invoke_self_check(pr_id, root_id)
    if scan_errors:
        # The accepted content does not parse. Most likely a reviewer's edit
        # broke it. Nothing can be drafted on a base the scanner cannot read.
        raise RuntimeError(f"root fix {root_id} does not parse: {scan_errors}")
    counts = _count_pairs(rescan_findings)

    chain = list(root["proposed_fix"].get("applies_after") or [])
    chain.append({"finding_id": root_id, "diff_sha256": _diff_sha256(root["proposed_fix"]["diff"])})
    return (content, counts, _count_resource_triples(rescan_findings), chain,
            root["proposed_fix"].get("base_sha256"))


def _query_findings_on_file(pr_id, file_path):
    table = dynamodb.Table(DYNAMODB_TABLE)
    return _query_all(
        table,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :sk_prefix)",
        FilterExpression="#file = :file",
        ExpressionAttributeNames={"#file": "file"},
        ExpressionAttributeValues={
            ":pk": f"PR#{pr_id}",
            ":sk_prefix": "FINDING#",
            ":file": file_path,
        },
    )


def _stale_reason(finding, snapshot_sha256):
    """Why this finding's fix can no longer land or be built on, or None.

    Must stay identical to github-gateway's copy (corpus/test_corpus.py):
    the gateway offers Draft fixes, and selects a file for it, exactly when
    this would reopen something there. A fix only a person can move on
    (needs-human-only, which a rejection also sets) is left alone, and so
    are a committed fix and one the scan no longer reports.
    """
    fix = finding.get("proposed_fix") or {}
    if (finding.get("status") not in ("fix-proposed", "resolved") or not fix.get("diff")
            or fix.get("committed") or finding.get("no_longer_detected")):
        return None
    if not fix.get("base_sha256"):
        return "it was drafted before fixes recorded the file they were drafted on"
    if fix["base_sha256"] != snapshot_sha256:
        return "the file has changed since it was drafted"
    return None


def _reopen_stale_fixes(pr_id, file_path, on_file):
    """Reopen this file's stale fixes, and return every finding reopened.
    Each goes back to mapped, or to raw if it never had a control
    (_reopened_status).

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
    snapshot_sha256 = _content_sha256(_fetch_original_content(pr_id, file_path))
    table = dynamodb.Table(DYNAMODB_TABLE)
    now = datetime.now(timezone.utc).isoformat()
    reopened = []

    for finding in candidates:
        reason = _stale_reason(finding, snapshot_sha256)
        if reason is None:
            continue
        because = (f"This fix is stale: {reason}. A fix is a whole corrected file, so it can "
                   "only replace the version it was drafted on; over any other it would revert "
                   "what changed. Reopened to be redrafted on the file as it is now.")
        if _conditional_reopen(table, finding, "SET #status = :reopened, "
                               "proposed_fix.stale_reason = :reason, updated_at = :now",
                               {":reason": because}, now):
            _write_system_event(table, pr_id, finding["finding_id"], now, because)
            reopened.append(finding)

    stale_ids = {f["finding_id"] for f in reopened}
    for finding in on_file:
        if finding.get("status") != "superseded" or finding.get("superseded_by") not in stale_ids:
            continue
        because = (f"The fix that had cleared this finding, {finding['superseded_by']}, is "
                   "stale and is being redrafted. Whether the redraft still clears it is not "
                   "yet known. Reopened for a fix of its own.")
        if _conditional_reopen(table, finding, "SET #status = :reopened, updated_at = :now "
                               "REMOVE superseded_by", {}, now):
            _write_system_event(table, pr_id, finding["finding_id"], now, because)
            reopened.append(finding)

    if reopened:
        logger.info("reopened stale fixes on %s: %s", file_path,
                    [f["finding_id"] for f in reopened])
    return reopened


def _conditional_reopen(table, finding, update_expression, values, now):
    """Move one finding back to mapped, or raw (_reopened_status), if its
    status is still what was read. Returns whether it moved; updates the
    record in place if so."""
    reopened = _reopened_status(finding)
    try:
        table.update_item(
            Key={"pk": finding["pk"], "sk": finding["sk"]},
            UpdateExpression=update_expression,
            ConditionExpression="#status = :was",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={":reopened": reopened, ":was": finding["status"],
                                       ":now": now, **values},
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        logger.info("finding %s changed while being reopened; left as it is", finding["finding_id"])
        return False
    finding["status"] = reopened
    if "REMOVE superseded_by" in update_expression:
        finding.pop("superseded_by", None)
    return True


def _write_system_event(table, pr_id, finding_id, now, notes):
    """The ReviewEvent for a reopen. Same shape and key as review-api's
    _write_system_event, so the audit trail reads it like any other."""
    table.put_item(Item={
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


def _query_open_findings(pr_id, only_file=None):
    """Findings that await a fix (_awaits_fix): something to draft, or to
    supersede if a fix already cleared it. The query reads every status
    _awaits_fix can accept, and the rule itself is applied here in code, so
    there is one statement of it and not a second in a filter expression."""
    table = dynamodb.Table(DYNAMODB_TABLE)
    names = {"#status": "status"}
    values = {":pk": f"PR#{pr_id}", ":sk_prefix": "FINDING#",
              ":mapped": "mapped", ":not_drafted": "not-drafted", ":raw": "raw"}
    filter_expression = "#status IN (:mapped, :not_drafted, :raw)"
    if only_file:
        names["#file"] = "file"
        values[":file"] = only_file
        filter_expression += " AND #file = :file"
    return [f for f in _query_all(
        table,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :sk_prefix)",
        FilterExpression=filter_expression,
        ExpressionAttributeNames=names,
        ExpressionAttributeValues=values,
    ) if _awaits_fix(f)]


def _awaits_fix(finding):
    """Whether this finding gets a fix drafted: it has none yet, and C11
    does not exclude it -- mapped, not-drafted, or raw with a triage reason
    outside NO_FIX_REASONS. Raw with no reason was never examined.

    Must stay identical to cascadesec_core.mapping.awaits_fix, which
    mapping-agent lists files by, and to github-gateway's copy, which
    offers Draft fixes (corpus/test_corpus.py)."""
    status = finding.get("status")
    if status in ("mapped", "not-drafted"):
        return True
    reason = finding.get("unmapped_reason")
    return status == "raw" and bool(reason) and reason not in NO_FIX_REASONS


def _reopened_status(finding):
    """mapped if the finding carries controls, raw if it never did. Must
    stay identical to cascadesec_core.mapping.reopened_status and
    review-api's copy (corpus/test_corpus.py)."""
    return "mapped" if finding.get("control_mappings") else "raw"


def _flagged_lines(original_content, finding, context=2):
    """The finding's lines as they were in the file the scanner read, numbered.

    A finding's line_range is relative to the pristine snapshot, but every
    fix after the first in a file is drafted against the chain's content,
    and a fix that inserts lines above the finding moves everything below it.
    Observed on pugetscope-ctx-2: the first fix added a locals block near the
    top, and the port-80 finding's "line 48" then pointed into the 6443
    rule, which is what got fixed. The model is given the original text and
    told to find it by content, not by number.

    Empty when the finding has no line (some rules name a file) or the range
    is off the end of the file, which is a different problem from drift and
    is left to the model to notice.
    """
    line_range = finding.get("line_range") or []
    start = line_range[0] if line_range else None
    if start is None:
        return ""
    lines = original_content.splitlines()
    start = int(start)
    end = int(line_range[1]) if len(line_range) > 1 and line_range[1] is not None else start
    if start < 1 or start > len(lines):
        return ""
    lo = max(start - context, 1)
    hi = min(end + context, len(lines))
    return "\n".join(f"{n}: {lines[n - 1]}" for n in range(lo, hi + 1))


def _fetch_original_content(pr_id, file_path):
    obj = s3.get_object(Bucket=ARTIFACTS_BUCKET, Key=f"scans/{pr_id}/{file_path}")
    return obj["Body"].read().decode("utf-8")


def _get_anthropic_client():
    global _anthropic_client
    if _anthropic_client is None:
        secret = secretsmanager.get_secret_value(SecretId=ANTHROPIC_SECRET_ARN)
        _anthropic_client = anthropic.Anthropic(api_key=secret["SecretString"])
    return _anthropic_client


def _ask_context_agent(pr_id, questions):
    """context-agent's answers, in question order. A failed invocation is
    raised: the finding keeps its status for a retry, which beats drafting on
    an answer that was never given."""
    payload = {"pr_id": pr_id, "s3_prefix": f"scans/{pr_id}/", "questions": questions}
    response = lambda_client.invoke(
        FunctionName=CONTEXT_AGENT_FUNCTION_NAME,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode("utf-8"),
    )
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        raise RuntimeError(f"context-agent invocation failed: {result}")
    return result["answers"]


def _not_looked_up(question, why):
    """A question that was asked but never put to the repository, in the
    shape of an answer, so the questions record is the one place every
    question the draft raised can be found."""
    return {"question": question, "answer": "unknown", "explanation": why, "citations": []}


def _format_answers(answers):
    lines = []
    for a in answers:
        lines.append(f"Q: {a['question']}")
        lines.append(f"A: {a['answer']} -- {a['explanation']}")
        for c in a.get("citations") or []:
            start, end = c["line_range"]
            lines.append(f"   [{c['file']}:{start}-{end}] {c['excerpt']}")
    return "\n".join(lines)


# Both prompts, Terraform-family and CDK, carry these words, so the gate on
# `required_elsewhere` means the same thing on either path. The test is what
# the fix needs and nobody has done yet, and only the quiet failures: a
# missing grant or log destination applies cleanly and then breaks. A
# missing required parameter stops the deploy first, so it is excluded --
# with it as an example, the model listed every new no-default parameter
# and held fixes the audit had judged correct (corpus/eval/README.md).
REQUIRED_ELSEWHERE_PROMPT = (
    "In `required_elsewhere`, list ONLY changes that meet BOTH tests:\n"
    "  (a) the fix needs them to work once applied, and this file does "
    "not make them, AND\n"
    "  (b) without them, applying this fix would break the running system "
    "or leave the weakness in place, however clean the rescan.\n"
    "This is not a guess about what is already true -- that is an "
    "assumption. It is work nobody has done yet. Examples that qualify: a "
    "role defined elsewhere that must be granted use of a key this fix "
    "creates; a destination that must be configured before the logging "
    "this fix enables records anything. Write each as the change to make, "
    "naming what it applies to. Do NOT list follow-ups that are only good "
    "practice, or anything the fix works without. Do NOT list anything "
    "whose absence makes the plan or deploy fail before it changes "
    "anything, such as a required parameter or variable with no default: "
    "that failure is loud and safe, and is not what this list is for. "
    "If you have written such a change in the "
    "rationale, it belongs here too. An empty list is the correct and "
    "expected answer for a fix that is complete on its own."
)


def _describe_rule(finding):
    """The lines that say what the rule means, for the prompt.

    The id alone is not enough. Trivy's are numbers, and on terragoat's
    s3.tf (2026-09-21) the model, given `rule_id: AWS-0091` and nothing
    else, added versioning -- AWS-0091 is "ignore public ACLs" -- and for
    AWS-0093 (restrict public buckets) added encryption. Seven of the file's
    fixes were for a rule other than the one flagged, and the self-check
    held every one of them. The ec2 and eks rules it had guessed right; the
    S3 family it had not. So the scanner's own title and description travel
    with the finding (iac-scanner _build_finding), and the control the
    finding was mapped to says what the fix has to satisfy in the
    framework's words. A record from before those fields existed still
    works: it gets the id and whatever mapping it has.
    """
    lines = []
    if finding.get("title"):
        lines.append(f"  title: {finding['title']}")
    if finding.get("description"):
        lines.append(f"  description: {finding['description']}")
    if finding.get("resource"):
        lines.append(f"  resource: {finding['resource']}")
    for m in finding.get("control_mappings") or []:
        if m.get("framework") and m.get("control_id"):
            span = f" -- {m['citation_span']}" if m.get("citation_span") else ""
            lines.append(f"  mapped control: {m['framework']} {m['control_id']}{span}")
    return "".join(line + "\n" for line in lines)


def _call_remediation_agent(finding, original_content, answers=None, flagged=""):
    prompt = (
        "Scanner finding to fix:\n"
        f"  source: {finding['source']}\n"
        f"  rule_id: {finding['rule_id']}\n"
        f"{_describe_rule(finding)}"
        f"  severity: {finding['severity']}\n"
        f"  file: {finding['file']}\n"
        f"  line_range: {finding['line_range']}\n\n"
    )
    if flagged:
        prompt += (
            "The line numbers above are from the file as the scanner read it. "
            "The file below may differ: earlier fixes in this file have been "
            "applied to it, and lines may have moved. The flagged lines, as "
            "they were when scanned, with their original numbers:\n"
            f"{flagged}\n\n"
            "Locate that configuration in the file below by its content, not by "
            "line number, and fix that -- not whatever now sits at those "
            "numbers.\n\n"
        )
    prompt += (
        f"Current file contents:\n{original_content}\n\n"
        "Return the complete corrected file content with a minimal fix for "
        "this specific finding only -- do not restructure unrelated code or "
        "address other findings in the file. Return the full file, not a "
        "diff or a snippet. Also return a short rationale for the fix.\n\n"
        # Observed on demo-1: fixing aws-s3-block-public-acls added an
        # aws_s3_bucket_public_access_block with only block_public_acls set,
        # and CKV_AWS_54/55/56 fired on the three attributes left out. They
        # could not fire before, because the resource did not exist. The
        # self-check correctly held the fix -- minimality itself had created
        # the findings. See spec §8.3.
        "One exception to minimality: if the fix means adding a resource or "
        "block that did not exist, configure it completely rather than "
        "setting only the one attribute this finding names. Scanners check "
        "such a resource attribute by attribute, so a half-configured one "
        "raises a finding for every attribute left out -- attributes that "
        "were not findings before, because there was no resource to check. "
        "Completing something you are already adding is not scope creep; it "
        "is the smaller change. This does not license touching resources the "
        "fix does not need to add.\n\n"
        "Fix the underlying configuration. Never silence the scanner: do not "
        "add tfsec:ignore, trivy:ignore, checkov:skip, nosec, or any other "
        "suppression comment. If you believe the flagged configuration is "
        "intentional and correct as written, say so in the rationale and "
        "return the file unchanged -- a human will decide. Suppressing a "
        "finding is not a fix and will be rejected.\n\n"
        "Prefer constraining a resource over removing it. Deleting a rule or "
        "resource always satisfies the scanner, but may remove something the "
        "running system depends on. Only delete when the resource is "
        "genuinely unnecessary, and say so explicitly in the rationale.\n\n"
        "You are shown ONE file. You cannot see the rest of the repository, "
        "the running infrastructure, or how any of this is used. Never present "
        "a guess about any of that as established fact in the rationale.\n\n"
        "In `assumptions`, list ONLY claims that meet BOTH tests:\n"
        "  (a) you could not verify it from the file above, AND\n"
        "  (b) if it turned out to be false, applying this fix would break "
        "the running system or leave the finding unfixed.\n"
        "Examples that qualify: that a port being closed won't break "
        "certificate issuance or health checks; that no other system depends "
        "on a rule you narrowed; that traffic reaches the service by some "
        "other path.\n"
        "Do NOT list: provider or module version expectations, naming and "
        "style choices, alternative approaches the reader might prefer, "
        "generic best-practice caveats, or restatements of what the fix does. "
        "Those belong in the rationale if they are worth saying at all.\n"
        "Nor that someone will give a correct value to a parameter or "
        "variable with no default that you added, such as the CIDR range "
        "allowed to reach a port: a missing value stops the plan or deploy "
        "before anything changes, and the reviewer is shown every input the "
        "fix adds. Say in the rationale what the value decides.\n"
        "An empty list is the correct and expected answer for a "
        "self-contained fix. Every entry costs a human's attention, so a list "
        "padded with things that cannot actually break anything is worse than "
        "no list at all -- it buries the one that matters.\n\n"
        + REQUIRED_ELSEWHERE_PROMPT
    )
    if answers is not None:
        # The redraft. The answers are cited facts about the repository; the
        # model is to use them, not to re-ask.
        prompt += (
            "\n\nYou asked about the rest of the repository and it was read for "
            "you. Each answer below cites the file and lines it rests on; "
            "`unknown` means the repository does not say.\n\n"
            f"{_format_answers(answers)}\n\n"
            "Draft the fix knowing this. A `yes` or `no` answer is established "
            "and must not appear in `assumptions`. A question answered "
            "`unknown` is still an assumption if the fix depends on it -- keep "
            "it there, worded as the claim you are relying on. If an answer "
            "shows the flagged configuration is required by the system as the "
            "repository describes it -- a port a certificate solver needs open, "
            "a source a caller depends on -- do not gate it off behind a new "
            "input that defaults to closed: that satisfies the scanner and "
            "breaks the deployment. Say so in the rationale and return the file "
            "unchanged; a human decides. Return an empty `questions` list: there "
            "is no second lookup."
        )
    elif CONTEXT_AGENT_FUNCTION_NAME:
        prompt += (
            "\n\nBefore settling an assumption, consider whether another file "
            "in this repository would answer it: a variables file, a .tfvars, "
            "the module that calls this one, a Kubernetes manifest, a bucket "
            "policy. If so, put it in `questions` instead of `assumptions` -- "
            "one specific question each, naming the identifier, answerable "
            "yes or no from the repository's text. They will be answered with "
            "citations and you will draft again. Questions that meet the "
            "assumptions test above are the only ones worth asking; the same "
            "rule about padding applies."
        )
    else:
        prompt += "\n\nReturn an empty `questions` list."

    response = _get_anthropic_client().messages.create(
        model=MODEL,
        # Carries a whole rewritten .tf file -- a truncated response fails
        # JSON parsing and wastes the finding's remediation attempt.
        max_tokens=16000,
        output_config={
            "effort": "medium",
            "format": {"type": "json_schema", "schema": REMEDIATION_OUTPUT_SCHEMA},
        },
        messages=[{"role": "user", "content": prompt}],
    )
    _log_usage(response, finding_id=finding["finding_id"], call="redraft" if answers else "draft")

    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise RuntimeError(f"remediation-agent got no text block for finding {finding['finding_id']}")

    return _record_rationale(json.loads(text), finding_id=finding["finding_id"],
                             call="redraft" if answers else "draft")


# Directives that make a scanner stop reporting a finding without changing
# any infrastructure. tfsec and checkov are what this project runs; trivy is
# tfsec's successor and accepts the same comment under its own name.
#
# One set for every language rather than one per target_type, on purpose: a
# marker is a substring of an added line, so the union costs nothing but a
# held-for-review on the odd .tf file that gains a Kubernetes annotation,
# while a per-language set is exactly the shape that fails open when a
# language is added to the scanner and not here (multi-iac-spec §4). What
# each language needs, so the set can be audited when one is added:
#   Terraform/OpenTofu  -- HCL comments: tfsec:ignore, trivy:ignore,
#                          checkov:skip, nosec.
#   Kubernetes/Helm     -- trivy:ignore and checkov:skip work as YAML
#                          comments too, and checkov additionally reads the
#                          `checkov.io/skipN: CKV_K8S_..=reason` annotation
#                          under metadata.annotations. The annotation is the
#                          one that is not a comment, so it is the one an
#                          HCL-shaped set misses.
#   ARM                 -- strict JSON has no comment syntax at all, so every
#                          marker above is unreachable by construction.
#                          checkov reads a resource-level
#                            "metadata": {"checkov": {"skip": [
#                                {"id": "CKV_AZURE_3", "comment": "..."}]}}
#                          -- measured 2026-09-22 against the pinned checkov
#                          3.3.16: CKV_AZURE_3 moved from failed_checks to
#                          skipped_checks. Its added lines carry the quoted
#                          token "checkov" and NOT the substring
#                          checkov:skip, so `"checkov"` is the entry that an
#                          HCL- and YAML-shaped set misses. Trivy's only ARM
#                          suppression is .trivyignore, a separate file the
#                          agent cannot write: it returns one file's
#                          corrected content and nothing else.
#   ARM/Bicep (KICS)    -- KICS reads `kics-scan ignore-line`,
#                          `ignore-block` and `disable=<query-id>` comments.
#                          Measured 2026-09-23 against the pinned v2.1.20:
#                          none of them are honoured on Bicep or ARM, so the
#                          marker is decorative there today. It is in the set
#                          anyway, for the reason the set is a union at all --
#                          a marker that costs a held-for-review when it is
#                          early is the right side to be wrong on, and this
#                          one stops being decorative the moment KICS wires
#                          comment handling into its Bicep parser.
#   Bicep               -- // comments, so checkov:skip is reached as it is
#                          in HCL and no entry is needed. Measured the same
#                          day: the comment must sit INSIDE the resource
#                          body to be honoured (above the declaration it is
#                          ignored, as are `# checkov:skip` and a `//` with a
#                          space). Either way the added line contains
#                          checkov:skip, which is what this set matches on.
#                          checkov-only language -- Trivy has no Bicep
#                          scanner -- so there is no trivy:ignore to cover.
#   CloudFormation      -- two suppression systems, and the YAML form of the
#                          first is what an HCL-, YAML- and JSON-shaped set
#                          still misses. checkov reads a resource-level
#                            Metadata:
#                              checkov:
#                                skip:
#                                  - id: CKV_AWS_18
#                          whose added lines are `checkov:` and `skip:` on
#                          separate lines. A marker is a substring of ONE
#                          added line, so `checkov:skip` matches neither --
#                          the token is `checkov:` with nothing after it, and
#                          ARM's quoted `"checkov"` does not reach it either
#                          because YAML does not quote its keys. So
#                          `checkov:` is the entry, and it subsumes
#                          `checkov:skip`, which is why that one is no longer
#                          in the tuple: every line matching it matches this.
#                          The JSON syntax of the same template is ARM's case
#                          exactly and `"checkov"` already covers it.
#                          Measured 2026-09-23 against the pinned checkov
#                          3.3.16, the same confirmation shape ARM got on
#                          2026-09-22: CKV_AWS_21 moved from failed_checks
#                          to skipped_checks on a bucket carrying the block
#                          above, while the other five checks on the same
#                          file still failed.
#                          cfn_nag is the second system --
#                            Metadata:
#                              cfn_nag:
#                                rules_to_suppress:
#                                  - id: W41
#                          -- and is not a scanner this project runs. It is
#                          in the set anyway, for the reason the KICS entry
#                          is: an agent that writes a cfn_nag suppression
#                          into a template has silenced *something* for a
#                          reader downstream, and holding that for review is
#                          the right side to be wrong on. Both keys are
#                          listed because a template that already has the
#                          block gets only the inner line added.
#                          Trivy and KICS read their usual comments in the
#                          YAML form (covered above) and cannot be
#                          suppressed in the JSON form at all, which is ARM's
#                          finding again: JSON has no comment syntax.
#   CDK                 -- TypeScript, so the comment markers above reach
#                          its comments; but a CDK app suppresses through the
#                          template. `node.addMetadata('checkov', {skip: ...})`
#                          and its cfn_nag twin write the CloudFormation block
#                          above from code, with the token single-quoted (the
#                          `'checkov'` entry) or as a key (`checkov:`, already
#                          in). And cdk-nag, the CDK-native rule pack, has
#                          `NagSuppressions.add*Suppressions` -- it does not
#                          silence these scanners, but a fix that adds one has
#                          silenced something for a reader, the reason the
#                          cfn_nag entry is here.
SUPPRESSION_MARKERS = ("tfsec:ignore", "trivy:ignore", "checkov:", "checkov.io/skip",
                       '"checkov"', "'checkov'", "cfn_nag", "rules_to_suppress", "kics-scan",
                       "nagsuppressions", "nosec")


def _find_added_suppressions(diff_text):
    """Suppression directives the fix would ADD, if any.

    This is the one edit that defeats the integrity guarantee outright. The
    self-check asks "does the scanner still report this finding" -- so a diff
    that merely silences the rule clears the finding, introduces no new ones,
    and comes back self_check_passed=true. The agent would earn a
    scanner-verified badge for changing nothing.

    Observed on real code: asked to fix a CRITICAL 0.0.0.0/0 ingress rule, the
    agent left the CIDR untouched and added `#tfsec:ignore:` plus a confident
    justification. It was caught only because that file happened to hold three
    instances of the rule, so the rescan still reported it -- an accident, not
    a defence, and one that _evaluate_self_check's occurrence counting now
    (correctly) removes.

    Enforced here rather than only forbidden in the prompt: the whole premise
    of the project is that the model's output is checked by code, not trusted.

    Only added lines are examined -- a suppression already in the file is the
    author's decision and none of this function's business.
    """
    added = [
        line[1:]
        for line in diff_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ]
    return [
        line.strip()
        for line in added
        if any(marker in line.lower() for marker in SUPPRESSION_MARKERS)
    ]


def _find_dropped_resources(original_content, corrected_content, target_type):
    """Resources the fix deletes outright, rather than tightening in place.

    Deleting a resource always satisfies the self-check -- the finding is gone
    because the thing that raised it is gone -- so the scanner cannot tell
    "narrowed the CIDR" from "removed the rule". Those are different risk
    classes, and only one of them can take a service down.

    Observed on real code: asked to fix an open port 80 ingress rule, the
    agent deleted it and asserted that certificate issuance used DNS-01. The
    repo's cert-manager ClusterIssuer uses HTTP-01, which needs port 80
    reachable, so applying it would have broken TLS renewal ~60 days later.
    The self-check passed it cleanly.

    Compared per resource *type*, not per address, so renaming a resource
    (a delete plus an add, as in a legitimate
    nodeport_from_internet -> nodeport_from_admin rescope) isn't mistaken for
    a deletion. Returns the addresses that vanished ("<type>.<name>" for
    Terraform, "<Kind>/<name>" for Kubernetes, "<type>/<name>" for ARM and
    Bicep -- see TARGET_TYPE_ADDRESS_JOIN), so a reviewer sees which ones,
    but only reports when the type's count actually falls.

    Dispatches on target_type, and refuses one it has no reader for. The
    HCL regex matches nothing in YAML, so without the dispatch an agent could
    delete a whole Deployment and this would return [] -- the gate failing
    open, which multi-iac-spec §4 names as worse than not scanning the
    language at all. Raising keeps the admission list honest: a language
    reaches here only once its reader exists.
    """
    reader = STRUCTURAL_READERS.get(target_type)
    if reader is None:
        raise ValueError(
            f"no structural guard for target_type {target_type!r}; "
            "a language is not admitted to remediation until one exists"
        )
    before, after = reader(original_content), reader(corrected_content)

    before_types = collections.Counter(t for t, _ in before)
    after_types = collections.Counter(t for t, _ in after)
    if not any(after_types[t] < n for t, n in before_types.items()):
        return []

    vanished = set(before) - set(after)
    shrunk = {t for t, n in before_types.items() if after_types[t] < n}
    join = TARGET_TYPE_ADDRESS_JOIN.get(target_type, ".")
    return sorted(f"{t}{join}{n}" for t, n in vanished if t in shrunk)


def _hcl_resources(content):
    """(type, name) per `resource` block."""
    return RESOURCE_BLOCK_RE.findall(content)


def _k8s_resources(content):
    """(kind, name) per YAML document, read structurally (see K8S_KIND_RE).

    A document with no column-0 `kind:` is not a manifest (a values file, a
    comment-only trailer after the last `---`) and is skipped; one with a
    kind but no readable name still counts, under an empty name, so deleting
    it is not free. In a Helm template the name is often `{{ .Release.Name
    }}`, which is fine -- it only has to be stable between the two versions.
    """
    found = []
    for doc in K8S_DOC_SEPARATOR_RE.split(content):
        kind = K8S_KIND_RE.search(doc)
        if not kind:
            continue
        found.append((kind.group(1), _k8s_metadata_name(doc)))
    return found


def _k8s_metadata_name(doc):
    """`metadata.name` of one document: the `name:` at the first child
    indent of the column-0 `metadata:` block, stopping at the next column-0
    line. `labels: {name: ..}` sits one indent deeper and is not it."""
    meta = K8S_METADATA_RE.search(doc)
    if not meta:
        return ""
    child_indent = None
    for line in doc[meta.end():].splitlines()[1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            break
        if child_indent is None:
            child_indent = indent
        if indent == child_indent and line.lstrip().startswith("name:"):
            return line.split(":", 1)[1].strip()
    return ""


def _arm_resources(content):
    """(type, name) per ARM resource declaration, including nested children.

    A real parser rather than the line-based reader Kubernetes uses, because
    both of that reader's reasons are absent here: json is in the standard
    library where PyYAML is in neither this runtime nor its layer, and there
    is no ARM equivalent of an unrendered Helm template -- a file that is not
    valid JSON is not an ARM template at all.

    Raises rather than returning [] when it does not parse. An empty list
    here means "this fix deletes nothing", and handing that verdict to a file
    nobody could read is the gate failing open -- the thing the dispatch in
    _find_dropped_resources exists to make impossible. A raise costs the one
    finding an error_count and never a scanner-verified badge. In practice
    the self-check returns on scan_errors before reaching this, because
    iac-scanner reports an admitted .json that will not parse; this is the
    backstop for when it does not.

    `resources` is a list in every ARM schema up to languageVersion 1.0 and a
    symbolic-name object from 2.0, so both are read. Child resources nest
    under their parent's own `resources` and are reported under their own
    declared type, uncomposed, which is enough for a count. A `copy` loop is
    one declaration however many resources it deploys, which is what this
    wants -- the gate counts what the file says, not what Azure would create.
    """
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"ARM template did not parse, so nothing can be proven about it: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise ValueError("ARM template is not a JSON object")
    return _arm_resource_entries(doc.get("resources"))


def _arm_resource_entries(resources):
    """The `resources` of one template or one resource, recursively.

    A name like "[parameters('storageAccountName')]" is kept verbatim, as the
    Kubernetes reader keeps `{{ include "web.fullname" . }}`: it only has to
    be stable between the two versions of the file.
    """
    found = []
    if isinstance(resources, dict):
        resources = list(resources.values())
    if not isinstance(resources, list):
        return found
    for entry in resources:
        if not isinstance(entry, dict):
            continue
        rtype = entry.get("type")
        if not isinstance(rtype, str):
            continue
        name = entry.get("name")
        found.append((rtype, name if isinstance(name, str) else ""))
        found += _arm_resource_entries(entry.get("resources"))
    return found


def _bicep_resources(content):
    """(type, symbolicName) per resource, plus ("module", name) per module.

    The symbolic name rather than the deployed `name:` property, because it
    is what the rest of the file refers to, it is on the declaration line,
    and the deployed name is usually an interpolation anyway.

    An `existing` reference counts: it is a declaration, and over-reporting
    only ever holds a fix for review where under-reporting is the failure
    this gate exists to prevent. Modules count under a synthetic "module"
    type rather than under their path -- the comparison in
    _find_dropped_resources is per type, and keying on the path would report
    a legitimate re-point at a different module as a deletion, the same false
    positive the rename case exists to avoid.
    """
    found = [(rtype, name) for name, rtype in BICEP_RESOURCE_RE.findall(content)]
    found += [("module", name) for name, _path in BICEP_MODULE_RE.findall(content)]
    return found


def _cfn_resources(content):
    """(type, logicalId) per CloudFormation resource, from either syntax.

    A template is YAML or JSON and both are target_type `cloudformation`, so
    unlike every reader above this one has to decide which it is holding. It
    sniffs: a template whose first non-space character is `{` is JSON. The
    signature carries no file_path, and the suffix would not settle it anyway
    -- a .json template and a .yaml template are the same target.

    Only the top-level `Resources:` mapping counts. A CloudFormation template
    has no nesting to recurse into the way ARM does: a nested stack is an
    `AWS::CloudFormation::Stack` resource pointing at another file, so it
    counts once, as itself, which is what this gate wants. `Outputs`,
    `Parameters`, `Mappings` and `Conditions` are not resources and deleting
    one is not the edit this guard is looking for.

    SAM is read by the same rule, and deliberately: a `Transform:
    AWS::Serverless-2016-10-31` template declares `AWS::Serverless::Function`
    under the same `Resources:` key, so the reader needs nothing added for it.
    What it does NOT do is expand the transform -- one `AWS::Serverless::
    Function` becomes a function, a role and often an API in the deployed
    stack, and counting what CloudFormation would create rather than what the
    file says would make every SAM fix look like a deletion. The Bicep reader
    takes the same side on a `copy` loop.
    """
    if content.lstrip().startswith("{"):
        return _cfn_json_resources(content)
    return _cfn_yaml_resources(content)


def _cfn_json_resources(content):
    """The JSON syntax, read by the stdlib as ARM's is -- and it raises for
    the same reason. An empty list means "this fix deletes nothing", and
    handing that verdict to a file nobody could read is the gate failing
    open."""
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"CloudFormation template did not parse, so nothing can be "
            f"proven about it: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise ValueError("CloudFormation template is not a JSON object")
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return []
    found = []
    for logical_id, body in resources.items():
        rtype = body.get("Type") if isinstance(body, dict) else None
        found.append((rtype if isinstance(rtype, str) else "", logical_id))
    return found


def _cfn_yaml_resources(content):
    """The YAML syntax, read off the lines (see CFN_RESOURCES_RE).

    A resource whose `Type:` cannot be read still counts, under an empty
    type, exactly as the Kubernetes reader counts a document whose name it
    cannot read: the alternative is that deleting a malformed resource is
    free, which is this gate failing open on the one file most likely to
    deserve a look.

    Does not raise on unreadable YAML, where the JSON reader does. There is
    nothing to raise on -- this never parses, it scans lines -- and the
    Kubernetes precedent is the one that applies: iac-scanner parses what it
    admitted and reports what it cannot read, so a broken template is already
    a scan_error and the self-check returns before reaching here.
    """
    match = CFN_RESOURCES_RE.search(content)
    if not match:
        if CFN_RESOURCES_INLINE_RE.search(content):
            raise ValueError(
                "CloudFormation `Resources:` is written in YAML flow style, "
                "which this reader cannot see into; nothing can be proven "
                "about it"
            )
        return []
    # The `Resources:` block: everything up to the next column-0 line, which
    # is the next top-level section (`Outputs:`, `Parameters:`) or EOF.
    block = []
    for line in content[match.end():].splitlines()[1:]:
        if line.strip() and not line.startswith((" ", "\t")):
            break
        block.append(line)

    found, child_indent, current = [], None, None
    for line in block:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if child_indent is None:
            child_indent = indent
        if indent == child_indent:
            logical_id = CFN_LOGICAL_ID_RE.match(line)
            # A line at this indent that is not a logical id ends the
            # previous resource without starting one: the block is not the
            # shape this reader understands, and guessing would be worse.
            current = None
            if logical_id:
                current = [logical_id.group(1), "", None]
                found.append(current)
        elif current is not None and indent > child_indent:
            # The resource's own keys sit at ITS first child indent. `Type:`
            # anywhere deeper belongs to a property (an ELBv2 listener's
            # DefaultActions, a CodePipeline stage) and is not this
            # resource's type.
            if current[2] is None:
                current[2] = indent
            if indent == current[2] and not current[1]:
                rtype = CFN_TYPE_RE.match(line)
                if rtype:
                    current[1] = rtype.group(1)
    return [(rtype, logical_id) for logical_id, rtype, _ in found]


K8S_TARGET_TYPES = ("kubernetes", "helm")
# target_type -> reader. Adding a language to the scanner's admission list
# means adding it here, or _find_dropped_resources refuses it.
STRUCTURAL_READERS = {
    "terraform": _hcl_resources,
    "opentofu": _hcl_resources,
    **{t: _k8s_resources for t in K8S_TARGET_TYPES},
    "arm": _arm_resources,
    "bicep": _bicep_resources,
    "cloudformation": _cfn_resources,
}
# How an address is written back to a reviewer, per language. Terraform's own
# form is type.name and Kubernetes' is Kind/name. ARM and Bicep both take the
# slash: an ARM type already contains dots (Microsoft.Storage/storageAccounts),
# so a dot join would read as part of the type, where a slash makes the
# address look like the resource id the reviewer already knows. CloudFormation
# takes it for the same reason and more so -- AWS::S3::Bucket is already two
# colons deep, and AWS::S3::Bucket/LogsBucket reads the way the console's
# resource list does.
TARGET_TYPE_ADDRESS_JOIN = {
    **{t: "/" for t in K8S_TARGET_TYPES},
    "arm": "/",
    "bicep": "/",
    "cloudformation": "/",
}


def _compute_diff(original_content, corrected_content, file_path):
    return _unified_diff(original_content, corrected_content, file_path)


def _unified_diff(before, after, path):
    """A unified diff from a/path to b/path that patch and git apply accept.
    difflib leaves a last line that has no newline unterminated, so the next
    line of the diff runs into it and the diff no longer parses; the standard
    marker goes after such a line instead."""
    return "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                   for line in difflib.unified_diff(
                       before.splitlines(keepends=True), after.splitlines(keepends=True),
                       fromfile=f"a/{path}", tofile=f"b/{path}"))


def _self_check_prefix(pr_id, finding_id):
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


def _upload_scratch_file(pr_id, finding_id, file_path, content):
    key = f"{_self_check_prefix(pr_id, finding_id)}{file_path}"
    s3.put_object(Bucket=ARTIFACTS_BUCKET, Key=key, Body=content.encode("utf-8"))
    return key


def _invoke_self_check(pr_id, finding_id):
    payload = {
        "pr_id": f"{pr_id}-self-check-{finding_id}",
        "s3_prefix": _self_check_prefix(pr_id, finding_id),
        "persist": False,
    }
    response = lambda_client.invoke(
        FunctionName=IAC_SCANNER_FUNCTION_NAME,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode("utf-8"),
    )
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        # Covers iac-scanner's ScannerError -- a tool that crashed or
        # timed out rather than one that scanned clean. Raising leaves the
        # finding's status as it was, so a re-run retries it, which is the right
        # outcome: nothing was learned about this fix either way.
        raise RuntimeError(f"iac-scanner self-check invocation failed: {result}")
    # scan_errors is absent from responses produced before the scanner reported
    # it; treated as "none known" rather than defaulting the check to failed.
    return result["findings"], result.get("scan_errors") or []


def _count_pairs(findings):
    """Occurrence counts by (source, rule_id), one per finding id.

    The scanner's raw list and the table disagree about how many findings a
    file has: _write_findings keeps one record per id, and an id hashes the
    location but not the resource, so a rule that fires several times at one
    line range -- Trivy's AWS-0038 once per missing EKS log type, five at the
    same cluster -- is five in a scan response and one in the table. A
    baseline read from the table compared against a rescan counted raw saw
    "four new findings" on every fix to terragoat's eks.tf (2026-09-18), and
    no fix to that file could pass. Counting both sides the way the table
    does is the comparison that means something; ids are the unit everywhere
    else in this project. Findings without an id (the tests' stubs) are
    counted as they come.
    """
    seen = set()
    counts = collections.Counter()
    for f in findings:
        finding_id = f.get("finding_id")
        if finding_id is not None:
            if finding_id in seen:
                continue
            seen.add(finding_id)
        counts[(f["source"], f["rule_id"])] += 1
    return counts


def _count_resource_triples(findings):
    """(source, rule_id, resource) occurrence counts, one per finding id, for
    every finding that names its resource.

    Counts by (source, rule_id) cannot say *which* instance of a rule a fix
    removed, only that there is one fewer. That was enough while the rule
    reaching zero was the question. It is not enough to tell that a rule is
    already settled for the resource this finding is about: terragoat's
    s3.tf (2026-09-21) holds five buckets, CKV2_AWS_6's fix for each added a
    fully configured public-access block, and that also satisfies Trivy's
    four block-public-access rules on that bucket -- but takes AWS-0086
    from 5 to 4, never to 0, so each of the thirteen findings a chained
    fix had already resolved was drafted anyway, the model returned the file
    unchanged, and `rescan < baseline` scored it as a fix that failed. The
    resource address is what tells those thirteen apart from the ones still
    firing on a bucket nothing has touched.

    Nor can it tell that a fix cleared the right instance, which is why
    _evaluate_self_check asks this too, and why these are counts: a
    resource can carry one rule more than once (two open ingress rules in
    one security group), and fixing one of them is progress on it.

    A finding without a resource (a secret, or a record from before the
    scanner carried the field) is not counted, and neither is one whose
    resource is a position (_is_position). The count by rule still covers
    both, in the supersede and in the self-check.
    """
    named = [f for f in findings if not _is_position(f)]
    return collections.Counter({
        triple: n for triple, n in _count_triples(named).items() if triple[2]
    })


def _keep_json_layout(original, corrected, file_path):
    """The draft re-indented like the original when the model returned a
    JSON file spread over many lines as one line. Trivy 0.74's CloudFormation
    parser panics on some one-line templates (slice bounds out of range in
    its S3 bucket policy adapter; cfn-json-syntax, fixeval-20261221-cases-1,
    all three drafts), and a one-line rewrite makes a diff nobody can review
    (tf-json-unencrypted-bucket, 2026-11-22). Same keys, order and values;
    only the layout changes. Anything else is returned as it came."""
    if (not file_path.lower().endswith(".json") or original.strip().count("\n") < 2
            or "\n" in corrected.strip()):
        return corrected
    try:
        data = json.loads(corrected)
    except ValueError:
        return corrected
    indent = re.search(r"\n([ \t]+)\S", original)
    laid_out = json.dumps(data, indent=indent.group(1) if indent else 2, ensure_ascii=False)
    return laid_out + ("\n" if original.endswith("\n") else "")


def _required_inputs(content, file_path):
    """Names of the parameters or variables the file declares with no
    default, for the languages that have them: Terraform and OpenTofu
    variables, CloudFormation and ARM parameters, Bicep params. Empty for
    anything else, or a file that does not parse."""
    name = file_path.lower()
    try:
        if name.endswith((".tf.json", ".tofu.json")):
            variables = json.loads(content).get("variable") or {}
            if isinstance(variables, list):
                variables = {k: v for item in variables for k, v in item.items()}
            return {k for k, v in variables.items() if "default" not in (v or {})}
        if name.endswith((".tf", ".tofu")):
            return _hcl_required_variables(content)
        if name.endswith(".bicep"):
            return {m.group(1) for m in re.finditer(r"(?m)^\s*param\s+(\w+)\s+([^\n=]*)$", content)
                    if not m.group(2).rstrip().endswith("?")}
        if name.endswith((".json", ".template")) and content.lstrip().startswith("{"):
            data = json.loads(content)
            if isinstance(data.get("parameters"), dict):
                return {k for k, v in data["parameters"].items() if "defaultValue" not in (v or {})}
            if isinstance(data.get("Parameters"), dict):
                return {k for k, v in data["Parameters"].items() if "Default" not in (v or {})}
            return set()
        if name.endswith((".yaml", ".yml", ".template")):
            return _cfn_yaml_required_parameters(content)
    except (ValueError, AttributeError):
        return set()
    return set()


def _hcl_required_variables(content):
    required = set()
    for m in re.finditer(r'(?m)^\s*variable\s+"([^"]+)"\s*\{', content):
        depth, i = 1, m.end()
        while i < len(content) and depth:
            depth += {"{": 1, "}": -1}.get(content[i], 0)
            i += 1
        body = content[m.end():i - 1]
        if not re.search(r"(?m)^\s*default\s*=", body):
            required.add(m.group(1))
    return required


def _cfn_yaml_required_parameters(content):
    """A CloudFormation template's parameters with no Default, read by
    indentation: the Lambda has no YAML parser, and CloudFormation's tags
    (!Ref) would need a custom one."""
    lines = content.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if re.match(r"Parameters\s*:\s*$", l))
    except StopIteration:
        return set()
    params, current, indent = {}, None, None
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            break
        depth = len(line) - len(line.lstrip())
        indent = depth if indent is None else indent
        key = re.match(r"\s*([\w-]+)\s*:(.*)$", line)
        if depth == indent and key:
            current = key.group(1)
            params[current] = "Default" in key.group(2)
        elif current and re.match(r"\s+Default\s*:", line):
            params[current] = True
    return {k for k, has_default in params.items() if not has_default}


def _is_position(finding):
    """Whether this finding's `resource` is "<file>:5-8": where Trivy found a
    resource it did not name. The scanner replaces these with the logical id
    (_name_cfn_resources), but records written before it did, and a template
    it could not read, still carry them. Must stay identical to iac-scanner's
    copy (corpus/test_corpus.py)."""
    resource = finding.get("resource") or ""
    prefix = f"{finding.get('file')}:"
    return resource.startswith(prefix) and bool(re.fullmatch(r"\d+(-\d+)?", resource[len(prefix):]))


def _evaluate_self_check(finding, rescan_findings, baseline_counts, baseline_triples=None):
    target_pair = (finding["source"], finding["rule_id"])
    rescan_counts = _count_pairs(rescan_findings)

    # Occurrence counts, not mere presence. A file can hold several instances
    # of one rule, and fixing the flagged instance leaves the others firing --
    # presence alone would report a real fix as uncleared. The inverse matters
    # more: a rule appearing fewer times than before means an instance
    # genuinely went away, which presence can't see at all.
    cleared = rescan_counts[target_pair] < baseline_counts[target_pair]

    # And fewer on the flagged resource, not merely somewhere in the file.
    # The count by rule cannot say which instance went away: with two open
    # security groups in one file and the finding on the first, a fix that
    # narrows the second takes the rule from 2 to 1 and passed. Both counts
    # have to fall, because the resource's alone would pass a fix that
    # renames the flagged resource and leaves it open -- the old address
    # stops firing, the new one fires in its place, and only the count by
    # rule sees that nothing went away.
    # Asked only when the baseline holds this finding on its resource. A
    # finding without one, or a baseline from a scanner that did not carry
    # the field, is judged by the count by rule alone, as it always was.
    target_triple = target_pair + (finding.get("resource"),)
    if baseline_triples and baseline_triples[target_triple]:
        rescan_triples = _count_resource_triples(rescan_findings)
        cleared = cleared and rescan_triples[target_triple] < baseline_triples[target_triple]

    # "New" covers a rule absent from the baseline *and* extra instances of one
    # already there -- a fix that doubles an existing problem isn't clean.
    new_pairs = {
        pair for pair, n in rescan_counts.items() if n > baseline_counts.get(pair, 0)
    }
    # And a rule now firing on a resource it did not fire on before, though
    # its count did not rise. A fix that adds a resource can move a rule onto
    # it: a logging fix adds a log bucket with no logging of its own, and the
    # logging rules leave the bucket that was fixed for the one it added
    # (cfn-names-1, 2026-12-20). The count stays put, so without this the
    # same edit passed for one scanner's logging rule and was held for
    # another's. Only for a rule whose every baseline instance names its
    # resource: one stored with a position, or with none, cannot be matched
    # to the rescan's, and would look moved when it was only named
    # (_count_resource_triples, _is_position).
    moved = set()
    if baseline_triples:
        named = collections.Counter()
        for (source, rule_id, _), n in baseline_triples.items():
            named[(source, rule_id)] += n
        moved = {
            triple for triple in _count_resource_triples(rescan_findings)
            if not baseline_triples[triple] and triple[:2] not in new_pairs
            and triple[:2] != target_pair
            and named[triple[:2]] == baseline_counts.get(triple[:2], 0)
        }
    no_new_findings = not new_pairs and not moved

    self_check_passed = cleared and no_new_findings
    self_check_new_findings = sorted(
        [f"{source}:{rule_id}" for source, rule_id in new_pairs]
        + [f"{source}:{rule_id} on {resource}" for source, rule_id, resource in moved])
    # cleared is returned separately from self_check_passed because a failed
    # self-check has two different meanings a reviewer needs told apart: the
    # fix missed the original finding entirely (cleared=False), or it cleared
    # the original but brought new findings with it (cleared=True) -- the
    # latter is often one edit away from passing, the former is not. Losing
    # this distinction and collapsing both into "self-check failed" is
    # actively misleading, not just less informative.
    return self_check_passed, self_check_new_findings, cleared


def _write_superseded(finding, superseded_by):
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
    table = dynamodb.Table(DYNAMODB_TABLE)
    table.update_item(
        Key={"pk": finding["pk"], "sk": finding["sk"]},
        UpdateExpression=(
            "SET #status = :status, superseded_by = :by, updated_at = :now"
        ),
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "superseded",
            ":by": superseded_by,
            ":now": datetime.now(timezone.utc).isoformat(),
        },
    )


def _write_not_drafted(finding, drafted, reason=None):
    """Record that the file's draft budget ran out before this finding.

    Like superseded, no proposed_fix is written and review-api refuses an
    approve or edit on it. Unlike superseded, nothing has been decided about
    it -- so the status is its own, not folded into `mapped` where it would
    read as "still waiting" and never surface as the count spec §8.1 asks
    for. The next run queries it back up with the mapped ones.
    """
    table = dynamodb.Table(DYNAMODB_TABLE)
    table.update_item(
        Key={"pk": finding["pk"], "sk": finding["sk"]},
        UpdateExpression=(
            "SET #status = :status, not_drafted_reason = :reason, updated_at = :now"
        ),
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":status": "not-drafted",
            ":reason": reason or f"file draft budget reached ({drafted} of {MAX_DRAFTS_PER_FILE})",
            ":now": datetime.now(timezone.utc).isoformat(),
        },
    )


def _log_usage(response, **context):
    """One Embedded Metric Format line per model call, so a run's token
    spend is a CloudWatch sum rather than an estimate. Same mechanism as
    iac-scanner's metrics (observability.tf): print(), not logger, because
    EMF needs the whole log event to be the JSON object. Priced at the
    model's rates these four numbers are the bill; cache_* are zero until
    prompt caching is turned on and then say whether it is working. The
    tests' stub responses carry no usage, hence the getattr.
    """
    usage = getattr(response, "usage", None)
    if usage is None:
        return
    metrics = {
        "InputTokens": getattr(usage, "input_tokens", 0) or 0,
        "OutputTokens": getattr(usage, "output_tokens", 0) or 0,
        "CacheReadInputTokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
        "CacheCreationInputTokens": getattr(usage, "cache_creation_input_tokens", 0) or 0,
    }
    dimensions = {"Environment": ENVIRONMENT, "Agent": AGENT_NAME}
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": METRIC_NAMESPACE,
                "Dimensions": [sorted(dimensions)],
                "Metrics": [{"Name": name, "Unit": "Count"} for name in metrics],
            }],
        },
        **dimensions, **metrics, "model": getattr(response, "model", MODEL), **context,
    }))


def _record_rationale(remediation, **context):
    """Count drafts that came back without a rationale, and return the draft.

    One Embedded Metric Format line per draft, RationaleEmpty 0 or 1, beside
    _log_usage's token counts: the mean is the rate, and the field order in
    REMEDIATION_OUTPUT_SCHEMA is the change it measures. A blank is not a
    reason to hold a fix -- the review gates are about what the edit risks,
    and GitHub is only ever shown the diff -- but it is recorded as one
    (_write_result), so a reviewer reads "none given" instead of nothing."""
    empty = not str(remediation.get("rationale") or "").strip()
    dimensions = {"Environment": ENVIRONMENT, "Agent": AGENT_NAME}
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": METRIC_NAMESPACE,
                "Dimensions": [sorted(dimensions)],
                "Metrics": [{"Name": "RationaleEmpty", "Unit": "Count"}],
            }],
        },
        **dimensions, "RationaleEmpty": int(empty), **context,
    }))
    if empty:
        logger.warning("draft came back without a rationale: %s", context)
    return remediation


def _diff_sha256(diff_text):
    """Hash of a fix's diff, recorded by every fix drafted on top of it.

    Hashing the diff rather than the resulting file content is deliberate: the
    alternative would make review-api reconstruct the base by applying the
    approved chain, i.e. implement diff application inside a Lambda. Because
    applies_after carries the cumulative chain rather than just the immediate
    predecessor, matching every recorded hash is enough to prove the composed
    base is bit-identical -- each fix's output is fixed by its own base and
    diff, and the first base is the scan snapshot, which is written once per
    run into a versioned bucket. See docs/fix-chain-review-spec.md §3.
    """
    return hashlib.sha256(diff_text.encode("utf-8")).hexdigest()


def _content_sha256(content):
    """Hash of a snapshot file's text. Must stay identical to
    github-gateway's helper of the same name, which hashes the file at the
    PR head to compare with it."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _write_result(
    finding, diff_text, rationale, self_check_passed, self_check_new_findings, cleared,
    suppression_attempt=None, dropped_resources=None, assumptions=None, scan_errors=None,
    applies_after=None, questions=None, base_sha256=None, file=None, required_elsewhere=None,
    required_inputs=None,
):
    table = dynamodb.Table(DYNAMODB_TABLE)
    # The file the fix edits, when it is not the finding's own: a CDK
    # finding is on a synthesized template, and its fix is to the app's
    # source. Readers of a fix take its file from here first.
    edited = {"file": file} if file else {}
    table.update_item(
        Key={"pk": finding["pk"], "sk": finding["sk"]},
        UpdateExpression="SET proposed_fix = :pf, #status = :status, updated_at = :now",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":pf": {
                "diff": diff_text,
                "rationale": rationale,
                # Said, rather than left for a reader to notice the absence:
                # the model returned no explanation (_record_rationale).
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
            ":status": "fix-proposed" if self_check_passed else "needs-human-only",
            ":now": datetime.now(timezone.utc).isoformat(),
        },
    )


# ======================================================================
# CDK (docs/sandbox-spec.md §9 step 3)
# ======================================================================
#
# A finding on a synthesized CDK template is fixed in the app's source: the
# file holding its resource's creation line. Three things differ from the
# path above, each measured or decided in the spec:
#
#   - The unit is a resource, not a finding. One edit to a bucket's
#     constructor cleared all 16 of its findings, so one draft covers all
#     of a resource's mapped findings. The fix is held on the first finding
#     it cleared; the others it cleared are superseded by it.
#   - The self-check is a re-synth, which the sandbox runs and this
#     function never waits on (spec §7). A draft is uploaded and the
#     handler returns a `sandbox` request; the state machine runs it and
#     calls back with `sandbox_result`, and the handler resumes: scan the
#     new templates, compare by (source, rule, construct path).
#   - New findings get one redraft. A CDK fix routinely creates a helper
#     resource -- a key, a log group -- and that resource's findings are
#     handed back to the model once. Whatever is still new after that holds
#     the fix, as everywhere else.
#   - The chain is built only of fixes that passed outright. A held fix is
#     drafted on it but never under the next one (_cdk_judge).
#
# The continuation carries what has to survive a yield: which resources this
# run has finished (`done`), the chain the next draft builds on, and the
# draft awaiting its re-synth (`pending`). What is too big for the state --
# the draft's rationale, assumptions and diff -- is in S3 beside the fix.

CDK_SOURCE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs")
# Per re-synth: the sandbox's per-phase limit (terraform step_functions.tf
# uses the same for detection).
CDK_RESYNTH_TIMEOUT_SECONDS = 600
CDK_MAX_ATTEMPTS = 2
# The resource as CDK synthesized it, shown to the model. A bucket is a few
# hundred characters; a Lambda's inline policy can be long.
CDK_EXCERPT_CHARS = 8000
CDK_COUNTERS = ("fix_proposed_count", "needs_human_only_count", "superseded_count",
                "not_drafted_count", "error_count")


def _is_cdk_source(file_path):
    return bool(file_path) and file_path.endswith(CDK_SOURCE_SUFFIXES)


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _remediate_cdk_file(event, context):
    pr_id, source = event["pr_id"], event["file"]
    counts = {k: event.get(k, 0) for k in CDK_COUNTERS}
    carry = {"synth": event.get("synth") or [], "cdk_runs": event.get("cdk_runs") or []}
    state = dict(event.get("cdk") or {})
    done = set(state.get("done") or [])

    def finish(remaining=0, sandbox=None):
        out = {"pr_id": pr_id, "file": source, **counts, "remaining": remaining, **carry,
               "cdk": {**state, "done": sorted(done)}}
        if sandbox:
            out["sandbox"] = sandbox
        return out

    on_source = _cdk_findings_on(pr_id, source)
    if not on_source:
        return finish()
    app = on_source[0]["origin"].get("app")
    run = _cdk_run_for(carry, app)
    if not event.get("cdk"):
        # This run's first look at the file. A fix drafted on an older
        # version of it can neither land nor be built on: reopened, to be
        # redrafted with the rest (as the path above does).
        _reopen_stale_fixes(pr_id, source, on_source)
    open_now = [f for f in on_source if _awaits_fix(f) and not f.get("no_longer_detected")]
    if run is None:
        # Nothing to re-synthesize on: the app did not synthesize in this
        # run (the sandbox was off, or the app failed). Retried next run.
        for f in open_now:
            _write_not_drafted(f, 0, reason="its CDK app did not synthesize in this run")
        counts["not_drafted_count"] += len(open_now)
        return finish()

    if not state.get("chain"):
        content = _s3_text(f"scans/{pr_id}/{source}")
        state["chain"] = {"content_key": f"scans/{pr_id}/{source}", "base_sha256": _content_sha256(content),
                          "applies_after": [], "templates_prefix": f"scans/{pr_id}/",
                          "templates": list(run["templates"]), "baseline_key": None}
    state.setdefault("drafts", 0)

    if event.get("sandbox_result") is not None and state.get("pending"):
        step = _cdk_judge(pr_id, source, run, state, on_source, event["sandbox_result"], counts)
        if step.get("sandbox"):
            return finish(remaining=1, sandbox=step["sandbox"])
        done.add(state["pending"]["path"])
        state["pending"] = None

    groups = _cdk_groups(open_now, done)
    for index, (path, group) in enumerate(groups):
        if _time_left_ms(context) < FINDING_TIME_RESERVE_MS:
            return finish(remaining=sum(len(g) for _, g in groups[index:]))
        done.add(path)
        if not path:
            # About the template as a whole -- KICS's Access Analyzer check --
            # so there is no construct to edit.
            for f in group:
                _write_not_drafted(f, 0, reason="it is about the stack as a whole, not one resource to fix")
            counts["not_drafted_count"] += len(group)
            continue
        if state["drafts"] >= MAX_DRAFTS_PER_FILE:
            for f in group:
                _write_not_drafted(f, state["drafts"])
            counts["not_drafted_count"] += len(group)
            continue
        try:
            step = _cdk_draft(pr_id, source, run, state, path, group, attempt=1)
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


def _cdk_findings_on(pr_id, source):
    """Every CDK finding whose resource was made in `source`, any status."""
    table = dynamodb.Table(DYNAMODB_TABLE)
    items = _query_all(
        table,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :sk_prefix)",
        ExpressionAttributeValues={":pk": f"PR#{pr_id}", ":sk_prefix": "FINDING#"},
    )
    return [f for f in items if f.get("target_type") == "cdk"
            and isinstance(f.get("origin"), dict) and f["origin"].get("file") == source]


def _cdk_run_for(carry, app):
    """This run's synth of `app`: the run whose fetch to reuse, the project
    it ran, and the templates it wrote. None if it did not synthesize."""
    synth = next((s for s in carry["synth"] if s.get("app_dir") == app and s.get("status") == "ok"), None)
    project = next((r for r in carry["cdk_runs"] if r.get("app_dir") == app), None)
    if not synth or not project or not synth.get("run_id"):
        return None
    return {"app_dir": app, "run_id": synth["run_id"], "project_key": project["project_key"],
            "templates": synth.get("templates") or []}


def _cdk_groups(findings, done):
    """[(construct path, findings)], in the order their resources appear in
    the file, each group's findings most severe first. A finding with no
    construct path is grouped under "" and never drafted."""
    groups = collections.defaultdict(list)
    for f in findings:
        path = f["origin"].get("construct_path") or ""
        if path not in done:
            groups[path].append(f)
    for group in groups.values():
        group.sort(key=lambda f: (_severity_rank(f), f.get("source", ""), f.get("rule_id", ""), f["finding_id"]))
    return sorted(groups.items(), key=lambda kv: (_int(kv[1][0]["origin"].get("line")) or 0, kv[0]))


def _s3_text(key):
    return s3.get_object(Bucket=ARTIFACTS_BUCKET, Key=key)["Body"].read().decode("utf-8")


def _s3_json(key):
    return json.loads(_s3_text(key))


def _sources_key(template_key):
    return template_key[: -len(".json")] + ".sources"


def _cdk_excerpt(state, finding):
    """The resource as CDK synthesized it, from the chain's current templates."""
    chain, origin = state["chain"], finding["origin"]
    try:
        template = _s3_json(chain["templates_prefix"] + finding["file"])
        resource = template.get("Resources", {}).get(origin.get("logical_id"))
    except (ClientError, ValueError):
        resource = None
    if resource is None:
        return "(not available)"
    text = json.dumps(resource, indent=1)
    return text if len(text) <= CDK_EXCERPT_CHARS else text[:CDK_EXCERPT_CHARS] + "\n... (truncated)"


def _cdk_draft(pr_id, source, run, state, path, group, attempt, introduced=None, previous=None):
    """Draft (or redraft) one resource's fix, refuse it if it silences the
    scanner, and otherwise upload it and return the re-synth to run."""
    chain, lead0 = state["chain"], group[0]
    base = _s3_text(chain["content_key"])
    shown = previous if previous is not None else base
    excerpt = _cdk_excerpt(state, lead0)

    remediation = _call_cdk_remediation(group, source, shown, excerpt, introduced=introduced)
    state["drafts"] += 1
    questions = remediation.get("questions") or []
    answers = []
    if questions and CONTEXT_AGENT_FUNCTION_NAME:
        answers = _ask_context_agent(pr_id, questions)
        remediation = _call_cdk_remediation(group, source, shown, excerpt, answers=answers, introduced=introduced)
        state["drafts"] += 1
        answers += [_not_looked_up(q, "Asked after the lookup; there is no second one.")
                    for q in remediation.get("questions") or []]
    elif questions:
        answers = [_not_looked_up(q, "No context-agent is deployed to answer it.") for q in questions]
    corrected = remediation["corrected_file_content"]
    diff_text = _compute_diff(base, corrected, source)

    suppressions = _find_added_suppressions(diff_text)
    if suppressions:
        logger.warning("CDK fix for %s tried to suppress the scanner: %s", path, suppressions)
        _write_result(lead0, diff_text, remediation["rationale"], self_check_passed=False,
                      self_check_new_findings=[], cleared=False, suppression_attempt=suppressions,
                      applies_after=chain["applies_after"], questions=answers,
                      base_sha256=chain["base_sha256"], file=source)
        for f in group[1:]:
            _write_not_drafted(f, state["drafts"], reason=f"the fix drafted for its resource ({lead0['finding_id']}) "
                                                          "tried to suppress the scanner")
        return {"refused": True}

    s3.put_object(Bucket=ARTIFACTS_BUCKET, Key=f"{_self_check_prefix(pr_id, lead0['finding_id'])}{source}",
                  Body=corrected.encode("utf-8"))
    s3.put_object(
        Bucket=ARTIFACTS_BUCKET, Key=f"{_self_check_prefix(pr_id, lead0['finding_id'])}pending.json",
        Body=json.dumps({"diff": diff_text, "rationale": remediation["rationale"],
                         "assumptions": list(remediation.get("assumptions") or []),
                         "required_elsewhere": list(remediation.get("required_elsewhere") or []),
                         "questions": answers}).encode("utf-8"),
    )
    return {
        "pending": {"path": path, "ids": [f["finding_id"] for f in group], "attempt": attempt},
        "sandbox": {
            "kind": "cdk-resynth", "phases": ["execute"], "timeout_seconds": CDK_RESYNTH_TIMEOUT_SECONDS,
            "pr_id": pr_id, "app_dir": run["app_dir"], "project_key": run["project_key"],
            "deps_run_id": run["run_id"], "finding_id": lead0["finding_id"], "patch_path": source,
            "attempt": attempt,
        },
    }


def _count_triples(findings):
    """(source, rule_id, resource) occurrence counts, one per finding id --
    _count_pairs's rule, with the resource: a CDK finding's resource is its
    construct path, which survives a re-synth where template lines do not."""
    seen, counts = set(), collections.Counter()
    for f in findings:
        if f.get("finding_id") is not None:
            if f["finding_id"] in seen:
                continue
            seen.add(f["finding_id"])
        counts[(f["source"], f["rule_id"], f.get("resource") or "")] += 1
    return counts


def _construct_paths(prefix, templates):
    """Every resource's construct path in a set of synthesized templates,
    from the source maps beside them."""
    paths = set()
    for template in templates:
        try:
            source_map = _s3_json(_sources_key(prefix + template))
        except (ClientError, ValueError):
            continue
        paths |= {r.get("path") for r in (source_map.get("resources") or {}).values()
                  if isinstance(r, dict) and r.get("path")}
    return paths


def _cdk_baseline(pr_id, state, run, app):
    """The chain's current finding counts and construct paths: the app's
    scanned templates at the root, or the last verified fix's rescan."""
    chain = state["chain"]
    if chain.get("baseline_key"):
        saved = _s3_json(chain["baseline_key"])
        return (collections.Counter({tuple(t[:3]): t[3] for t in saved["triples"]}), set(saved["paths"]))
    table = dynamodb.Table(DYNAMODB_TABLE)
    items = _query_all(
        table,
        KeyConditionExpression="pk = :pk AND begins_with(sk, :sk_prefix)",
        ExpressionAttributeValues={":pk": f"PR#{pr_id}", ":sk_prefix": "FINDING#"},
    )
    on_app = [f for f in items if f.get("target_type") == "cdk" and not f.get("no_longer_detected")
              and (f.get("origin") or {}).get("app") == app]
    return _count_triples(on_app), _construct_paths(chain["templates_prefix"], chain["templates"])


def _cdk_judge(pr_id, source, run, state, on_source, result, counts):
    """The re-synth came back: scan it, and decide every finding of the
    pending resource -- or redraft once if the fix brought new findings."""
    pending, chain = state["pending"], state["chain"]
    by_id = {f["finding_id"]: f for f in on_source}
    group = [by_id[i] for i in pending["ids"] if i in by_id]
    lead0 = group[0]
    draft = _s3_json(f"{_self_check_prefix(pr_id, lead0['finding_id'])}pending.json")
    output_prefix = f"{_self_check_prefix(pr_id, lead0['finding_id'])}synth-{pending['attempt']}/"

    def unverified(why):
        _write_result(lead0, draft["diff"], draft["rationale"], self_check_passed=False,
                      self_check_new_findings=[], cleared=False, assumptions=draft["assumptions"],
                      required_elsewhere=draft.get("required_elsewhere"), scan_errors=[why], applies_after=chain["applies_after"], questions=draft["questions"],
                      base_sha256=chain["base_sha256"], file=source)
        for f in group[1:]:
            _write_not_drafted(f, state["drafts"], reason=f"the fix drafted for its resource "
                                                          f"({lead0['finding_id']}) could not be verified")
        counts["needs_human_only_count"] += 1
        counts["not_drafted_count"] += len(group) - 1
        return {}

    if not isinstance(result, dict) or result.get("status") != "ok":
        reason = (result or {}).get("reason") if isinstance(result, dict) else None
        status = (result or {}).get("status") if isinstance(result, dict) else "error"
        return unverified(f"the fixed app did not synthesize ({status}): {reason or 'no reason given'}")
    payload = {"pr_id": f"{pr_id}-self-check-{lead0['finding_id']}", "s3_prefix": output_prefix,
               "persist": False}
    response = lambda_client.invoke(FunctionName=IAC_SCANNER_FUNCTION_NAME, InvocationType="RequestResponse",
                                    Payload=json.dumps(payload).encode("utf-8"))
    scanned = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        raise RuntimeError(f"iac-scanner self-check invocation failed: {scanned}")
    if scanned.get("scan_errors"):
        return unverified(f"the rebuilt templates did not parse: {scanned['scan_errors']}")
    rescan = scanned["findings"]

    baseline, baseline_paths = _cdk_baseline(pr_id, state, run, run["app_dir"])
    rescan_counts = _count_triples(rescan)
    rescan_paths = _construct_paths(output_prefix, result.get("templates") or [])

    def triple(f):
        return (f["source"], f["rule_id"], f.get("resource") or "")

    cleared = {f["finding_id"]: rescan_counts[triple(f)] < baseline[triple(f)] for f in group}
    new = sorted(t for t, n in rescan_counts.items() if n > baseline.get(t, 0))

    if new and any(cleared.values()) and pending["attempt"] < CDK_MAX_ATTEMPTS \
            and state["drafts"] < MAX_DRAFTS_PER_FILE:
        # One redraft, on top of this draft, told what it brought with it.
        titles = {triple(f): f.get("title") or "" for f in rescan}
        introduced = [f"{s} {r} on {res}" + (f": {titles.get((s, r, res))}" if titles.get((s, r, res)) else "")
                      for s, r, res in new]
        previous = _s3_text(f"{_self_check_prefix(pr_id, lead0['finding_id'])}{source}")
        logger.info("CDK fix for %s brought %d new finding(s); redrafting once", pending["path"], len(new))
        step = _cdk_draft(pr_id, source, run, state, pending["path"], group, attempt=pending["attempt"] + 1,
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
        s3.copy_object(Bucket=ARTIFACTS_BUCKET,
                       Key=f"{_self_check_prefix(pr_id, lead['finding_id'])}{source}",
                       CopySource={"Bucket": ARTIFACTS_BUCKET,
                                   "Key": f"{_self_check_prefix(pr_id, lead0['finding_id'])}{source}"})
    verified = cleared[lead["finding_id"]] and not new
    dropped = sorted(baseline_paths - rescan_paths)
    unanswered = [a["question"] for a in draft["questions"] if a.get("answer") == "unknown"]
    # .get: a draft pending when this field arrived was saved without it.
    required_elsewhere = draft.get("required_elsewhere") or []
    passed = verified and not (dropped or draft["assumptions"] or unanswered or required_elsewhere)
    _write_result(lead, draft["diff"], draft["rationale"], passed,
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
            _write_superseded(f, lead["finding_id"])
            counts["superseded_count"] += 1
        else:
            why = ("the fix for its resource did not clear it" if verified
                   else f"the fix drafted for its resource ({lead['finding_id']}) did not pass its self-check")
            _write_not_drafted(f, state["drafts"], reason=why)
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
        baseline_key = f"{_self_check_prefix(pr_id, lead['finding_id'])}baseline.json"
        s3.put_object(Bucket=ARTIFACTS_BUCKET, Key=baseline_key, Body=json.dumps({
            "triples": [[*t, n] for t, n in rescan_counts.items()], "paths": sorted(rescan_paths),
        }).encode("utf-8"))
        state["chain"] = {
            "content_key": f"{_self_check_prefix(pr_id, lead['finding_id'])}{source}",
            "base_sha256": chain["base_sha256"],
            "applies_after": chain["applies_after"] + [{"finding_id": lead["finding_id"],
                                                        "diff_sha256": _diff_sha256(draft["diff"])}],
            "templates_prefix": output_prefix, "templates": result.get("templates") or [],
            "baseline_key": baseline_key,
        }
    return {}


def _call_cdk_remediation(group, source, content, excerpt, answers=None, introduced=None):
    lead = group[0]
    origin = lead["origin"]
    lines = [f"CDK resource to fix: {origin.get('construct_path')}",
             f"  CloudFormation type: {origin.get('type')}",
             f"  created at: {source}:{_int(origin.get('line'))}"]
    for a in origin.get("assignments") or []:
        lines.append(f"  its {a.get('property')} is set at: {a.get('file')}:{_int(a.get('line'))}")
    lines.append("")
    lines.append("Scanner findings on this resource, all to be fixed by one edit:")
    for f in group:
        lines.append(f"- {f['source']} {f['rule_id']} ({f.get('severity', 'UNKNOWN')})")
        lines.append(_describe_rule({k: v for k, v in f.items() if k != "resource"}).rstrip("\n"))
    prompt = "\n".join(lines) + (
        f"\n\nThe resource as CDK synthesized it (CloudFormation JSON):\n{excerpt}\n\n"
        f"Current contents of {source}:\n{content}\n\n"
        f"This is an AWS CDK app. Fix these findings by changing how {source} builds the "
        "resource -- the construct's props, or calls on it -- using aws-cdk-lib's API as a CDK "
        "author would (a Bucket's encryption, blockPublicAccess, enforceSSL and versioned props, "
        "say). Return the complete corrected file, not a diff or a snippet, and a short "
        "rationale. Edit only this file. If a fix needs another file -- a prop passed down from "
        "a stack, a shared construct -- say so in the rationale and return the file unchanged; a "
        "human will decide.\n\n"
        "Fix every finding listed and nothing else: do not restructure unrelated code or touch "
        "other resources. If the fix means adding a resource -- a KMS key, a log group, a logging "
        "bucket -- configure it completely: scanners check every resource, so a helper left on "
        "defaults raises findings of its own (a flow log's log group not encrypted with a "
        "customer key, a key without rotation).\n\n"
        "Fix the underlying configuration. Never silence the scanner: no cdk-nag "
        "NagSuppressions, no checkov or cfn_nag skip metadata (addMetadata), no suppression "
        "comments of any kind. If a finding is intentional and correct as written, or cannot "
        "be fixed in this file, say so in the rationale. Suppressing a finding is not a fix "
        "and will be rejected.\n\n"
        "Prefer constraining a resource over removing it. Removing a construct always satisfies "
        "the scanner, but may remove something the running system depends on; only remove one "
        "when it is genuinely unnecessary, and say so.\n\n"
        "You are shown ONE file. You cannot see the rest of the repository, the running "
        "infrastructure, or how any of this is used. In `assumptions`, list ONLY claims you "
        "could not verify from this file AND whose falsity would break the running system or "
        "leave a finding unfixed. An empty list is the correct and expected answer for a "
        "self-contained fix.\n\n"
        + REQUIRED_ELSEWHERE_PROMPT
    )
    if introduced:
        prompt += (
            "\n\nThe file above is your previous draft. It was synthesized and scanned: it cleared "
            "findings, but brought these new ones, on resources it created or changed:\n"
            + "\n".join(f"- {line}" for line in introduced)
            + "\n\nRevise the draft so these are fixed too, without undoing what it fixed. Return "
            "the complete file."
        )
    if answers is not None:
        prompt += (
            "\n\nYou asked about the rest of the repository and it was read for you:\n\n"
            f"{_format_answers(answers)}\n\n"
            "Draft the fix knowing this. A `yes` or `no` answer is established and must not "
            "appear in `assumptions`. Return an empty `questions` list: there is no second lookup."
        )
    elif CONTEXT_AGENT_FUNCTION_NAME:
        prompt += (
            "\n\nIf another file in this repository would settle an assumption -- the stack that "
            "creates this construct, a config file -- put it in `questions` instead, one specific "
            "yes-or-no question each. They will be answered and you will draft again."
        )
    else:
        prompt += "\n\nReturn an empty `questions` list."

    response = _get_anthropic_client().messages.create(
        model=MODEL,
        max_tokens=16000,
        output_config={
            "effort": "medium",
            "format": {"type": "json_schema", "schema": REMEDIATION_OUTPUT_SCHEMA},
        },
        messages=[{"role": "user", "content": prompt}],
    )
    # Three calls, told apart in the metrics: a first draft, the draft again
    # with context-agent's answers, and the redraft after a re-synth found
    # new findings.
    call = "cdk-redraft" if introduced else "cdk-answers" if answers is not None else "cdk-draft"
    _log_usage(response, finding_id=lead["finding_id"], call=call)
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise RuntimeError(f"remediation-agent got no text block for CDK resource {origin.get('construct_path')}")
    return _record_rationale(json.loads(text), finding_id=lead["finding_id"], call=call)
