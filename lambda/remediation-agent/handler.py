"""remediation-agent Lambda (spec §4.1, §4.4 step 5; docs/remediation-agent-spec.md).

For each finding under a PR that awaits a fix -- mapped, left undrafted by an
earlier run's budget, or raw on a rule not triaged hygiene or not-fixable
(docs/completion.md phase 2 step 5, C11; see the core's mapping.awaits_fix)
-- drafts a corrected version of the offending file via the Anthropic API,
computes a unified diff against the original in code, then proves the fix
works by re-invoking iac-scanner (persist=false) against the patched content
and comparing (source, rule_id) pairs before/after. self_check_passed is
always computed, never asserted by the LLM -- that's the project's core
integrity guarantee.

The loop that does this is the core's (cascadesec_core.remediation, and
cdk for a CDK app), the same in every runtime. This file gives it AWS's
stores, scanner, model client, context-agent and clock.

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

import json
import logging
import os
import time

import anthropic
import boto3

from cascadesec_aws.blobs import S3BlobStore
from cascadesec_aws.records import DynamoDBRecordStore
from cascadesec_core import drafting
from cascadesec_core.fixes import Runtime
from cascadesec_core.remediation import remediate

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

s3 = boto3.client("s3")
dynamodb = boto3.resource("dynamodb")
secretsmanager = boto3.client("secretsmanager")
lambda_client = boto3.client("lambda")

# Cold-start cache -- the API key doesn't change within a warm execution
# environment, so fetch it at most once per container (same pattern as
# mapping-agent).
_anthropic_client = None


def handler(event, context):
    return remediate(_runtime(context), event)


def _runtime(context):
    """What the core's remediation works with, on AWS (cascadesec_core.fixes
    says what each is)."""
    return Runtime(
        records=DynamoDBRecordStore(dynamodb.Table(DYNAMODB_TABLE)),
        blobs=S3BlobStore(s3, ARTIFACTS_BUCKET),
        draft=_draft,
        scan=_scan,
        ask=_ask_context_agent if CONTEXT_AGENT_FUNCTION_NAME else None,
        max_drafts_per_file=MAX_DRAFTS_PER_FILE,
        time_left_ms=lambda: _time_left_ms(context),
        reserve_ms=FINDING_TIME_RESERVE_MS,
    )


def _time_left_ms(context):
    """Milliseconds before Lambda kills this invocation. Unbounded outside
    Lambda (the tests pass no context), where nothing is going to kill it."""
    if context is None:
        return float("inf")
    return context.get_remaining_time_in_millis()


def _get_anthropic_client():
    global _anthropic_client
    if _anthropic_client is None:
        secret = secretsmanager.get_secret_value(SecretId=ANTHROPIC_SECRET_ARN)
        _anthropic_client = anthropic.Anthropic(api_key=secret["SecretString"])
    return _anthropic_client


def _draft(prompt, finding_id, call):
    """One model call, counted: its tokens, and whether the draft explained
    itself. `call` tells a first draft from a redraft in the metrics."""
    response = _get_anthropic_client().messages.create(model=MODEL, **drafting.request(prompt))
    _log_usage(response, finding_id=finding_id, call=call)
    return _record_rationale(drafting.parse(response, finding_id), finding_id=finding_id, call=call)


def _scan(label, prefix):
    """iac-scanner on the files under a prefix, persisting nothing."""
    result = _invoke(IAC_SCANNER_FUNCTION_NAME, {"pr_id": label, "s3_prefix": prefix, "persist": False},
                     "iac-scanner self-check")
    # scan_errors is absent from responses produced before the scanner reported
    # it; treated as "none known" rather than defaulting the check to failed.
    return result["findings"], result.get("scan_errors") or []


def _ask_context_agent(pr_id, questions):
    """context-agent's answers, in question order."""
    return _invoke(CONTEXT_AGENT_FUNCTION_NAME,
                   {"pr_id": pr_id, "s3_prefix": f"scans/{pr_id}/", "questions": questions},
                   "context-agent")["answers"]


def _invoke(function_name, payload, what):
    """Another Lambda's answer. A failed invocation is raised, iac-scanner's
    ScannerError among them -- a tool that crashed or timed out rather than
    one that scanned clean. The finding then keeps its status for a retry,
    which beats deciding anything on an answer that was never given."""
    response = lambda_client.invoke(
        FunctionName=function_name,
        InvocationType="RequestResponse",
        Payload=json.dumps(payload).encode("utf-8"),
    )
    result = json.loads(response["Payload"].read())
    if "FunctionError" in response:
        raise RuntimeError(f"{what} invocation failed: {result}")
    return result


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
    drafting.OUTPUT_SCHEMA is the change it measures. A blank is not a
    reason to hold a fix -- the review gates are about what the edit risks,
    and GitHub is only ever shown the diff -- but it is recorded as one
    (fixes.write_result), so a reviewer reads "none given" instead of nothing."""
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
