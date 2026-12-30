"""How a file's fixes follow one another: the order findings are drafted in,
the diff and hashes that tie each fix to the ones under it, and when a fix
no longer fits the file.

Moved from remediation-agent, unchanged (portable-runtime-spec §12 phase 3).
"""

import collections
import difflib
import hashlib
import json
import re

# Which findings the budget goes to first (severity_rank).
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def group_by_file(findings):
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
        yield file_path, sorted(groups[file_path], key=remediation_order)


def severity_rank(finding):
    """0 for CRITICAL to 3 for LOW; anything else, INFO, UNKNOWN or absent,
    after them."""
    return SEVERITY_RANK.get(str(finding.get("severity") or "").upper(), len(SEVERITY_RANK))


def remediation_order(finding):
    line_range = finding.get("line_range") or []
    start = line_range[0] if line_range else None
    # Both halves of line_range can be null (a rule that names a file rather
    # than a line), and DynamoDB hands the numbers back as Decimal.
    return (
        severity_rank(finding),
        int(start) if start is not None else 0,
        finding.get("source", ""),
        finding.get("rule_id", ""),
        finding["finding_id"],
    )


def stale_reason(finding, snapshot_sha256):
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


def flagged_lines(original_content, finding, context=2):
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


def keep_json_layout(original, corrected, file_path):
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


def unified_diff(before, after, path):
    """A unified diff from a/path to b/path that patch and git apply accept.
    difflib leaves a last line that has no newline unterminated, so the next
    line of the diff runs into it and the diff no longer parses; the standard
    marker goes after such a line instead."""
    return "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                   for line in difflib.unified_diff(
                       before.splitlines(keepends=True), after.splitlines(keepends=True),
                       fromfile=f"a/{path}", tofile=f"b/{path}"))


def diff_sha256(diff_text):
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


def content_sha256(content):
    """Hash of a snapshot file's text. Must stay identical to
    github-gateway's helper of the same name, which hashes the file at the
    PR head to compare with it."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
