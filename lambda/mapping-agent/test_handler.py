"""Tests for mapping-agent's handler.

No AWS calls: S3 and DynamoDB are mocked, and the corpus is built inline
rather than read from corpus/ -- CI runs each suite from its own directory,
and a test that reached across the repo would pass or fail on edits to a
file it does not own.

What is worth pinning here is narrower than what the handler does. A
control_id is never invented (spec §8.1): a finding's controls are exactly
the candidates rule_mappings.json offers its (source, rule_id), each cited
by the reviewed excerpt its framework file holds (docs/completion.md phase 2
step 5, C10). That, and the decision to leave a finding with no candidate
raw and say why, are the tests that matter. The rest is plumbing, and is
covered where it has bitten before -- pagination, yielding to the state
machine, and the per-container caches that made a corpus change invisible
until the Lambda was recycled.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import handler


FRAMEWORK_FILE = {
    "framework": "CIS-AWS-1.4",
    "framework_name": "CIS Amazon Web Services Foundations Benchmark v1.4.0",
    "source": "https://www.cisecurity.org/benchmark/amazon_web_services",
    "controls": [
        {"control_id": "5.2", "title": "No ingress from 0.0.0.0/0 to remote server administration ports",
         "text": "Security groups should not allow unrestricted ingress to port 22 or 3389.",
         "excerpt": "should not allow unrestricted ingress to port 22 or 3389"},
        {"control_id": "2.1.1", "title": "S3 buckets employ encryption at rest",
         "text": "Server-side encryption should be enabled on every bucket.",
         "excerpt": "Server-side encryption should be enabled on every bucket"},
        # Offered to no rule, so test_corpus.py would not ask it for one.
        {"control_id": "1.1", "title": "Maintain current contact details",
         "text": "Ensure contact email and telephone details are current."},
    ],
}

OWASP_FILE = {
    "framework": "OWASP-CloudNative",
    "controls": [
        {"control_id": "CNAS-6", "title": "Network access controls default to deny",
         "text": "Network access controls should default to deny.",
         "excerpt": "Network access controls should default to deny"},
    ],
}

MAPPINGS = {"checkov:CKV_AWS_24": [{"framework": "CIS-AWS-1.4", "control_id": "5.2"}]}


@pytest.fixture(autouse=True)
def reset_module_caches():
    """The corpus caches are module-level and live for a container's
    lifetime, so without this a mapping loaded by one test would still be
    there for the next -- and a test could pass because of what another
    test fetched."""
    handler._rule_mappings = None
    handler._unmapped_rules = None
    handler._framework_cache = {}
    yield
    handler._rule_mappings = None
    handler._unmapped_rules = None
    handler._framework_cache = {}


def _finding(finding_id="f1", rule_id="CKV_AWS_24", source="checkov", file="main.tf"):
    return {
        "pk": "PR#pr-1", "sk": f"FINDING#{finding_id}", "finding_id": finding_id,
        "source": source, "rule_id": rule_id, "file": file,
        "severity": "HIGH", "status": "raw",
        "target_type": "terraform", "finding_class": "misconfiguration",
    }


def _body(payload):
    """S3's get_object shape."""
    return {"Body": SimpleNamespace(read=lambda: json.dumps(payload).encode())}


def _s3_corpus(mock_s3, mappings, unmapped=None):
    """Serve rule_mappings.json and the framework files by key."""
    files = {
        "corpus/rule_mappings.json": {"mappings": mappings, "unmapped": unmapped or {}},
        "corpus/frameworks/cis-aws-1.4.json": FRAMEWORK_FILE,
        "corpus/frameworks/owasp-cloud-native.json": OWASP_FILE,
    }
    mock_s3.get_object.side_effect = lambda Bucket, Key: _body(files[Key])


def _run(mock_dynamodb, mock_s3, findings, mappings, event=None, context=None, unmapped=None,
         table=None):
    """Drive handler() over `findings` with a canned corpus."""
    table = table or MagicMock()
    table.query.return_value = {"Items": findings}
    mock_dynamodb.Table.return_value = table
    _s3_corpus(mock_s3, mappings, unmapped)
    result = handler.handler(event or {"pr_id": "pr-1"}, context)
    return result, table


def _written(table):
    """The sk of every finding written, in order."""
    return [c.kwargs["Key"]["sk"] for c in table.update_item.call_args_list]


# ---------- candidate scoping by target_type ----------

SECRET_REFS = [
    {"framework": "OWASP-CloudNative", "control_id": "CNAS-5"},
    {"framework": "CIS-Kubernetes-2.0", "control_id": "5.4.2", "target_type": "kubernetes"},
]


def test_a_scoped_candidate_is_offered_to_its_own_target_type():
    """CKV_SECRET_6 fires on a .tf file and on a manifest. The Kubernetes
    control belongs to the manifest finding."""
    finding = {"source": "checkov", "rule_id": "CKV_SECRET_6", "target_type": "kubernetes"}

    refs = handler._candidates_for({"checkov:CKV_SECRET_6": SECRET_REFS}, finding)

    assert [r["control_id"] for r in refs] == ["CNAS-5", "5.4.2"]


def test_a_scoped_candidate_is_withheld_from_another_target_type():
    """The reason the field exists. Before it, adding 5.4.2 to this rule
    would have offered a Kubernetes control as a candidate for a Terraform
    finding -- force-mapping by a different route."""
    finding = {"source": "checkov", "rule_id": "CKV_SECRET_6", "target_type": "terraform"}

    refs = handler._candidates_for({"checkov:CKV_SECRET_6": SECRET_REFS}, finding)

    assert [r["control_id"] for r in refs] == ["CNAS-5"]


def test_a_finding_from_before_the_field_split_gets_universal_candidates_only():
    """A record written before target_type existed has none. Withholding the
    scoped control is the safe direction: the alternative is citing a
    Kubernetes control against a finding whose language is unknown."""
    finding = {"source": "checkov", "rule_id": "CKV_SECRET_6"}

    refs = handler._candidates_for({"checkov:CKV_SECRET_6": SECRET_REFS}, finding)

    assert [r["control_id"] for r in refs] == ["CNAS-5"]


def test_an_unmapped_rule_has_no_candidates():
    assert handler._candidates_for({}, {"source": "trivy", "rule_id": "KSV-0999"}) == []


# ---------- a finding's controls are its rule's candidates ----------

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_finding_is_mapped_to_its_candidate_cited_by_the_reviewed_excerpt(mock_dynamodb, mock_s3):
    """The happy path, and the shape everything else is measured against:
    the rule is looked up in rule_mappings.json and the control is written
    with its title, its excerpt as the citation, and the S3 key both came
    from. Nothing is generated per finding, so there is no rationale."""
    result, table = _run(mock_dynamodb, mock_s3, [_finding()], MAPPINGS)

    assert result == {
        "pr_id": "pr-1", "mapped_count": 1, "skipped_count": 0, "error_count": 0, "files": ["main.tf"],
        "remaining": 0,
    }
    written = table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "mapped"
    assert written[":cm"] == [{
        "framework": "CIS-AWS-1.4",
        "control_id": "5.2",
        "title": "No ingress from 0.0.0.0/0 to remote server administration ports",
        "control_text_ref": "corpus/frameworks/cis-aws-1.4.json",
        "citation_span": "should not allow unrestricted ingress to port 22 or 3389",
    }]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_every_candidate_is_written_in_the_corpus_s_order(mock_dynamodb, mock_s3):
    """Phase 2 step 1 found every candidate right for every finding its rule
    raises, so none is dropped: the reviewer sees the whole set, in the
    order rule_mappings.json lists it."""
    _, table = _run(mock_dynamodb, mock_s3, [_finding()], {"checkov:CKV_AWS_24": [
        {"framework": "OWASP-CloudNative", "control_id": "CNAS-6"},
        {"framework": "CIS-AWS-1.4", "control_id": "5.2"},
    ]})

    cms = table.update_item.call_args.kwargs["ExpressionAttributeValues"][":cm"]
    assert [(c["framework"], c["control_id"]) for c in cms] == [
        ("OWASP-CloudNative", "CNAS-6"), ("CIS-AWS-1.4", "5.2")]
    assert [c["citation_span"] for c in cms] == [
        "Network access controls should default to deny",
        "should not allow unrestricted ingress to port 22 or 3389",
    ]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_candidate_without_an_excerpt_fails_its_finding_and_writes_nothing(mock_dynamodb, mock_s3):
    """corpus/test_corpus.py refuses a mapped control with no excerpt, so
    meeting one here is a corpus deployed past its tests. Writing the other
    candidates alone would show a partial set as if it were the whole one;
    the finding stays raw for a re-run after the corpus is fixed."""
    result, table = _run(
        mock_dynamodb, mock_s3,
        [_finding("f1"), _finding("f2", rule_id="CKV_AWS_19")],
        {
            "checkov:CKV_AWS_24": [{"framework": "CIS-AWS-1.4", "control_id": "5.2"},
                                   {"framework": "CIS-AWS-1.4", "control_id": "1.1"}],
            "checkov:CKV_AWS_19": [{"framework": "CIS-AWS-1.4", "control_id": "2.1.1"}],
        },
    )

    assert (result["mapped_count"], result["error_count"]) == (1, 1)
    assert _written(table) == ["FINDING#f2"]


# ---------- a finding with no candidate is left alone ----------

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_rule_with_no_mapping_stays_raw(mock_dynamodb, mock_s3):
    """Coverage is grown by extending rule_mappings.json. The finding keeps
    status raw, tagged with why; whether it is drafted is the tag's to say
    (C11, the tests under "which raw findings are drafted")."""
    result, table = _run(mock_dynamodb, mock_s3, [_finding(rule_id="CKV_AWS_999")], MAPPINGS)

    assert (result["mapped_count"], result["skipped_count"]) == (0, 1)
    # Tagged with why, and nothing else: status is not in the write.
    (call,) = table.update_item.call_args_list
    assert call.kwargs["UpdateExpression"] == "SET unmapped_reason = :reason, updated_at = :now"
    assert call.kwargs["ExpressionAttributeValues"][":reason"] == "unreviewed"


# ---------- why an unmapped finding is unmapped ----------

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_triaged_rule_carries_the_reason_the_corpus_gives_it(mock_dynamodb, mock_s3):
    """The dashboard separates the backlog from the decided on this tag, so
    a rule someone has already judged must not read as unreviewed."""
    _, table = _run(
        mock_dynamodb, mock_s3, [_finding(rule_id="CKV_AZURE_43")], {},
        unmapped={"checkov:CKV_AZURE_43": {"reason": "hygiene", "note": "naming"}},
    )

    (call,) = table.update_item.call_args_list
    assert call.kwargs["ExpressionAttributeValues"][":reason"] == "hygiene"


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_an_unchanged_reason_is_not_written_again(mock_dynamodb, mock_s3):
    """A yielded pass looks at every still-raw finding again; one write per
    finding per pass would be pure cost."""
    finding = {**_finding(rule_id="CKV_AWS_999"), "unmapped_reason": "unreviewed"}
    result, table = _run(mock_dynamodb, mock_s3, [finding], {})

    assert result["skipped_count"] == 1
    table.update_item.assert_not_called()


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_mapping_a_finding_clears_its_old_unmapped_reason(mock_dynamodb, mock_s3):
    """A rule unreviewed last week and mapped today: the finding must not
    show as mapped and unreviewed at once."""
    finding = {**_finding(), "unmapped_reason": "unreviewed"}
    _, table = _run(mock_dynamodb, mock_s3, [finding], MAPPINGS)

    (call,) = table.update_item.call_args_list
    assert "REMOVE unmapped_reason" in call.kwargs["UpdateExpression"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_failed_tag_is_an_error_and_does_not_stop_the_pass(mock_dynamodb, mock_s3):
    table = MagicMock()
    table.update_item.side_effect = [RuntimeError("ProvisionedThroughputExceeded"), None]
    result, _ = _run(
        mock_dynamodb, mock_s3, [_finding("f1", rule_id="CKV_AWS_999"), _finding("f2")], MAPPINGS,
        table=table,
    )

    assert (result["mapped_count"], result["skipped_count"], result["error_count"]) == (1, 0, 1)


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_the_lookup_key_is_source_and_rule_id_together(mock_dynamodb, mock_s3):
    """Both scanners have their own id space and they overlap in meaning,
    never in spelling. A mapping keyed for checkov must not answer for the
    same rule_id arriving from trivy."""
    result, _ = _run(mock_dynamodb, mock_s3, [_finding(source="trivy", rule_id="CKV_AWS_24")], MAPPINGS)

    assert (result["mapped_count"], result["skipped_count"]) == (0, 1)


# ---------- what the pipeline reads back ----------

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_files_lists_each_mapped_file_once_for_the_map_state(mock_dynamodb, mock_s3):
    """terraform/step_functions.tf fans remediation out over this list, one
    iteration per file. A file appears once however many of its findings
    mapped, and a file whose findings all skipped as hygiene does not
    appear."""
    result, _ = _run(
        mock_dynamodb, mock_s3,
        [
            _finding("f1", file="b.tf"),
            _finding("f2", file="a.tf"),
            _finding("f3", file="b.tf"),
            _finding("f4", file="unmapped.tf", rule_id="CKV_AWS_999"),
        ],
        MAPPINGS,
        unmapped={"checkov:CKV_AWS_999": {"reason": "hygiene"}},
    )

    assert result["files"] == ["a.tf", "b.tf"]
    assert (result["mapped_count"], result["skipped_count"]) == (3, 1)


# ---------- which raw findings are drafted (C11) ----------
#
# docs/completion.md phase 2 step 5: a fix is drafted for every finding
# except those on rules triaged hygiene or not-fixable, control or not.
# `files` is what the pipeline remediates, so a file holding only such a
# raw finding has to be in it.

@pytest.mark.parametrize("reason, listed", [
    (None, True),            # in neither section: unreviewed
    ("no-control", True),
    ("hygiene", False),
    ("not-fixable", False),
])
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_raw_finding_s_file_is_listed_unless_its_rule_is_triaged_out(mock_dynamodb, mock_s3,
                                                                        reason, listed):
    unmapped = {"checkov:CKV_AWS_999": {"reason": reason}} if reason else None
    result, _ = _run(mock_dynamodb, mock_s3, [_finding("f1", file="raw.tf", rule_id="CKV_AWS_999")],
                     MAPPINGS, unmapped=unmapped)

    assert result["files"] == (["raw.tf"] if listed else [])
    assert (result["mapped_count"], result["skipped_count"]) == (0, 1)


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_raw_finding_tagged_on_an_earlier_run_is_still_listed(mock_dynamodb, mock_s3):
    """A yielded pass, or a later push, finds the reason already written and
    writes nothing. Its file is listed all the same: the finding still has
    no fix."""
    finding = {**_finding("f1", file="raw.tf", rule_id="CKV_AWS_999"), "unmapped_reason": "unreviewed"}
    result, table = _run(mock_dynamodb, mock_s3, [finding], MAPPINGS)

    table.update_item.assert_not_called()
    assert result["files"] == ["raw.tf"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_raw_finding_whose_tag_failed_is_not_listed(mock_dynamodb, mock_s3):
    """remediation-agent reads the reason from the table, and the write did
    not land, so it would find an untagged finding and leave it. Listing the
    file would remediate nothing; the next run tags it and lists it."""
    table = MagicMock()
    table.update_item.side_effect = RuntimeError("throttled")
    result, _ = _run(mock_dynamodb, mock_s3, [_finding("f1", file="raw.tf", rule_id="CKV_AWS_999")],
                     MAPPINGS, table=table)

    assert result["files"] == []
    assert result["error_count"] == 1


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_raw_cdk_finding_is_not_listed(mock_dynamodb, mock_s3):
    """Detection only, like a mapped one: its template is not a file anyone
    wrote, and the pipeline remediates a CDK app through its source."""
    finding = {**_finding("f1", file="infra/cdk.out/Stack.template.json", rule_id="CKV_AWS_999"),
               "target_type": "cdk"}
    result, _ = _run(mock_dynamodb, mock_s3, [finding], MAPPINGS)

    assert result["files"] == []


# ---------- one finding's fault is not the run's ----------
#
# Until 2026-09-18 the loop had no try/except, so the first exception --
# whatever raised it -- ended the invocation with every later finding still
# raw and the pipeline execution failed. remediation-agent had isolated
# per-finding failures from the start; this brings mapping-agent level.

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_corpus_reference_that_does_not_resolve_fails_only_its_finding(mock_dynamodb, mock_s3):
    """The fault corpus/test_corpus.py exists to catch at commit time. If
    it reaches runtime anyway -- an edit that skipped CI, a stale sync --
    the findings on that rule are counted as errors and the others map.
    A framework the handler does not know is a KeyError; a control_id the
    file does not hold is a StopIteration out of next(). Both are faults,
    neither is a decision, so neither is `skipped`."""
    result, table = _run(
        mock_dynamodb, mock_s3,
        [
            _finding("f1", rule_id="CKV_AWS_24"),   # fine
            _finding("f2", rule_id="CKV_AWS_18"),   # framework not in _FRAMEWORK_FILES
            _finding("f3", rule_id="CKV_AWS_19"),   # control_id not in the file
            _finding("f4", rule_id="CKV_AWS_24"),   # fine, and after the faults
        ],
        {
            "checkov:CKV_AWS_24": [{"framework": "CIS-AWS-1.4", "control_id": "5.2"}],
            "checkov:CKV_AWS_18": [{"framework": "CIS-Azure-2.0", "control_id": "1.1"}],
            "checkov:CKV_AWS_19": [{"framework": "CIS-AWS-1.4", "control_id": "9.99"}],
        },
    )

    assert (result["mapped_count"], result["skipped_count"], result["error_count"]) == (2, 0, 2)
    assert _written(table) == ["FINDING#f1", "FINDING#f4"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_failed_write_is_an_error_not_a_mapping(mock_dynamodb, mock_s3):
    """The record was not updated -- so it must not be counted as mapped,
    and its file must not be handed to the Map state as if it had findings
    to remediate. The write is the last step precisely so this holds."""
    table = MagicMock()
    table.update_item.side_effect = [RuntimeError("ProvisionedThroughputExceeded"), None]
    result, _ = _run(
        mock_dynamodb, mock_s3, [_finding("f1", file="a.tf"), _finding("f2", file="b.tf")], MAPPINGS,
        table=table,
    )

    assert (result["mapped_count"], result["error_count"]) == (1, 1)
    assert result["files"] == ["b.tf"]


# ---------- plumbing that has bitten before ----------

@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_the_raw_finding_query_pages_to_exhaustion(mock_dynamodb, mock_s3):
    """A Query caps at 1MB of read items and applies the status filter only
    afterwards, so one page can return few or no matches with more behind a
    continuation token. Stopping at the first page would silently leave
    findings unmapped on a large PR."""
    table = MagicMock()
    table.query.side_effect = [
        {"Items": [_finding("f1")], "LastEvaluatedKey": {"pk": "PR#pr-1", "sk": "FINDING#f1"}},
        {"Items": [_finding("f2")]},
    ]
    mock_dynamodb.Table.return_value = table

    assert [f["finding_id"] for f in handler._query_raw_findings("pr-1")] == ["f1", "f2"]
    assert table.query.call_count == 2


@patch.object(handler, "s3")
def test_the_corpus_is_fetched_once_per_container(mock_s3):
    """Both caches live for the container's lifetime. That is deliberate --
    the corpus does not change mid-invocation -- and it is also why syncing
    corpus/ is not enough to change behaviour: the first run after the Trivy
    swap mapped nothing on the new ids until the warm containers were
    recycled (spec §8.2 item 6). The same holds for an edited excerpt."""
    _s3_corpus(mock_s3, MAPPINGS)

    handler._load_rule_mappings()
    handler._load_rule_mappings()
    handler._load_control("CIS-AWS-1.4", "5.2")
    handler._load_control("CIS-AWS-1.4", "2.1.1")

    fetched = [c.kwargs["Key"] for c in mock_s3.get_object.call_args_list]
    assert fetched == ["corpus/rule_mappings.json", "corpus/frameworks/cis-aws-1.4.json"]


# ---------- yielding to the state machine ----------
# The pipeline (terraform/step_functions.tf) loops MapToControls while
# `remaining` > 0, feeding mapped_count and files back in. A 47-candidate
# scan against the old 120s timeout was killed mid-loop and failed the
# pipeline (2026-09-18), when each finding was a model call. A write is
# milliseconds, but the guard stays: it is what keeps a very large PR safe.


def _context(*remaining_ms):
    """A Lambda context whose clock reads each value in turn, then the last one."""
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.side_effect = list(remaining_ms) + [remaining_ms[-1]] * 50
    return ctx


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_the_loop_yields_before_the_clock_runs_out(mock_dynamodb, mock_s3):
    """Plenty of time for the first finding, not enough for the second: the
    second is not started, and `remaining` counts it so the state machine
    invokes again. A timeout mid-pass would have lost the return value."""
    findings = [_finding("f1", file="a.tf"), _finding("f2", file="b.tf"), _finding("f3", file="c.tf")]

    result, table = _run(
        mock_dynamodb, mock_s3, findings, MAPPINGS,
        context=_context(handler.FINDING_TIME_RESERVE_MS + 1, handler.FINDING_TIME_RESERVE_MS - 1),
    )

    assert result["mapped_count"] == 1
    assert result["files"] == ["a.tf"]
    assert result["remaining"] == 2
    assert _written(table) == ["FINDING#f1"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_continuation_carries_the_earlier_pass_forward(mock_dynamodb, mock_s3):
    """The table is the cursor -- only raw findings are queried, so the
    continuation sees what the first pass left -- but the counts and the
    file list are not in the table, so they arrive on the event. The file
    list is what the remediation Map iterates: a continuation that reported
    only its own files would drop the first pass's from remediation."""
    result, _ = _run(
        mock_dynamodb, mock_s3, [_finding("f2", file="b.tf")], MAPPINGS,
        event={"pr_id": "pr-1", "mapped_count": 38, "files": ["a.tf"]},
    )

    assert result["mapped_count"] == 39
    assert result["files"] == ["a.tf", "b.tf"]
    assert result["remaining"] == 0


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_findings_with_no_candidate_never_cause_a_yield(mock_dynamodb, mock_s3):
    """The clock is not consulted for them. Otherwise a PR made mostly of
    unmappable findings would yield with the clock low and come back to
    find them all still raw, still first."""
    findings = [_finding("f1", rule_id="CKV_AWS_999"), _finding("f2", rule_id="CKV_AWS_999")]

    result, _ = _run(mock_dynamodb, mock_s3, findings, MAPPINGS, context=_context(0))

    assert result["skipped_count"] == 2
    assert result["remaining"] == 0


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_pass_that_mapped_nothing_does_not_ask_for_another(mock_dynamodb, mock_s3):
    """Every write failed and the clock ran out: the failed findings are
    still raw and still first, so another pass would repeat this one, and
    the state machine would loop until someone noticed. Report the errors
    and stop; a re-run after the fault is fixed picks them up."""
    table = MagicMock()
    table.update_item.side_effect = RuntimeError("DynamoDB down")

    result, _ = _run(
        mock_dynamodb, mock_s3, [_finding("f1"), _finding("f2")], MAPPINGS, table=table,
        context=_context(handler.FINDING_TIME_RESERVE_MS + 1, handler.FINDING_TIME_RESERVE_MS - 1),
    )

    assert result["error_count"] == 1
    assert result["mapped_count"] == 0
    assert result["remaining"] == 0


# ---------- only_files (docs/ci-integration-spec.md §6.1) ----------


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_only_files_maps_nothing_outside_the_prs_changed_files(mock_dynamodb, mock_s3):
    """A GitHub run scopes mapping to the files the PR changed: a finding
    elsewhere stays raw, and is not remediated."""
    findings = [_finding("f1", file="changed.tf"), _finding("f2", file="untouched.tf")]

    result, table = _run(
        mock_dynamodb, mock_s3, findings, MAPPINGS,
        event={"pr_id": "pr-1", "only_files": ["changed.tf"]},
    )

    assert _written(table) == ["FINDING#f1"]
    assert result["files"] == ["changed.tf"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_only_files_null_maps_everything(mock_dynamodb, mock_s3):
    """The manual path passes null: no scope, the behaviour before v3."""
    findings = [_finding("f1", file="a.tf"), _finding("f2", file="b.tf")]

    result, table = _run(
        mock_dynamodb, mock_s3, findings, MAPPINGS, event={"pr_id": "pr-1", "only_files": None},
    )

    assert _written(table) == ["FINDING#f1", "FINDING#f2"]
    assert result["files"] == ["a.tf", "b.tf"]


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_only_files_empty_maps_nothing(mock_dynamodb, mock_s3):
    """A PR that changed no IaC file maps nothing -- not everything."""
    result, table = _run(
        mock_dynamodb, mock_s3, [_finding("f1")], MAPPINGS, event={"pr_id": "pr-1", "only_files": []},
    )

    table.update_item.assert_not_called()
    assert result["mapped_count"] == 0


# ---------- CDK templates (docs/sandbox-spec.md §9 step 2) ----------


@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_touched_apps_templates_are_mapped_but_never_remediated(mock_dynamodb, mock_s3):
    """The PR names a CDK app's templates by prefix: they did not exist to
    change. They are mapped, and stay out of `files`, which is what
    remediation iterates: there is no fix to draft for them yet."""
    findings = [_finding("f1", file="changed.tf"),
                {**_finding("f2", file="infra/cdk.out/Stack.template.json"), "target_type": "cdk"},
                {**_finding("f3", file="other/cdk.out/Stack.template.json"), "target_type": "cdk"}]

    result, table = _run(
        mock_dynamodb, mock_s3, findings, MAPPINGS,
        event={"pr_id": "pr-1", "only_files": ["changed.tf"], "only_prefixes": ["infra/cdk.out/"]},
    )

    assert _written(table) == ["FINDING#f1", "FINDING#f2"]
    assert result["mapped_count"] == 2
    assert result["files"] == ["changed.tf"]


def test_a_cdk_finding_takes_cloudformation_scoped_candidates():
    mappings = {"checkov:CKV_AWS_24": [
        {"framework": "CIS-AWS-1.4", "control_id": "5.2", "target_type": "cloudformation"},
        {"framework": "CIS-AWS-1.4", "control_id": "5.3", "target_type": "kubernetes"},
    ]}
    finding = {"source": "checkov", "rule_id": "CKV_AWS_24", "target_type": "cdk"}
    assert [c["control_id"] for c in handler._candidates_for(mappings, finding)] == ["5.2"]
