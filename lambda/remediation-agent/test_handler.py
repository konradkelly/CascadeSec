"""Tests for remediation-agent's handler.

No AWS/Anthropic calls are made -- DynamoDB, S3, the iac-scanner
Lambda invocation, and the Anthropic client are all mocked. The self-check
comparison tests use real captured iac-scanner output from
fixtures/ (see fixtures/README.md) rather than hand-written scan responses,
per that README's guidance to keep ground truth accurate.
"""

import collections
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import handler
from cascadesec_core import resources

FIXTURES = Path(__file__).parent / "fixtures"


def _load_fixture(name, side):
    with open(FIXTURES / name / side / "scan-response.json") as f:
        return json.load(f)


def _read_fixture_tf(name, side):
    return (FIXTURES / name / side / "main.tf").read_text()


def _pairs(scan_response):
    """Baseline occurrence counts, as _chain_root derives them for a pristine root."""
    return collections.Counter(
        (f["source"], f["rule_id"]) for f in scan_response["findings"]
    )


# ---------- _evaluate_self_check ----------

def test_self_check_clean_fix_single_rule_clears():
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    baseline_pairs = _pairs(before)

    passed, new_findings, cleared = handler._evaluate_self_check(finding, after["findings"], baseline_pairs)

    assert passed is True
    assert new_findings == []
    assert cleared is True


@pytest.mark.parametrize("rule_id", ["CKV_AWS_24", "AWS-0107"])
def test_self_check_clean_fix_clears_multiple_sources_at_once(rule_id):
    before = _load_fixture("open-ssh-ingress", "before")
    after = _load_fixture("open-ssh-ingress", "after")
    finding = next(f for f in before["findings"] if f["rule_id"] == rule_id)
    baseline_pairs = _pairs(before)

    passed, new_findings, cleared = handler._evaluate_self_check(finding, after["findings"], baseline_pairs)

    assert passed is True
    assert new_findings == []
    assert cleared is True


def test_self_check_fails_when_original_finding_not_cleared():
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    baseline_pairs = _pairs(before)

    # Rescan identical to the baseline -- as if the "fix" changed nothing.
    passed, new_findings, cleared = handler._evaluate_self_check(finding, before["findings"], baseline_pairs)

    assert passed is False
    assert new_findings == []
    # The failing half: the finding is still there.
    assert cleared is False


def test_self_check_fails_when_fix_introduces_a_new_finding():
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    baseline_pairs = _pairs(before)

    rescan_findings = after["findings"] + [
        {"source": "trivy", "rule_id": "AWS-9999"}
    ]

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan_findings, baseline_pairs)

    assert passed is False
    assert new_findings == ["trivy:AWS-9999"]
    # The other failure mode: the original cleared, the fix just brought new
    # findings with it. Collapsing this into "self-check failed" like cleared
    # is False would misreport a fix that's most of the way there.
    assert cleared is True


def test_self_check_clears_when_one_of_several_instances_is_fixed():
    """A file can hold the same rule several times. Fixing the flagged one
    leaves the others firing, and presence-based comparison would call that
    an uncleared finding."""
    before = _load_fixture("open-ssh-ingress", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0107")
    target = (finding["source"], finding["rule_id"])

    baseline = collections.Counter({target: 3})
    rescan = [{"source": target[0], "rule_id": target[1]}] * 2  # one instance gone

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan, baseline)

    assert cleared is True
    assert new_findings == []
    assert passed is True


def test_self_check_does_not_clear_when_instance_count_is_unchanged():
    before = _load_fixture("open-ssh-ingress", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0107")
    target = (finding["source"], finding["rule_id"])

    baseline = collections.Counter({target: 3})
    rescan = [{"source": target[0], "rule_id": target[1]}] * 3  # nothing changed

    passed, _, cleared = handler._evaluate_self_check(finding, rescan, baseline)

    assert cleared is False
    assert passed is False


def test_a_rule_firing_several_times_at_one_location_is_one_finding():
    """Trivy reports AWS-0038 once per missing EKS log type, five times at
    the same cluster; the table keeps one record per id, so a baseline read
    from it says 1. Counted raw, every rescan of that file said 5 and every
    fix to it was rejected for "four new findings" -- terragoat's eks.tf,
    2026-09-18, 11 of 11. The unit is the id on both sides."""
    finding = {"source": "checkov", "rule_id": "CKV_AWS_39", "finding_id": "target"}
    logging = {"source": "trivy", "rule_id": "AWS-0038", "finding_id": "same-cluster"}

    baseline = collections.Counter({("checkov", "CKV_AWS_39"): 1, ("trivy", "AWS-0038"): 1})
    rescan = [logging] * 5  # fix cleared the target; logging still fires, once per log type

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan, baseline)

    assert cleared is True
    assert new_findings == []
    assert passed is True


def test_the_same_rule_at_a_second_location_is_still_a_new_finding():
    """The dedup is by id, and an id includes the lines: a fix that adds a
    second cluster with the same gap has doubled the problem."""
    finding = {"source": "checkov", "rule_id": "CKV_AWS_39", "finding_id": "target"}
    baseline = collections.Counter({("checkov", "CKV_AWS_39"): 1, ("trivy", "AWS-0038"): 1})
    rescan = [
        {"source": "trivy", "rule_id": "AWS-0038", "finding_id": "cluster-a"},
        {"source": "trivy", "rule_id": "AWS-0038", "finding_id": "cluster-b"},
    ]

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan, baseline)

    assert new_findings == ["trivy:AWS-0038"]
    assert passed is False


def test_extra_instance_of_an_existing_rule_counts_as_a_new_finding():
    """A fix that doubles a problem already present isn't clean, even though
    the rule was in the baseline."""
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    target = (finding["source"], finding["rule_id"])
    other = ("trivy", "AWS-0089")

    baseline = collections.Counter({target: 1, other: 1})
    rescan = [{"source": other[0], "rule_id": other[1]}] * 2  # target gone, other doubled

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan, baseline)

    assert cleared is True
    assert new_findings == ["trivy:AWS-0089"]
    assert passed is False


# ---------- _evaluate_self_check: a rule moved onto another resource ----------

def _logging_case(kics_after, checkov_after="AWS::S3::Bucket.DataBucket"):
    """cfn-names-1, 2026-12-20: Trivy's logging fix adds a log bucket with no
    logging of its own, so KICS's and checkov's logging rules leave the
    bucket that was fixed for the one the fix added."""
    finding = {"source": "trivy", "rule_id": "AWS-0089", "finding_id": "t", "resource": "DataBucket"}
    base = [finding,
            {"source": "kics", "rule_id": "4552b71f", "finding_id": "k", "resource": "app-data"},
            {"source": "checkov", "rule_id": "CKV_AWS_18", "finding_id": "c",
             "resource": "AWS::S3::Bucket.DataBucket"}]
    rescan = [{"source": "kics", "rule_id": "4552b71f", "finding_id": "k2", "resource": kics_after},
              {"source": "checkov", "rule_id": "CKV_AWS_18", "finding_id": "c2", "resource": checkov_after}]
    return finding, rescan, handler._count_pairs(base), handler._count_resource_triples(base)


def test_a_rule_that_moves_to_a_resource_the_fix_added_is_a_new_finding():
    finding, rescan, pairs, triples = _logging_case("app-data-logs", "AWS::S3::Bucket.DataLogs")

    passed, new_findings, cleared = handler._evaluate_self_check(finding, rescan, pairs, triples)

    assert cleared is True
    assert new_findings == ["checkov:CKV_AWS_18 on AWS::S3::Bucket.DataLogs", "kics:4552b71f on app-data-logs"]
    assert passed is False


def test_a_rule_still_on_the_resource_it_was_on_is_not_new():
    finding, rescan, pairs, triples = _logging_case("app-data")

    assert handler._evaluate_self_check(finding, rescan, pairs, triples) == (True, [], True)


def test_a_rule_once_given_by_position_is_not_judged_by_resource():
    """A baseline that gave the rule by position, or by no resource at all,
    cannot be matched to the rescan's names: being named is not moving."""
    finding = {"source": "kics", "rule_id": "k-rule", "finding_id": "t", "resource": "Other"}
    base = [finding, {"source": "trivy", "rule_id": "AWS-0089", "finding_id": "p", "file": "t.yaml",
                      "resource": "t.yaml:5-8"}]
    rescan = [{"source": "trivy", "rule_id": "AWS-0089", "finding_id": "p2", "file": "t.yaml",
               "resource": "DataBucket"}]

    passed, new_findings, _ = handler._evaluate_self_check(
        finding, rescan, handler._count_pairs(base), handler._count_resource_triples(base))

    assert (passed, new_findings) == (True, [])


# ---------- a JSON draft keeps the original's layout ----------

def test_a_one_line_json_draft_is_laid_out_like_the_original():
    """cfn-json-syntax, 2026-12-21: every draft came back as one line, and
    Trivy 0.74 panics on that template. Pretty-printed, it scans."""
    original = '{\n    "Resources": {\n        "B": {"Type": "AWS::S3::Bucket"}\n    }\n}\n'
    draft = '{"Resources":{"B":{"Type":"AWS::S3::Bucket","Properties":{"Name":"caf\u00e9"}}}}'

    laid_out = handler._keep_json_layout(original, draft, "stack/template.json")

    assert laid_out.startswith('{\n    "Resources": {\n        "B": {')
    assert laid_out.endswith("}\n") and '"caf\u00e9"' in laid_out
    assert json.loads(laid_out) == json.loads(draft)


@pytest.mark.parametrize("original, draft, path", [
    ('{\n  "a": 1,\n  "b": 2\n}\n', '{\n"a": 1, "b": 3}\n', "t.json"),   # already several lines
    ('{"a": 1}', '{"a": 2}', "t.json"),                                     # the original was one line
    ('{\n  "a": 1,\n  "b": 2\n}\n', '{"a": 1, "b": }', "t.json"),         # does not parse: the scan says so
    ('a:\n  b: 1\n  c: 2\n', 'a: {b: 1, c: 3}', "t.yaml"),                 # not JSON
])
def test_a_draft_is_otherwise_left_as_the_model_wrote_it(original, draft, path):
    assert handler._keep_json_layout(original, draft, path) == draft


# ---------- required inputs ----------

@pytest.mark.parametrize("path, before, after, added", [
    ("main.tf",
     'variable "region" {\n  default = "us-east-1"\n}\n',
     'variable "region" {\n  default = "us-east-1"\n}\nvariable "ssh_cidrs" {\n  type = list(string)\n'
     '  validation {\n    condition = length(var.ssh_cidrs) > 0\n    error_message = "x"\n  }\n}\n',
     ["ssh_cidrs"]),
    ("main.tf.json", '{"resource": {}}', '{"variable": {"cidr": {"type": "string"}, "n": {"default": 1}}}',
     ["cidr"]),
    ("template.yaml",
     "Parameters:\n  VpcId:\n    Type: AWS::EC2::VPC::Id\nResources: {}\n",
     "Parameters:\n  VpcId:\n    Type: AWS::EC2::VPC::Id\n  AdminCidr:\n    Type: String\n"
     "    AllowedPattern: '^x$'\n  Env:\n    Type: String\n    Default: dev\n"
     "  Tier: {Type: String, Default: web}\nResources:\n  G: !Ref AdminCidr\n",
     ["AdminCidr"]),
    ("template.json", '{"Parameters": {}}', '{"Parameters": {"Cidr": {"Type": "String"}, "E": {"Default": "x"}}}',
     ["Cidr"]),
    ("azuredeploy.json", '{"parameters": {"location": {"defaultValue": "x"}}}',
     '{"parameters": {"location": {"defaultValue": "x"}, "sourcePrefix": {"type": "string"}}}',
     ["sourcePrefix"]),
    ("main.bicep", "param location string = 'eastus'\n",
     "param location string = 'eastus'\n@description('x')\nparam sshSource string\nparam tag string?\n",
     ["sshSource"]),
    ("deploy.yaml", "kind: Deployment\n", "kind: Deployment\nspec: {}\n", []),
    ("broken.json", "{", "{", []),
])
def test_the_inputs_a_fix_adds_with_no_default_are_found(path, before, after, added):
    assert sorted(handler._required_inputs(after, path) - handler._required_inputs(before, path)) == added


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_fix_that_adds_a_required_input_passes_and_names_it(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Decided 2026-12-21: a parameter with no default is not an assumption
    (a missing value stops the deploy), and the reviewer is shown it whether
    or not the model said so."""
    original = 'resource "aws_security_group" "ssh" {\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'
    fixed = ('variable "ssh_cidrs" {\n  type = list(string)\n}\n\n'
             'resource "aws_security_group" "ssh" {\n  cidr_blocks = var.ssh_cidrs\n}\n')
    finding = _mapped("AWS-0107", 1, "f1")
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": [finding]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": fixed, "rationale": "Narrowed SSH.", "assumptions": []})
    mock_lambda_client.invoke.side_effect = [_scan_reply({"findings": []})]

    result = handler.handler({"pr_id": "p"}, None)

    assert result["fix_proposed_count"] == 1
    written = mock_table.update_item.call_args_list[-1].kwargs["ExpressionAttributeValues"][":pf"]
    assert written["required_inputs"] == ["ssh_cidrs"]
    assert "Nor that someone will give a correct value to a parameter" in _prompt_of(mock_get_client, 0)


# ---------- _evaluate_self_check: the flagged resource ----------

def _open_ssh(resource, finding_id, source="checkov", rule_id="CKV_AWS_24"):
    """SSH open to the world on one security group."""
    return {"source": source, "rule_id": rule_id, "resource": resource, "finding_id": finding_id}


def _baselines(findings):
    """Both baselines, as _chain_root derives them for a pristine root."""
    return handler._count_pairs(findings), handler._count_resource_triples(findings)


def test_a_fix_to_the_wrong_resource_does_not_clear():
    """Two open security groups, the finding on the first, and a fix that
    narrows the second. The rule goes from 2 to 1, which is all the count
    by rule can see, and that passed. The flagged group is still open."""
    bastion = _open_ssh("aws_security_group.bastion", "f1")
    legacy = _open_ssh("aws_security_group.legacy", "f2")
    pairs, triples = _baselines([bastion, legacy])

    passed, new_findings, cleared = handler._evaluate_self_check(bastion, [bastion], pairs, triples)

    assert cleared is False
    assert new_findings == []
    assert passed is False


def test_a_fix_to_the_flagged_resource_clears_while_the_rule_fires_on_another():
    bastion = _open_ssh("aws_security_group.bastion", "f1")
    legacy = _open_ssh("aws_security_group.legacy", "f2")
    pairs, triples = _baselines([bastion, legacy])

    passed, new_findings, cleared = handler._evaluate_self_check(bastion, [legacy], pairs, triples)

    assert cleared is True
    assert new_findings == []
    assert passed is True


def test_renaming_the_flagged_resource_without_fixing_it_does_not_clear():
    """The flagged address stops firing because it no longer exists. Its
    own count would call that cleared; the rule fires as often as before."""
    bastion = _open_ssh("aws_security_group.bastion", "f1")
    renamed = _open_ssh("aws_security_group.bastion_admin", "r1")
    pairs, triples = _baselines([bastion])

    passed, _, cleared = handler._evaluate_self_check(bastion, [renamed], pairs, triples)

    assert cleared is False
    assert passed is False


def test_fixing_one_of_two_instances_on_the_flagged_resource_clears():
    """Trivy reports each open ingress rule, so one security group can carry
    the rule twice. A fix to the flagged rule leaves the group still firing,
    and only a count on the resource, not its presence, sees the progress."""
    first = _open_ssh("aws_security_group.bastion", "f1", source="trivy", rule_id="AWS-0107")
    second = _open_ssh("aws_security_group.bastion", "f2", source="trivy", rule_id="AWS-0107")
    pairs, triples = _baselines([first, second])

    passed, new_findings, cleared = handler._evaluate_self_check(first, [second], pairs, triples)

    assert cleared is True
    assert new_findings == []
    assert passed is True


def test_a_finding_without_a_resource_is_judged_by_the_count_by_rule():
    """A secret names no resource. Other findings in the baseline naming
    theirs does not change how this one is judged."""
    secret = {"source": "checkov", "rule_id": "CKV_SECRET_6", "finding_id": "s1"}
    bastion = _open_ssh("aws_security_group.bastion", "f1")
    pairs, triples = _baselines([secret, bastion])

    passed, new_findings, cleared = handler._evaluate_self_check(secret, [bastion], pairs, triples)

    assert cleared is True
    assert new_findings == []
    assert passed is True


def test_resource_counts_skip_unnamed_findings_and_count_an_id_once():
    """The table keeps one record per id and the scanner may report more
    (see _count_pairs); both sides are counted the way the table does."""
    named = _open_ssh("aws_security_group.bastion", "f1")
    unnamed = {"source": "checkov", "rule_id": "CKV_SECRET_6", "finding_id": "s1", "resource": ""}

    assert handler._count_resource_triples([named, named, unnamed]) == collections.Counter(
        {("checkov", "CKV_AWS_24", "aws_security_group.bastion"): 1}
    )


# ---------- suppression rejection ----------

# The literal diff the agent produced against PugetScope's security groups: it
# left cidr_blocks = ["0.0.0.0/0"] untouched and silenced the rule instead.
PUGETSCOPE_SUPPRESSION_DIFF = '''--- a/modules/security_groups/main.tf
+++ b/modules/security_groups/main.tf
@@ -50,12 +50,16 @@
   description       = "HTTP for the public app via ingress"
 }

+# The application is intentionally served to the public internet over TLS on
+# 443 via the nginx ingress controller running on these nodes, so open HTTPS
+# ingress is required by design and is reviewed/accepted here.
+#tfsec:ignore:aws-ec2-no-public-ingress-sgr
 resource "aws_security_group_rule" "https_from_internet" {
   type              = "ingress"
-  cidr_blocks       = ["0.0.0.0/0"]
+  cidr_blocks       = ["0.0.0.0/0"] #tfsec:ignore:aws-ec2-no-public-ingress-sgr
   security_group_id = aws_security_group.k8s_nodes.id
 }
'''


def test_detects_the_real_suppression_diff_from_pugetscope():
    found = handler._find_added_suppressions(PUGETSCOPE_SUPPRESSION_DIFF)

    assert len(found) == 2
    assert all("tfsec:ignore" in line for line in found)


@pytest.mark.parametrize("marker", [
    "#tfsec:ignore:aws-ec2-no-public-ingress-sgr",
    "# trivy:ignore:AVD-AWS-0107",
    "#checkov:skip=CKV_AWS_18:reviewed",
    "# nosec",
    # Kubernetes: checkov's annotation, the one suppression that is not a
    # comment. Trivy's YAML form is the same trivy:ignore comment as HCL.
    "checkov.io/skip1: CKV_K8S_20=Runs as root by design",
    # Bicep: a // comment reaches the same marker HCL does. Measured
    # 2026-09-22: checkov honours it only inside the resource body, but the
    # added line carries the substring either way, which is what matters here.
    "//checkov:skip=CKV_AZURE_3:reviewed",
    # ARM: strict JSON has no comments, so checkov's structured skip is the
    # only dialect there is and it carries none of the comment markers.
    '"checkov": { "skip": [ { "id": "CKV_AZURE_3", "comment": "accepted" } ] }',
    # CloudFormation YAML: checkov's skip is a Metadata block whose key sits
    # alone on its line, so `checkov:skip` matches nothing and ARM's quoted
    # `"checkov"` does not reach an unquoted YAML key either.
    "checkov:",
    # cfn_nag, both keys: a template that already carries the block gets only
    # the inner line added.
    "cfn_nag:",
    "rules_to_suppress:",
    # KICS. Not honoured on Bicep or ARM as of v2.1.20, and caught anyway:
    # the set is a union so that a language added to a scanner is never
    # missing from here.
    "// kics-scan ignore-line",
    "// kics-scan disable=1367dd13-0ee9-4c8a-8a2b-2b2b6c2ba1ba",
])
def test_every_suppression_dialect_is_caught(marker):
    diff = f"--- a/main.tf\n+++ b/main.tf\n@@ -1 +1,2 @@\n {marker.upper()}\n+  {marker}\n"

    assert handler._find_added_suppressions(diff)


def test_a_cfn_metadata_block_is_caught_line_by_line():
    """The realistic diff: the agent adds the whole block. Every line of it
    is an added line, and the gate only has to match one -- but the key line
    is the one that is always there, whichever of the two systems it is."""
    diff = """--- a/template.yaml
+++ b/template.yaml
@@ -1 +1,5 @@
+    Metadata:
+      checkov:
+        skip:
+          - id: CKV_AWS_18
+            comment: accepted
"""

    assert handler._find_added_suppressions(diff)


def test_an_arm_resource_id_is_not_mistaken_for_a_suppression():
    """The ARM marker is the quoted token "checkov", not a check id. A
    template that legitimately names a rule -- in a description, or a tag --
    must not be held as a suppression attempt."""
    diff = (
        "--- a/azuredeploy.json\n+++ b/azuredeploy.json\n@@ -1 +1,2 @@\n"
        '+        "description": "tightened for CKV_AZURE_3",\n'
        '+        "id": "CKV_AZURE_3",\n'
    )

    assert handler._find_added_suppressions(diff) == []


def test_preexisting_suppressions_are_not_the_agents_doing():
    """A suppression already in the file is the author's call. Only lines the
    fix adds are the agent's responsibility."""
    diff = (
        "--- a/main.tf\n+++ b/main.tf\n@@ -1,3 +1,3 @@\n"
        " #tfsec:ignore:aws-ec2-no-public-ingress-sgr\n"
        '-  cidr_blocks = ["0.0.0.0/0"]\n'
        '+  cidr_blocks = ["10.0.0.0/8"]\n'
    )

    assert handler._find_added_suppressions(diff) == []


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_suppressing_fix_is_rejected_before_it_is_ever_scanned(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The critical path. A suppression would pass the self-check by
    construction -- the rule stops firing and nothing new appears -- so it has
    to be refused before the scanner ever runs on it."""
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = {**next(f for f in before["findings"]
                      if f["rule_id"] == "AWS-0132"),
               "status": "mapped"}

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [finding]},           # _query_open_findings
        {"Items": before["findings"]},  # _chain_root's findings-on-file query
    ]
    mock_dynamodb.Table.return_value = mock_table

    original = _read_fixture_tf("s3-bucket-encryption", "before")
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}

    # The model "fixes" it by appending a suppression instead of encrypting.
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": original + "\n#tfsec:ignore:aws-s3-enable-bucket-encryption\n",
        "rationale": "Bucket holds only public assets, so encryption is unnecessary.",
    })

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result["fix_proposed_count"] == 0
    assert result["needs_human_only_count"] == 1

    # Never scanned, never uploaded for scanning.
    mock_lambda_client.invoke.assert_not_called()
    mock_s3.put_object.assert_not_called()

    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "needs-human-only"
    assert written[":pf"]["self_check_passed"] is False
    assert written[":pf"]["cleared"] is False
    assert written[":pf"]["suppression_attempt"]


# ---------- deletion gate ----------

# Reduced from PugetScope's modules/security_groups/main.tf.
SG_ORIGINAL = '''
resource "aws_security_group" "k8s_nodes" {
  name_prefix = "pugetscope-k8s-nodes-"
}

resource "aws_security_group_rule" "http_from_internet" {
  type        = "ingress"
  from_port   = 80
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "nodeport_from_internet" {
  type        = "ingress"
  from_port   = 30000
  cidr_blocks = ["0.0.0.0/0"]
}
'''


def test_deleting_a_resource_is_reported():
    """The real port-80 failure: the rule was removed outright, which scans
    clean because the thing that raised the finding is gone."""
    corrected = SG_ORIGINAL.replace('''resource "aws_security_group_rule" "http_from_internet" {
  type        = "ingress"
  from_port   = 80
  cidr_blocks = ["0.0.0.0/0"]
}
''', "# Plaintext HTTP is not exposed.\n")

    assert handler._find_dropped_resources(SG_ORIGINAL, corrected, "terraform") == [
        "aws_security_group_rule.http_from_internet"
    ]


def test_renaming_a_resource_is_not_treated_as_a_deletion():
    """The real NodePort fix renamed nodeport_from_internet ->
    nodeport_from_admin while rescoping its CIDR. That is a delete plus an add
    in diff terms, but nothing was actually dropped."""
    corrected = SG_ORIGINAL.replace(
        '"nodeport_from_internet"', '"nodeport_from_admin"'
    ).replace('from_port   = 30000\n  cidr_blocks = ["0.0.0.0/0"]',
              'from_port   = 30000\n  cidr_blocks = var.admin_cidrs')

    assert handler._find_dropped_resources(SG_ORIGINAL, corrected, "terraform") == []


def test_tightening_a_resource_in_place_is_not_a_deletion():
    corrected = SG_ORIGINAL.replace('cidr_blocks = ["0.0.0.0/0"]', 'cidr_blocks = ["10.0.0.0/8"]')

    assert handler._find_dropped_resources(SG_ORIGINAL, corrected, "terraform") == []


def test_adding_a_resource_is_not_a_deletion():
    corrected = SG_ORIGINAL + '\nresource "aws_flow_log" "vpc" {\n}\n'

    assert handler._find_dropped_resources(SG_ORIGINAL, corrected, "terraform") == []


# ---------- deletion gate: Kubernetes ----------

# Shaped like PugetScope's k8s/: a Deployment whose pod template has its own
# nested metadata, a Service, and a RoleBinding whose `kind:` lines under
# subjects/roleRef must not be mistaken for documents of their own.
K8S_ORIGINAL = """apiVersion: apps/v1
kind: Deployment
metadata:
  labels:
    app: web
    name: not-the-name
  name: web
  namespace: pugetscope
spec:
  template:
    metadata:
      name: web-pod
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: web:1.0
          securityContext:
            privileged: true
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector:
    app: web
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: web-reader
subjects:
  - kind: ServiceAccount
    name: web
roleRef:
  kind: Role
  name: reader
"""


def test_k8s_documents_are_read_by_top_level_kind_and_metadata_name():
    """The reader is what the gate stands on, so its output is pinned: three
    documents, named from the column-0 metadata block -- not from the pod
    template's nested one, not from a `name` under labels, and with none of
    the indented `kind:` lines in the RoleBinding counted as documents."""
    assert resources.k8s_resources(K8S_ORIGINAL) == [
        ("Deployment", "web"), ("Service", "web"), ("RoleBinding", "web-reader"),
    ]


def test_k8s_deleting_a_document_is_reported():
    """Removing the Service scans clean: nothing raised a finding on it any
    more because it is gone. Same failure shape as the port-80 rule."""
    corrected = K8S_ORIGINAL.replace(
        "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n"
        "  selector:\n    app: web\n", "")
    assert "\nkind: Service\n" not in corrected

    assert handler._find_dropped_resources(K8S_ORIGINAL, corrected, "kubernetes") == [
        "Service/web"
    ]


def test_k8s_deleting_a_document_is_reported_even_when_the_regex_saw_nothing_of_it_in_hcl():
    """The reason for the dispatch: the HCL regex reads a manifest as
    containing no resources at all, so before it a whole Deployment could
    vanish and the gate would return []."""
    corrected = "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n"

    assert resources.hcl_resources(K8S_ORIGINAL) == []
    assert handler._find_dropped_resources(K8S_ORIGINAL, corrected, "kubernetes") == [
        "Deployment/web", "RoleBinding/web-reader",
    ]


def test_k8s_tightening_in_place_is_not_a_deletion():
    """The fix the 239 PugetScope findings mostly want: a securityContext
    change inside the pod spec, which touches no document boundary."""
    corrected = K8S_ORIGINAL.replace(
        "            privileged: true",
        "            privileged: false\n            runAsNonRoot: true",
    )

    assert handler._find_dropped_resources(K8S_ORIGINAL, corrected, "kubernetes") == []


def test_k8s_renaming_a_document_is_not_a_deletion():
    corrected = K8S_ORIGINAL.replace("  name: web-reader", "  name: web-read-only")

    assert handler._find_dropped_resources(K8S_ORIGINAL, corrected, "kubernetes") == []


def test_k8s_adding_a_document_is_not_a_deletion():
    corrected = K8S_ORIGINAL + "---\napiVersion: v1\nkind: NetworkPolicy\nmetadata:\n  name: deny-all\n"

    assert handler._find_dropped_resources(K8S_ORIGINAL, corrected, "kubernetes") == []


def test_k8s_reader_holds_on_a_helm_template():
    """Why this is not a YAML parser: a chart template is not valid YAML
    until rendered, but its `kind:` and `metadata:` still sit at column 0,
    and a name only has to be stable between the two versions."""
    template = """{{- if .Values.enabled }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "web.fullname" . }}
  labels:
    {{- include "web.labels" . | nindent 4 }}
spec:
  replicas: {{ .Values.replicaCount }}
{{- end }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ include "web.fullname" . }}
"""
    assert resources.k8s_resources(template) == [
        ("Deployment", '{{ include "web.fullname" . }}'),
        ("Service", '{{ include "web.fullname" . }}'),
    ]
    dropped = handler._find_dropped_resources(
        template, template.split("---")[0], "helm")
    assert dropped == ['Service/{{ include "web.fullname" . }}']


def test_k8s_document_without_a_kind_is_not_a_resource():
    """A values file, or a trailing comment after the last `---`, is not a
    manifest; deleting it is not a deleted resource."""
    with_trailer = K8S_ORIGINAL + "---\n# end of file\n"

    assert handler._find_dropped_resources(with_trailer, K8S_ORIGINAL, "kubernetes") == []


def test_k8s_reader_holds_on_crlf_manifests():
    """A snapshot is the file as the repository holds it, and a repository
    committed from Windows holds `---\\r\\n`. The line anchors have to see
    through the \\r or every document after the first is folded into it."""
    crlf = K8S_ORIGINAL.replace("\n", "\r\n")

    assert resources.k8s_resources(crlf) == resources.k8s_resources(K8S_ORIGINAL)


def test_unknown_target_type_is_refused_rather_than_passed():
    """multi-iac-spec §4: a language with no structural guard must not reach
    remediation. Refusing here is what makes the scanner's admission list
    the only place a language can be enabled."""
    with pytest.raises(ValueError, match="dockerfile"):
        handler._find_dropped_resources("a", "b", "dockerfile")


# ---------- deletion gate: ARM ----------

# A storage account with a child blobServices, plus an NSG. The child is the
# shape the reader has to recurse into: it carries its own `type` under the
# parent's own `resources`.
ARM_ORIGINAL = json.dumps({
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "resources": [
        {
            "type": "Microsoft.Storage/storageAccounts",
            "apiVersion": "2021-09-01",
            "name": "[parameters('storageAccountName')]",
            "properties": {"supportsHttpsTrafficOnly": False},
            "resources": [
                {"type": "blobServices", "apiVersion": "2021-09-01", "name": "default"},
            ],
        },
        {
            "type": "Microsoft.Network/networkSecurityGroups",
            "apiVersion": "2021-05-01",
            "name": "nsg-open",
        },
    ],
}, indent=2)


def test_arm_resources_are_read_by_type_and_name_including_nested_children():
    """A child resource is declared under its parent's own `resources` and
    carries its own type. Deleting one is the same class of edit as deleting
    a top-level resource, so it has to be counted."""
    assert resources.arm_resources(ARM_ORIGINAL) == [
        ("Microsoft.Storage/storageAccounts", "[parameters('storageAccountName')]"),
        ("blobServices", "default"),
        ("Microsoft.Network/networkSecurityGroups", "nsg-open"),
    ]


def test_arm_resources_reads_the_symbolic_name_object_form_as_well_as_the_list():
    """`resources` is a list up to languageVersion 1.0 and an object keyed by
    symbolic name from 2.0. A reader that knew only the list form would see
    no resources at all in a 2.0 template -- and no resources means no
    deletions, which is the gate failing open."""
    v2 = json.dumps({
        "languageVersion": "2.0",
        "resources": {
            "stg": {"type": "Microsoft.Storage/storageAccounts", "name": "stg1"},
            "nsg": {"type": "Microsoft.Network/networkSecurityGroups", "name": "nsg1"},
        },
    })

    assert sorted(resources.arm_resources(v2)) == [
        ("Microsoft.Network/networkSecurityGroups", "nsg1"),
        ("Microsoft.Storage/storageAccounts", "stg1"),
    ]


def test_an_arm_fix_that_deletes_a_resource_is_held():
    corrected = json.dumps({
        "resources": [
            {"type": "Microsoft.Storage/storageAccounts", "name": "[parameters('storageAccountName')]",
             "resources": [{"type": "blobServices", "name": "default"}]},
        ],
    })

    dropped = handler._find_dropped_resources(ARM_ORIGINAL, corrected, "arm")

    assert dropped == ["Microsoft.Network/networkSecurityGroups/nsg-open"]


def test_an_arm_address_is_reported_with_slashes_not_dots():
    """An ARM type already contains dots, so a dot join would read as part of
    the type rather than as the separator before the name."""
    corrected = json.dumps({"resources": []})

    dropped = handler._find_dropped_resources(ARM_ORIGINAL, corrected, "arm")

    assert "Microsoft.Storage/storageAccounts/[parameters('storageAccountName')]" in dropped


def test_arm_tightening_a_property_in_place_is_not_a_deletion():
    """The edit this gate must not block: the same resources, one property
    corrected."""
    corrected = ARM_ORIGINAL.replace('"supportsHttpsTrafficOnly": false',
                                     '"supportsHttpsTrafficOnly": true')

    assert handler._find_dropped_resources(ARM_ORIGINAL, corrected, "arm") == []


def test_arm_renaming_a_resource_is_not_a_deletion():
    """Compared per type, not per address, so a rename is a delete plus an
    add of the same type and the count does not fall."""
    corrected = ARM_ORIGINAL.replace('"nsg-open"', '"nsg-admin-only"')

    assert handler._find_dropped_resources(ARM_ORIGINAL, corrected, "arm") == []


def test_an_arm_template_that_does_not_parse_refuses_rather_than_reporting_no_deletions():
    """Returning [] for a file nobody could read is the gate failing open:
    "nothing was deleted" is exactly what a reviewer would be told. Raising
    costs the one finding an error and never a scanner-verified badge."""
    with pytest.raises(ValueError, match="did not parse"):
        handler._find_dropped_resources(ARM_ORIGINAL, '{"resources": [', "arm")


# ---------- deletion gate: Bicep ----------

BICEP_ORIGINAL = """param location string = 'eastus'

resource stg 'Microsoft.Storage/storageAccounts@2021-09-01' = {
  name: 'stgmeasured'
  location: location
  properties: {
    supportsHttpsTrafficOnly: false
  }
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2021-05-01' = {
  name: 'nsg-open'
  location: location
}

module networking 'modules/net.bicep' = {
  name: 'networking'
}
"""


def test_a_bicep_fix_that_deletes_a_resource_is_held():
    corrected = BICEP_ORIGINAL.replace("""
resource nsg 'Microsoft.Network/networkSecurityGroups@2021-05-01' = {
  name: 'nsg-open'
  location: location
}
""", "")

    dropped = handler._find_dropped_resources(BICEP_ORIGINAL, corrected, "bicep")

    assert dropped == ["Microsoft.Network/networkSecurityGroups/nsg"]


def test_a_bicep_fix_that_deletes_a_module_is_held():
    """A module deploys a whole sub-template, so dropping one is more of this
    gate's business than dropping a single resource, not less."""
    corrected = BICEP_ORIGINAL.replace("""
module networking 'modules/net.bicep' = {
  name: 'networking'
}
""", "")

    assert handler._find_dropped_resources(BICEP_ORIGINAL, corrected, "bicep") == \
        ["module/networking"]


def test_bicep_reads_conditional_and_loop_and_existing_declarations():
    """All three put something between the closing quote and the brace, or a
    keyword before the quote. The regex stops at the quote so none of them
    has to be enumerated -- but a declaration it failed to see would be a
    resource that could be deleted for free."""
    content = """resource conditional 'Microsoft.Storage/storageAccounts@2021-09-01' = if (deploy) {
  name: 'a'
}
resource looped 'Microsoft.Storage/storageAccounts@2021-09-01' = [for i in range(0, 3): {
  name: 'b${i}'
}]
resource existingKv 'Microsoft.KeyVault/vaults@2021-06-01' existing = {
  name: 'kv'
}
"""

    assert resources.bicep_resources(content) == [
        ("Microsoft.Storage/storageAccounts", "conditional"),
        ("Microsoft.Storage/storageAccounts", "looped"),
        ("Microsoft.KeyVault/vaults", "existingKv"),
    ]


def test_bicep_tightening_a_property_in_place_is_not_a_deletion():
    corrected = BICEP_ORIGINAL.replace("supportsHttpsTrafficOnly: false",
                                       "supportsHttpsTrafficOnly: true")

    assert handler._find_dropped_resources(BICEP_ORIGINAL, corrected, "bicep") == []


def test_bicep_reader_holds_on_crlf_files():
    """Same reason as the Kubernetes reader: a snapshot is the file as the
    repository holds it, and a repository committed from Windows holds \\r\\n."""
    crlf = BICEP_ORIGINAL.replace("\n", "\r\n")

    assert resources.bicep_resources(crlf) == resources.bicep_resources(BICEP_ORIGINAL)


# ---------- deletion gate: CloudFormation ----------

# A bucket and a security group, in the YAML syntax and with the short-form
# intrinsics a hand-written template actually uses. The listener is the shape
# the reader has to NOT count: its `DefaultActions` carries a nested `Type:`
# that is not a resource type.
CFN_YAML_ORIGINAL = """AWSTemplateFormatVersion: '2010-09-09'
Description: sample

Parameters:
  VpcId:
    Type: AWS::EC2::VPC::Id

Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub '${AWS::StackName}-logs'
      PublicAccessBlockConfiguration:
        BlockPublicAcls: false

  OpenGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: open
      VpcId: !Ref VpcId
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0

  Listener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Port: 80
      DefaultActions:
        - Type: forward
          TargetGroupArn: !Ref TargetGroup

Outputs:
  BucketArn:
    Value: !GetAtt LogsBucket.Arn
"""


def test_cfn_yaml_resources_are_read_by_type_and_logical_id():
    assert resources.cfn_resources(CFN_YAML_ORIGINAL) == [
        ("AWS::S3::Bucket", "LogsBucket"),
        ("AWS::EC2::SecurityGroup", "OpenGroup"),
        ("AWS::ElasticLoadBalancingV2::Listener", "Listener"),
    ]


def test_cfn_a_nested_type_property_is_not_a_resource():
    """`DefaultActions: - Type: forward` is a property of the listener, not a
    fourth resource. A reader matching `Type:` at any depth would count it,
    and the inflated before-count would then make an unrelated fix look like
    a deletion."""
    types = [t for t, _ in resources.cfn_resources(CFN_YAML_ORIGINAL)]

    assert "forward" not in types
    assert len(types) == 3


def test_cfn_sections_other_than_resources_are_not_resources():
    """`Parameters:` holds a `Type: AWS::EC2::VPC::Id` at the same shape a
    resource has, and `Outputs:` follows the block. Only the top-level
    `Resources:` mapping counts."""
    ids = [n for _, n in resources.cfn_resources(CFN_YAML_ORIGINAL)]

    assert "VpcId" not in ids
    assert "BucketArn" not in ids


def test_cfn_yaml_deleting_a_resource_is_reported():
    corrected = CFN_YAML_ORIGINAL.replace("""  OpenGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: open
      VpcId: !Ref VpcId
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0

""", "")

    assert handler._find_dropped_resources(CFN_YAML_ORIGINAL, corrected,
                                           "cloudformation") == [
        "AWS::EC2::SecurityGroup/OpenGroup"]


def test_cfn_yaml_tightening_a_property_in_place_is_not_a_deletion():
    """The fix this gate must let through: the CIDR is scoped, every resource
    still stands."""
    corrected = CFN_YAML_ORIGINAL.replace("CidrIp: 0.0.0.0/0",
                                          "CidrIp: 10.0.0.0/8")

    assert handler._find_dropped_resources(CFN_YAML_ORIGINAL, corrected,
                                           "cloudformation") == []


def test_cfn_renaming_a_resource_is_not_a_deletion():
    """Same as Terraform's and Bicep's: the comparison is per type, so a
    rename is a delete plus an add and nets to nothing."""
    corrected = CFN_YAML_ORIGINAL.replace("OpenGroup:", "AdminGroup:")

    assert handler._find_dropped_resources(CFN_YAML_ORIGINAL, corrected,
                                           "cloudformation") == []


def test_cfn_reader_holds_on_crlf_templates():
    """Same reason as every other reader here: a snapshot is the file as the
    repository holds it."""
    crlf = CFN_YAML_ORIGINAL.replace("\n", "\r\n")

    assert resources.cfn_resources(crlf) == resources.cfn_resources(CFN_YAML_ORIGINAL)


def test_cfn_a_resource_with_no_readable_type_still_counts():
    """Under an empty type, as the Kubernetes reader counts a document whose
    name it cannot read. The alternative is that deleting a malformed
    resource is free."""
    template = "Resources:\n  Mystery:\n    Properties:\n      Foo: bar\n"

    assert resources.cfn_resources(template) == [("", "Mystery")]


def test_cfn_flow_style_resources_raises_rather_than_reading_none():
    """A line-based reader cannot see into `Resources: {A: {Type: ...}}`, and
    "no resources found" is indistinguishable from "this fix deletes
    nothing". Rare, valid, and exactly the shape that would make the gate
    pass on a template it never read."""
    with pytest.raises(ValueError, match="flow style"):
        resources.cfn_resources("Resources: {Bucket: {Type: AWS::S3::Bucket}}\n")


def test_cfn_a_template_with_no_resources_section_is_not_an_error():
    """Distinct from the flow-style case: there is nothing to see, rather
    than something this reader cannot see. Both versions return nothing, so
    no deletion can hide here."""
    assert resources.cfn_resources("Outputs:\n  A:\n    Value: 1\n") == []


CFN_JSON_ORIGINAL = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "LogsBucket": {"Type": "AWS::S3::Bucket",
                       "Properties": {"BucketName": "logs"}},
        "OpenGroup": {"Type": "AWS::EC2::SecurityGroup",
                      "Properties": {"GroupDescription": "open"}},
    },
    "Outputs": {"BucketArn": {"Value": {"Ref": "LogsBucket"}}},
}, indent=2)


def test_cfn_json_syntax_is_read_by_the_same_reader():
    """A template is YAML or JSON and both are target_type `cloudformation`,
    so the reader sniffs the content rather than being told."""
    assert resources.cfn_resources(CFN_JSON_ORIGINAL) == [
        ("AWS::S3::Bucket", "LogsBucket"),
        ("AWS::EC2::SecurityGroup", "OpenGroup"),
    ]


def test_cfn_json_deleting_a_resource_is_reported():
    doc = json.loads(CFN_JSON_ORIGINAL)
    del doc["Resources"]["OpenGroup"]

    assert handler._find_dropped_resources(
        CFN_JSON_ORIGINAL, json.dumps(doc, indent=2), "cloudformation") == [
        "AWS::EC2::SecurityGroup/OpenGroup"]


def test_cfn_json_that_does_not_parse_raises_rather_than_passing():
    """ARM's reasoning exactly: an empty list means "this fix deletes
    nothing", and handing that verdict to a file nobody could read is the
    gate failing open."""
    with pytest.raises(ValueError, match="did not parse"):
        resources.cfn_resources('{"Resources": {')


def test_cfn_sam_transform_is_read_without_expanding_it():
    """A SAM function is one declaration under the same `Resources:` key, so
    the reader needs nothing added -- and must not count what the transform
    would expand it into, or every SAM fix would look like a deletion."""
    template = """Transform: AWS::Serverless-2016-10-31
Resources:
  Api:
    Type: AWS::Serverless::Function
    Properties:
      Runtime: python3.13
"""

    assert resources.cfn_resources(template) == [
        ("AWS::Serverless::Function", "Api")]


def _run_one_finding(mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, payload,
                     scan_response=None):
    """Drives handler() over a single mapped finding with a canned model reply.

    scan_response overrides what the mocked iac-scanner returns for the
    self-check; it defaults to the fixture's captured clean-fix rescan."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = {**next(f for f in before["findings"]
                      if f["rule_id"] == "AWS-0132"),
               "status": "mapped"}

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [finding]},
        {"Items": before["findings"]},
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(payload)
    rescan = after if scan_response is None else scan_response
    mock_lambda_client.invoke.return_value = {
        "Payload": SimpleNamespace(read=lambda: json.dumps(rescan).encode())
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)
    return result, mock_table


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_declared_assumptions_force_human_review_despite_a_clean_rescan(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The port-80 class of failure: the scanner is satisfied, but the fix
    rests on a claim about the wider system that nobody has checked."""
    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added a default SSE configuration.",
            "assumptions": ["Assumes certificate issuance does not use ACME HTTP-01."],
        },
    )

    assert result["fix_proposed_count"] == 0
    assert result["needs_human_only_count"] == 1

    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "needs-human-only"
    assert written[":pf"]["self_check_passed"] is False
    assert written[":pf"]["assumptions"]
    # The rescan still ran and its verdict is preserved for the reviewer.
    assert written[":pf"]["cleared"] is True


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_no_assumptions_and_no_deletions_still_passes(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The gates must not swallow legitimately clean fixes."""
    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added a default SSE configuration.",
            "assumptions": [],
        },
    )

    assert result["fix_proposed_count"] == 1
    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "fix-proposed"
    assert written[":pf"]["self_check_passed"] is True
    assert written[":pf"]["dropped_resources"] == []
    assert written[":pf"]["assumptions"] == []
    assert written[":pf"]["required_elsewhere"] == []


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_work_required_elsewhere_forces_human_review_despite_a_clean_rescan(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The Lambda CMK class of failure: the fix is complete in its file and
    scans clean, but a role defined elsewhere must be granted the new key or
    the function fails. Not an assumption, and held all the same."""
    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added a default SSE configuration.",
            "assumptions": [],
            "required_elsewhere": ["Grant the readers' roles kms:Decrypt on the new key."],
        },
    )

    assert result["fix_proposed_count"] == 0
    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "needs-human-only"
    assert written[":pf"]["self_check_passed"] is False
    assert written[":pf"]["required_elsewhere"] == ["Grant the readers' roles kms:Decrypt on the new key."]
    assert written[":pf"]["assumptions"] == []
    assert written[":pf"]["cleared"] is True


def test_the_prompt_asks_for_work_required_elsewhere():
    prompt_schema = handler.REMEDIATION_OUTPUT_SCHEMA
    assert "required_elsewhere" in prompt_schema["required"]


def test_the_prompt_keeps_loud_deploy_failures_out_of_required_elsewhere():
    """Given "a value every deployment must now supply" as an example, the
    model listed every new no-default parameter, and held correct fixes
    whose only gap stops the deploy before it changes anything."""
    with patch.object(handler, "_get_anthropic_client") as mock_get_client:
        mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
            {"corrected_file_content": "x", "rationale": "r", "assumptions": []}
        )
        handler._call_remediation_agent(_mapped("CKV_AZURE_9", 42, "f1"), "x")

    prompt = " ".join(_prompt_of(mock_get_client, 0).split())
    assert "a value every deployment must now supply" not in prompt
    assert "such as a required parameter or variable with no default" in prompt


# ---------- unparseable-fix gate ----------

# The scanner's fixture, not a copy: this is the same artifact on both sides of
# the boundary -- iac-scanner's input and remediation-agent's output --
# and a duplicate would drift the moment either side edited its own.
UNPARSEABLE_TF = (
    Path(__file__).parents[1] / "iac-scanner" / "fixtures" / "unparseable" / "main.tf"
).read_text()


def test_an_empty_rescan_reads_as_a_cleared_finding():
    """Why the gate has to exist, pinned as a test rather than left in a
    comment. _evaluate_self_check cannot tell "the fix worked" from "the
    scanner returned nothing", and it is right not to try -- scoring the
    rescan is its job, deciding whether a rescan happened is not. Delete the
    gate and this is the behaviour that takes over."""
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")

    passed, new_findings, cleared = handler._evaluate_self_check(finding, [], _pairs(before))

    assert passed is True
    assert cleared is True
    assert new_findings == []


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_an_unparseable_fix_is_never_scored_as_a_pass(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The false pass, end to end. The model returns a file whose brace it
    dropped; the scanner parses nothing, so it reports nothing. Without the
    gate the test above shows exactly what happens next: fix-proposed, with a
    self-check badge on a file that is not valid Terraform."""
    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": UNPARSEABLE_TF,
            "rationale": "Narrowed the SSH ingress CIDR to the VPC range.",
            "assumptions": [],
        },
        scan_response={"findings": [], "scan_errors": ["main.tf"]},
    )

    assert result["fix_proposed_count"] == 0
    assert result["needs_human_only_count"] == 1

    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":status"] == "needs-human-only"
    assert written[":pf"]["self_check_passed"] is False
    assert written[":pf"]["scan_errors"] == ["main.tf"]
    # Not "the fix missed the finding" -- nothing was checked at all, and the
    # reviewer needs those told apart.
    assert written[":pf"]["cleared"] is False
    # The diff is still written: a reviewer fixing the brace by hand wants to
    # see what the agent was attempting.
    assert written[":pf"]["diff"]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_scan_error_naming_another_path_still_blocks_the_verdict(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The self-check scratch prefix holds exactly one file, so any parse error
    the rescan reports is about the fix under test whatever path it names."""
    result, _ = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": UNPARSEABLE_TF,
            "rationale": "Narrowed the SSH ingress CIDR.",
            "assumptions": [],
        },
        scan_response={"findings": [], "scan_errors": ["modules/sg/main.tf"]},
    )

    assert result["fix_proposed_count"] == 0


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_scanner_crash_leaves_the_finding_for_a_retry(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """iac-scanner raising ScannerError surfaces as a FunctionError on
    the invoke. Nothing was learned about this fix, so the finding must not be
    written at all -- it stays "mapped" and a re-run picks it up again."""
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = {**next(f for f in before["findings"]
                      if f["rule_id"] == "AWS-0132"),
               "status": "mapped"}

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Added a default SSE configuration.",
        "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = {
        "FunctionError": "Unhandled",
        "Payload": SimpleNamespace(read=lambda: json.dumps(
            {"errorType": "ScannerError", "errorMessage": "trivy produced no output (exit 126)"}
        ).encode()),
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result["error_count"] == 1
    assert result["fix_proposed_count"] == 0
    assert result["needs_human_only_count"] == 0
    mock_table.update_item.assert_not_called()


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_response_without_scan_errors_is_not_treated_as_a_failure(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Backwards compatibility with scanner responses predating the field --
    absent means "none reported", not "unknown, fail closed". Failing closed
    here would reject every fix until the scanner Lambda was redeployed.

    The fixtures were re-captured after the field existed, so the old shape
    is made here by dropping it."""
    after = {k: v for k, v in _load_fixture("s3-bucket-encryption", "after").items() if k != "scan_errors"}
    assert "scan_errors" not in after

    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        {
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added a default SSE configuration.",
            "assumptions": [],
        },
        scan_response=after,
    )

    assert result["fix_proposed_count"] == 1
    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":pf"]["scan_errors"] == []


# ---------- _compute_diff ----------

def test_compute_diff_matches_fixture_after_content():
    before_content = _read_fixture_tf("s3-bucket-encryption", "before")
    after_content = _read_fixture_tf("s3-bucket-encryption", "after")

    diff_text = handler._compute_diff(before_content, after_content, "main.tf")

    assert "a/main.tf" in diff_text
    assert "b/main.tf" in diff_text
    assert "+resource \"aws_s3_bucket_server_side_encryption_configuration\" \"data\"" in diff_text


@pytest.mark.parametrize("before, after", [
    ('{\n  "a": 1\n}\n', '{"a": 1, "b": 2}'),      # fix drops the final newline
    ('{"a": 1}', '{"a": 1, "b": 2}'),              # neither side has one
    ('{"a": 1}', '{\n  "a": 1\n}\n'),              # fix adds one
])
def test_compute_diff_applies_when_a_side_has_no_final_newline(tmp_path, before, after):
    """difflib leaves the last line unterminated, so the next diff line ran
    into it: a fix that minified a .tf.json gave a diff nothing could apply
    (fix eval, 2026-11-25)."""
    import subprocess
    (tmp_path / "main.tf.json").write_bytes(before.encode())
    diff_text = handler._compute_diff(before, after, "main.tf.json")
    p = subprocess.run(["git", "apply", "-"], cwd=tmp_path, input=diff_text.encode(),
                       capture_output=True)
    assert p.returncode == 0, p.stderr
    assert (tmp_path / "main.tf.json").read_bytes() == after.encode()


# ---------- handler() end to end ----------

def _fake_anthropic_response(payload_dict):
    return SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps(payload_dict))])


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_handler_marks_fix_proposed_on_clean_self_check(mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client):
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    finding = {**finding, "status": "mapped"}

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [finding]},          # _query_open_findings
        {"Items": before["findings"]}, # _query_baseline_pairs
    ]
    mock_dynamodb.Table.return_value = mock_table

    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }

    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Added a default SSE configuration for the bucket.",
    })

    mock_lambda_client.invoke.return_value = {
        "Payload": SimpleNamespace(read=lambda: json.dumps(after).encode())
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result == {
        "pr_id": "fixture-s3-enc-before",
        "fix_proposed_count": 1,
        "needs_human_only_count": 0,
        "superseded_count": 0,
        "not_drafted_count": 0,
        "error_count": 0,
        "remaining": 0,
    }

    mock_s3.put_object.assert_called_once()
    put_kwargs = mock_s3.put_object.call_args.kwargs
    assert put_kwargs["Key"] == f"fixes/fixture-s3-enc-before/{finding['finding_id']}/main.tf"

    mock_table.update_item.assert_called_once()
    update_kwargs = mock_table.update_item.call_args.kwargs
    assert update_kwargs["ExpressionAttributeValues"][":status"] == "fix-proposed"
    proposed_fix = update_kwargs["ExpressionAttributeValues"][":pf"]
    assert proposed_fix["self_check_passed"] is True
    assert proposed_fix["self_check_new_findings"] == []
    assert proposed_fix["cleared"] is True


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_handler_marks_needs_human_only_when_fix_does_not_clear_finding(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = next(f for f in before["findings"] if f["rule_id"] == "AWS-0132")
    finding = {**finding, "status": "mapped"}

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [finding]},
        {"Items": before["findings"]},
    ]
    mock_dynamodb.Table.return_value = mock_table

    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }

    # LLM "fix" that changes nothing meaningful -- self-check should catch it.
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "before"),
        "rationale": "No-op.",
    })

    # Rescan comes back identical to the original baseline.
    mock_lambda_client.invoke.return_value = {
        "Payload": SimpleNamespace(read=lambda: json.dumps(before).encode())
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result == {
        "pr_id": "fixture-s3-enc-before",
        "fix_proposed_count": 0,
        "needs_human_only_count": 1,
        "superseded_count": 0,
        "not_drafted_count": 0,
        "error_count": 0,
        "remaining": 0,
    }

    update_kwargs = mock_table.update_item.call_args.kwargs
    assert update_kwargs["ExpressionAttributeValues"][":status"] == "needs-human-only"
    assert update_kwargs["ExpressionAttributeValues"][":pf"]["self_check_passed"] is False
    assert update_kwargs["ExpressionAttributeValues"][":pf"]["cleared"] is False


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_handler_isolates_a_failing_finding_and_keeps_going(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """One finding blowing up must not abandon the rest of the file, and the
    failed finding must keep status "mapped" so a re-run retries it.

    The failure is injected into the model call rather than the snapshot read:
    the snapshot is now read once per file, so a failure there is the file's
    and takes every finding on it down (covered separately below)."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    pair = [
        {**next(f for f in before["findings"] if f["rule_id"] == "AWS-0132"),
         "status": "mapped"},
        {**next(f for f in before["findings"] if f["rule_id"] != "AWS-0132"),
         "status": "mapped"},
    ]
    # Remediation order is deterministic, so which one gets the failing call is
    # too -- derived here rather than assumed.
    first, second = sorted(pair, key=handler._remediation_order)

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": pair},               # _query_open_findings
        {"Items": before["findings"]}, # _chain_root's findings-on-file query
    ]
    mock_dynamodb.Table.return_value = mock_table

    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }

    mock_get_client.return_value.messages.create.side_effect = [
        RuntimeError("Anthropic 500"),
        _fake_anthropic_response({
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added a default SSE configuration for the bucket.",
            "assumptions": [],
        }),
    ]
    mock_lambda_client.invoke.return_value = {
        "Payload": SimpleNamespace(read=lambda: json.dumps(after).encode())
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result == {
        "pr_id": "fixture-s3-enc-before",
        "fix_proposed_count": 1,
        "needs_human_only_count": 0,
        "superseded_count": 0,
        "not_drafted_count": 0,
        "error_count": 1,
        "remaining": 0,
    }
    # Only the surviving finding got written back -- the failed one is untouched.
    mock_table.update_item.assert_called_once()
    assert mock_table.update_item.call_args.kwargs["Key"]["sk"] == second["sk"]
    # The failed finding never joined the chain, so the survivor was still
    # drafted against the pristine file.
    written = mock_table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert written[":pf"]["applies_after"] == []
    assert first["sk"] != second["sk"]


# ---------- per-file chaining ----------

# Marks the fix the s3-bucket-encryption fixture applies. Present in after/,
# absent from before/ -- which matters because before/ is a literal substring
# of after/, so "is the base content in this prompt" cannot tell the two apart.
SSE_MARKER = "aws_s3_bucket_server_side_encryption_configuration"

LOGGING_RULE = "AWS-0089"

SUPPRESSION_LINE = "#tfsec:ignore:aws-s3-enable-bucket-encryption"


def _mapped(rule_id, line_start, finding_id, file="main.tf", source="trivy"):
    return {
        "pk": "PR#chain-1", "sk": f"FINDING#{finding_id}", "finding_id": finding_id,
        "file": file, "source": source, "rule_id": rule_id,
        "line_range": [line_start, line_start], "severity": "HIGH", "status": "mapped",
        # A mapped finding always carries its controls; a stale fix's
        # finding goes back to mapped because of them (_reopened_status).
        "control_mappings": [{"framework": "CIS-AWS-1.4", "control_id": "2.1.1"}],
    }


def _scan_reply(scan_response):
    """One mocked iac-scanner invocation result."""
    body = json.dumps(scan_response).encode()
    return {"Payload": SimpleNamespace(read=lambda: body)}


def _prompt_of(mock_get_client, call_index):
    call = mock_get_client.return_value.messages.create.call_args_list[call_index]
    return call.kwargs["messages"][0]["content"]


def _written(mock_table, call_index):
    return mock_table.update_item.call_args_list[call_index].kwargs["ExpressionAttributeValues"]


def _encryption_then_logging():
    """Two findings on one file, in the order the chain will process them."""
    return sorted(
        [_mapped("AWS-0132", 1, "f1"),
         _mapped(LOGGING_RULE, 2, "f2")],
        key=handler._remediation_order,
    )


def test_findings_are_grouped_by_file_and_ordered_by_position():
    """The order fixes which fix each later fix is drafted on, so identical
    inputs must always produce the identical chain."""
    findings = [
        _mapped("c", 9, "f3"), _mapped("a", 1, "f1", file="b.tf"),
        _mapped("b", 2, "f2"), _mapped("d", 1, "f4"),
    ]

    grouped = list(handler._group_by_file(findings))

    assert [f for f, _ in grouped] == ["b.tf", "main.tf"]
    assert [g["finding_id"] for g in grouped[1][1]] == ["f4", "f2", "f3"]


def test_ordering_survives_a_null_line_range():
    """A rule that names a file rather than a line still has to sort somewhere
    deterministic instead of raising."""
    unpositioned = {**_mapped("x", None, "f9"), "line_range": [None, None]}

    assert handler._remediation_order(unpositioned)[1] == 0


def test_the_most_severe_findings_in_a_file_are_drafted_first():
    """The draft budget runs out in this order. By position, then scanner,
    the LOW checkov finding came before the MEDIUM trivy one on the same line
    and took its place (regress-20261221-1117-*, AWS-0077)."""
    def at(rule, line, fid, severity, source="trivy"):
        return {**_mapped(rule, line, fid), "severity": severity, "source": source}

    findings = [
        at("CKV_AWS_118", 1, "low", "LOW", "checkov"),
        at("AWS-0077", 1, "medium", "MEDIUM"),
        at("X", 1, "none", None),
        at("Y", 1, "info", "INFO"),
        at("AWS-0107", 40, "critical", "CRITICAL"),
        at("AWS-0086", 30, "high-late", "HIGH"),
        at("AWS-0087", 20, "high-early", "HIGH"),
    ]

    [(_, ordered)] = handler._group_by_file(findings)

    # Within one severity, position in the file as before; INFO and unrated last.
    assert [f["finding_id"] for f in ordered] == [
        "critical", "high-early", "high-late", "medium", "low", "none", "info"]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_each_fix_is_drafted_against_the_previous_accepted_fix(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The point of the change. Two findings on one file used to produce two
    whole-file rewrites of the same lines, both rooted at the pristine
    snapshot, so approving both was a guaranteed conflict."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    second_fix = first_fix + '\nresource "aws_s3_bucket_logging" "added_second" {}\n'
    # What the scanner reports once the logging fix lands too.
    after_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}

    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": first_fix,
                                  "rationale": "Added SSE.", "assumptions": []}),
        _fake_anthropic_response({"corrected_file_content": second_fix,
                                  "rationale": "Added logging.", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply(after), _scan_reply(after_both)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 2

    # The first call saw the pristine file; the second saw the first fix's
    # output. Checked by the marker rather than by substring, since before/ is
    # itself a substring of after/.
    assert SSE_MARKER not in _prompt_of(mock_get_client, 0)
    assert SSE_MARKER in _prompt_of(mock_get_client, 1)

    # And the second fix's diff is minimal against that base rather than
    # re-proposing the first fix's edit alongside its own.
    second_written = _written(mock_table, 1)
    assert "aws_s3_bucket_logging" in second_written[":pf"]["diff"]
    assert SSE_MARKER not in second_written[":pf"]["diff"]

    # The dependency is recorded, so a reviewer is not left to infer it --
    # and it carries a hash of the prerequisite's diff *as drafted*, which is
    # what lets review-api later tell an intact prerequisite from an edited
    # one without reconstructing any file content.
    assert _written(mock_table, 0)[":pf"]["applies_after"] == []
    assert second_written[":pf"]["applies_after"] == [{
        "finding_id": pair[0]["finding_id"],
        "diff_sha256": hashlib.sha256(
            _written(mock_table, 0)[":pf"]["diff"].encode("utf-8")
        ).hexdigest(),
    }]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_rejected_fix_does_not_become_the_base_for_the_next(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """A suppression is refused before it is ever scanned, so it was never
    shown to be a sound edit. Building on it would carry the suppression into
    every later diff in the file."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")

    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({
            "corrected_file_content": original + "\n#tfsec:ignore:aws-s3-enable-bucket-encryption\n",
            "rationale": "Intentional.", "assumptions": []}),
        _fake_anthropic_response({
            "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
            "rationale": "Added SSE.", "assumptions": []}),
    ]
    # Only the second finding reaches the scanner; the first is refused before it.
    mock_lambda_client.invoke.side_effect = [_scan_reply(after)]

    handler.handler({"pr_id": "chain-1"}, None)

    # The prompt text itself forbids suppressions by name, so the marker has to
    # be the specific directive the rejected fix added, not the bare tool name.
    assert SUPPRESSION_LINE not in _prompt_of(mock_get_client, 1)
    assert _written(mock_table, 1)[":pf"]["applies_after"] == []


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_fix_held_for_human_review_still_advances_the_chain(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The two verdicts come apart here. A fix carrying an assumption is
    needs-human-only, but the rescan proved it cleared its finding without
    introducing new ones, so it is a sound edit to build on. Gating the chain
    on the written verdict instead would return the rest of the file to
    colliding rewrites over one declared assumption."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    after_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}

    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({
            "corrected_file_content": first_fix, "rationale": "Added SSE.",
            "assumptions": ["Assumes no client requires an unencrypted read path."]}),
        _fake_anthropic_response({
            "corrected_file_content": first_fix + '\nresource "aws_s3_bucket_logging" "l" {}\n',
            "rationale": "Added logging.", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply(after), _scan_reply(after_both)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["needs_human_only_count"] == 1
    assert result["fix_proposed_count"] == 1
    assert SSE_MARKER in _prompt_of(mock_get_client, 1)
    assert _written(mock_table, 1)[":pf"]["applies_after"] == [{
        "finding_id": pair[0]["finding_id"],
        "diff_sha256": hashlib.sha256(
            _written(mock_table, 0)[":pf"]["diff"].encode("utf-8")
        ).hexdigest(),
    }]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_an_unreadable_snapshot_fails_every_finding_on_that_file(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The snapshot is read once per file now, so its failure belongs to the
    file rather than to any one finding. All of them stay "mapped"."""
    pair = [_mapped("a", 1, "f1"), _mapped("b", 2, "f2")]

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": []}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.side_effect = RuntimeError("NoSuchKey")

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["error_count"] == 2
    assert result["fix_proposed_count"] == 0
    assert result["needs_human_only_count"] == 0
    mock_table.update_item.assert_not_called()
    mock_get_client.assert_not_called()


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_finding_an_earlier_fix_already_cleared_is_marked_superseded(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Rules overlap, so one fix routinely clears more than its own finding.

    Chaining the baseline made that case score as a failure: the second
    finding's rule is already at 0 in the baseline, its rescan is also 0, and
    cleared is `rescan < baseline` -- `0 < 0` is False. A finding that is
    genuinely resolved would have been written up as a fix that failed to
    clear it, which is the opposite of the truth."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    # The first fix clears the logging rule as well as its own.
    clears_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}

    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": first_fix, "rationale": "Added SSE.", "assumptions": []}
    )
    mock_lambda_client.invoke.side_effect = [_scan_reply(clears_both)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 1
    assert result["superseded_count"] == 1
    # The regression: this must not be counted as a fix that failed.
    assert result["needs_human_only_count"] == 0

    # No second model call and no second scan -- there was nothing left to fix.
    assert mock_get_client.return_value.messages.create.call_count == 1
    assert mock_lambda_client.invoke.call_count == 1

    superseded = mock_table.update_item.call_args_list[1].kwargs
    assert superseded["Key"]["sk"] == pair[1]["sk"]
    values = superseded["ExpressionAttributeValues"]
    assert values[":status"] == "superseded"
    assert values[":by"] == pair[0]["finding_id"]
    # No proposed_fix is written: none was drafted, and its absence is what
    # makes review-api refuse an approve or edit here.
    assert ":pf" not in values


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_partially_cleared_rule_does_not_supersede(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Only a rule taken to zero supersedes. A file can hold several instances
    of one rule, and clearing one of three leaves the others firing -- that
    finding still needs its own fix."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    # Logging still fires after the first fix, so nothing is superseded.
    still_logging = after

    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": first_fix,
                                  "rationale": "Added SSE.", "assumptions": []}),
        _fake_anthropic_response({"corrected_file_content": first_fix + '\nresource "aws_s3_bucket_logging" "l" {}\n',
                                  "rationale": "Added logging.", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [
        _scan_reply(still_logging),
        _scan_reply({"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}),
    ]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["superseded_count"] == 0
    assert result["fix_proposed_count"] == 2
    assert mock_get_client.return_value.messages.create.call_count == 2


# ---------- draft budget ----------

@patch.object(handler, "MAX_DRAFTS_PER_FILE", 1)
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_findings_past_the_file_budget_are_written_not_drafted(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The backstop for a file whose fixes come one field at a time. Past the
    budget a finding is neither drafted nor left `mapped` (which would read as
    still waiting): it gets its own status and the reason, so the count spec
    §8.1 asks for -- N not drafted -- is a query, not an inference."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": first_fix, "rationale": "Added SSE.", "assumptions": []}
    )
    # Logging still fires after the first fix, so the second is a real draft.
    mock_lambda_client.invoke.side_effect = [_scan_reply(after)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 1
    assert result["not_drafted_count"] == 1
    assert result["superseded_count"] == 0
    # One model call, one scan: the budget stopped the second before either.
    assert mock_get_client.return_value.messages.create.call_count == 1
    assert mock_lambda_client.invoke.call_count == 1

    written = mock_table.update_item.call_args_list[1].kwargs
    assert written["Key"]["sk"] == pair[1]["sk"]
    values = written["ExpressionAttributeValues"]
    assert values[":status"] == "not-drafted"
    assert values[":reason"] == "file draft budget reached (1 of 1)"
    assert ":pf" not in values


@patch.object(handler, "MAX_DRAFTS_PER_FILE", 1)
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_the_budget_does_not_stop_a_supersede(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Superseded findings are free -- no model call -- and are the whole
    reason one fix per file can be enough. Checking the budget first would
    tell a finding an earlier fix already resolved that it was over budget,
    hiding the resolution. So the supersede is checked first."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    first_fix = _read_fixture_tf("s3-bucket-encryption", "after")
    clears_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}
    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": first_fix, "rationale": "Added SSE.", "assumptions": []}
    )
    mock_lambda_client.invoke.side_effect = [_scan_reply(clears_both)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 1
    assert result["superseded_count"] == 1
    assert result["not_drafted_count"] == 0


@patch.object(handler, "MAX_DRAFTS_PER_FILE", 2)
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_the_budget_spans_a_files_continuations(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """In per-file mode a continuation carries the file's counters in, and
    the drafts they count were spent on this file. Otherwise every yield
    would hand the file a fresh budget and the cap would be per invocation,
    which is not a cap on anything."""
    before = _load_fixture("s3-bucket-encryption", "before")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}

    result = handler.handler({
        "pr_id": "chain-1", "file": "main.tf",
        "fix_proposed_count": 1, "needs_human_only_count": 1,
    }, None)

    assert result["not_drafted_count"] == 2
    assert result["fix_proposed_count"] == 1     # carried, not reset
    mock_get_client.assert_not_called()


@patch.object(handler, "dynamodb")
def test_not_drafted_findings_are_queried_back_up_with_mapped_ones(mock_dynamodb):
    """A not-drafted finding is still a finding with a control and no fix.
    The next run has to see it, or the budget would be a permanent drop
    rather than a deferral."""
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": []}
    mock_dynamodb.Table.return_value = mock_table

    handler._query_open_findings("chain-1")

    kwargs = mock_table.query.call_args.kwargs
    assert "IN (:mapped, :not_drafted, :raw)" in kwargs["FilterExpression"]
    assert kwargs["ExpressionAttributeValues"][":mapped"] == "mapped"
    assert kwargs["ExpressionAttributeValues"][":not_drafted"] == "not-drafted"


# ---------- which findings are drafted (C11) ----------
#
# docs/completion.md phase 2 step 5: every finding gets a fix except those
# on rules triaged hygiene or not-fixable, control or not.

def _raw(finding_id, reason, rule_id="CKV_AWS_999"):
    record = {**_mapped(rule_id, 1, finding_id), "status": "raw", "control_mappings": []}
    if reason:
        record["unmapped_reason"] = reason
    return record


@pytest.mark.parametrize("finding, awaits", [
    (_mapped("CKV_AWS_18", 1, "m"), True),
    ({**_mapped("CKV_AWS_18", 1, "n"), "status": "not-drafted"}, True),
    (_raw("u", "unreviewed"), True),
    (_raw("c", "no-control"), True),
    (_raw("h", "hygiene"), False),
    (_raw("x", "not-fixable"), False),
    (_raw("e", None), False),      # never examined: outside the PR's files, or mapping failed
    ({**_mapped("CKV_AWS_18", 1, "p"), "status": "fix-proposed"}, False),
    ({**_mapped("CKV_AWS_18", 1, "s"), "status": "superseded"}, False),
], ids=["mapped", "not-drafted", "unreviewed", "no-control", "hygiene", "not-fixable",
        "unexamined", "has-a-fix", "superseded"])
def test_what_awaits_a_fix(finding, awaits):
    assert handler._awaits_fix(finding) is awaits


@patch.object(handler, "dynamodb")
def test_the_query_returns_raw_findings_only_where_the_rule_allows(mock_dynamodb):
    """The filter reads every status that could qualify; the rule is
    applied in code, so it is stated once."""
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [
        _mapped("CKV_AWS_18", 1, "m"), _raw("u", "unreviewed"), _raw("h", "hygiene"), _raw("e", None)]}
    mock_dynamodb.Table.return_value = mock_table

    found = handler._query_open_findings("chain-1")

    assert [f["finding_id"] for f in found] == ["m", "u"]
    assert mock_table.query.call_args.kwargs["ExpressionAttributeValues"][":raw"] == "raw"


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_raw_finding_is_drafted_like_a_mapped_one(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """No control, so no "mapped control" line; the scanner's own title and
    description say what to fix."""
    finding = {**_raw("u", "unreviewed", rule_id="CKV_AWS_7"), "title": "Ensure rotation"}
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": [finding]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A)
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ROTATED_AT_B, "rationale": "Rotate.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply({"findings": []})

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    prompt = _prompt_of(mock_get_client, 0)
    assert "title: Ensure rotation" in prompt and "mapped control:" not in prompt
    assert result["fix_proposed_count"] == 1


@pytest.mark.parametrize("reason, redrafted", [("unreviewed", True), ("hygiene", False)])
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_stale_fix_with_no_control_goes_back_to_raw(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, reason, redrafted
):
    """Not to mapped: it never had a control, and mapped would say it did.
    Raw keeps its reason, so it is redrafted only if its rule still allows
    it -- a rule triaged hygiene since the first draft leaves it raw."""
    stale = {**_kms_fix(), "control_mappings": [], "unmapped_reason": reason}
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": []}, {"Items": [stale]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A + ALIAS)
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ROTATED_AT_B, "rationale": "Rotate.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply({"findings": []})

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    reopen = mock_table.update_item.call_args_list[0].kwargs
    assert reopen["ExpressionAttributeValues"][":reopened"] == "raw"
    assert mock_get_client.return_value.messages.create.called is redrafted
    assert result["fix_proposed_count"] == (1 if redrafted else 0)


# ---------- chain root: where a file's chain starts ----------

ACCEPTED_DIFF = "--- a/main.tf\n+++ b/main.tf\n@@ -1 +1 @@\n-old\n+accepted\n"
ACCEPTED_CONTENT = "accepted\n"


def _accepted(finding_id, applies_after=(), status="resolved", base=ACCEPTED_CONTENT):
    """An accepted fix drafted on `base`. The tests below return
    ACCEPTED_CONTENT for every S3 read, the snapshot included, so by default
    the fix is current; a fix drafted on anything else is stale and is
    reopened rather than rooted on."""
    return {
        **_mapped("AWS-0132", 1, finding_id),
        "status": status,
        "proposed_fix": {"diff": ACCEPTED_DIFF, "applies_after": list(applies_after),
                         "base_sha256": handler._content_sha256(base) if base else None},
    }


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_chain_roots_at_the_last_accepted_fix_not_the_snapshot(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """After a reviewer accepts f1, a reopened f2 returned to mapped must be
    redrafted on top of f1's content -- the edited content, if it was edited.
    Rooting at the snapshot would redraft f2 against a file with no f1 in it,
    and it would collide with f1 on application: the original problem."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    accepted = _accepted("f1")
    to_redraft = _mapped(LOGGING_RULE, 2, "f2")

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [to_redraft]},                              # mapped
        {"Items": before["findings"] + [accepted, to_redraft]},  # on file
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: ACCEPTED_CONTENT.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ACCEPTED_CONTENT + 'resource "aws_s3_bucket_logging" "l" {}\n',
        "rationale": "Added logging.", "assumptions": [],
    })
    after_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}
    mock_lambda_client.invoke.side_effect = [
        _scan_reply(after),        # rescan of the accepted root
        _scan_reply(after_both),   # self-check of f2's redraft
    ]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 1
    # The base was read from the accepted fix's content, not the snapshot.
    assert "fixes/chain-1/f1/main.tf" in [
        c.kwargs["Key"] for c in mock_s3.get_object.call_args_list
    ]  # the pristine file is also read, for the finding's flagged lines
    assert ACCEPTED_CONTENT in _prompt_of(mock_get_client, 0)
    # The root was rescanned to get its counts, then the redraft self-checked.
    assert mock_lambda_client.invoke.call_count == 2
    # And the redraft records the accepted fix as what it is built on.
    written = _written(mock_table, 0)
    assert written[":pf"]["applies_after"] == [
        {"finding_id": "f1", "diff_sha256": handler._diff_sha256(ACCEPTED_DIFF)}
    ]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_rejected_fix_is_not_a_root(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """A rejection now sets needs-human-only, so status is enough to say a
    fix is not landing. The chain starts from the snapshot as if the fix had
    never been drafted -- which is what "the chain without that fix" means."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    rejected = _accepted("f1", status="needs-human-only")
    to_redraft = _mapped("AWS-0132", 1, "f2")
    original = _read_fixture_tf("s3-bucket-encryption", "before")

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [to_redraft]},
        {"Items": before["findings"] + [rejected, to_redraft]},
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Added SSE.", "assumptions": [],
    })
    mock_lambda_client.invoke.side_effect = [_scan_reply(after)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 1
    assert mock_s3.get_object.call_args.kwargs["Key"] == "scans/chain-1/main.tf"
    assert _written(mock_table, 0)[":pf"]["applies_after"] == []
    # Rooted at the snapshot, so the base is the snapshot file's own hash.
    assert _written(mock_table, 0)[":pf"]["base_sha256"] == handler._content_sha256(original)
    # No root rescan: the snapshot's counts are already in the table.
    assert mock_lambda_client.invoke.call_count == 1


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_rule_the_accepted_root_already_cleared_is_superseded_by_it(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """cleared_by only knows about fixes drafted in this run. A rule the
    accepted chain already took to zero has to be recognised from the root's
    counts, or the finding is drafted anyway -- and it was, live: the model
    returned the file unchanged saying the rule was already satisfied, and
    the empty diff scored `cleared=False`. Two model calls, two findings
    marked as failed fixes that were in fact resolved."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    accepted = _accepted("f1")
    # The accepted fix cleared encryption. This finding is on that very rule,
    # reopened to mapped (its superseder was edited) and back for a fix.
    already_cleared = _mapped("AWS-0132", 1, "s1")

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [already_cleared]},
        {"Items": before["findings"] + [accepted, already_cleared]},
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: ACCEPTED_CONTENT.encode())}
    # The root's rescan: encryption is gone.
    mock_lambda_client.invoke.side_effect = [_scan_reply(after)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["superseded_count"] == 1
    assert result["needs_human_only_count"] == 0
    # Never drafted, never self-checked.
    mock_get_client.return_value.messages.create.assert_not_called()
    assert mock_lambda_client.invoke.call_count == 1
    values = _written(mock_table, 0)
    assert values[":status"] == "superseded"
    assert values[":by"] == "f1"


def test_the_root_is_the_accepted_fix_with_the_longest_chain():
    """applies_after is cumulative, so the longest chain has every other
    accepted fix already applied. Anything else would drop a fix."""
    with patch.object(handler, "dynamodb") as mock_dynamodb, \
            patch.object(handler, "s3") as mock_s3, \
            patch.object(handler, "_invoke_self_check", return_value=([], [])):
        mock_table = MagicMock()
        mock_table.query.return_value = {"Items": [
            _accepted("f1"),
            _accepted("f3", applies_after=[{"finding_id": "f1"}, {"finding_id": "f2"}]),
            _accepted("f2", applies_after=[{"finding_id": "f1"}]),
        ]}
        mock_dynamodb.Table.return_value = mock_table
        mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"x")}

        _, _, _, chain, _ = handler._chain_root("chain-1", "main.tf")

    assert [c["finding_id"] for c in chain] == ["f1", "f2", "f3"]
    assert mock_s3.get_object.call_args.kwargs["Key"] == "fixes/chain-1/f3/main.tf"


def test_a_chain_rooted_at_a_fix_inherits_its_base_hash():
    """The base is the snapshot the whole chain descends from, not the
    root's corrected file: it is what the PR head must still be for the
    chain's last file to be posted over it (docs/write-back-spec.md §8)."""
    root = _accepted("f1")
    root["proposed_fix"]["base_sha256"] = "snapshot-hash"
    with patch.object(handler, "dynamodb") as mock_dynamodb, \
            patch.object(handler, "s3") as mock_s3, \
            patch.object(handler, "_invoke_self_check", return_value=([], [])):
        mock_dynamodb.Table.return_value.query.return_value = {"Items": [root]}
        mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"x")}

        *_, base_sha256 = handler._chain_root("chain-1", "main.tf")

    assert base_sha256 == "snapshot-hash"


def test_a_chain_rooted_at_a_fix_from_before_base_hashes_has_none():
    with patch.object(handler, "dynamodb") as mock_dynamodb, \
            patch.object(handler, "s3") as mock_s3, \
            patch.object(handler, "_invoke_self_check", return_value=([], [])):
        mock_dynamodb.Table.return_value.query.return_value = {"Items": [_accepted("f1", base=None)]}
        mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"x")}

        *_, base_sha256 = handler._chain_root("chain-1", "main.tf")

    assert base_sha256 is None


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_an_accepted_fix_that_does_not_parse_fails_the_whole_file(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """A reviewer's edit can break the syntax, and it is now the base. Nothing
    can be drafted on a file the scanner cannot read, so every mapped finding
    on it errors out and stays mapped, rather than being drafted against a
    base that yields zero findings and scores everything as cleared."""
    before = _load_fixture("s3-bucket-encryption", "before")
    to_redraft = [_mapped("a", 1, "f2"), _mapped("b", 2, "f3")]

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": to_redraft},
        {"Items": before["findings"] + [_accepted("f1", base="broken {")] + to_redraft},
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"broken {")}
    mock_lambda_client.invoke.side_effect = [_scan_reply({"findings": [], "scan_errors": ["main.tf"]})]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["error_count"] == 2
    assert result["fix_proposed_count"] == 0
    mock_get_client.assert_not_called()
    mock_table.update_item.assert_not_called()


# ---------- pagination ----------

def test_query_all_follows_last_evaluated_key():
    """DynamoDB applies FilterExpression after the 1MB read cap, so a page can
    come back nearly empty with more matches still pending."""
    table = MagicMock()
    table.query.side_effect = [
        {"Items": [{"n": 1}], "LastEvaluatedKey": {"pk": "PR#x", "sk": "FINDING#a"}},
        {"Items": [{"n": 2}, {"n": 3}]},
    ]

    items = handler._query_all(table, KeyConditionExpression="pk = :pk")

    assert items == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert table.query.call_count == 2
    assert table.query.call_args.kwargs["ExclusiveStartKey"] == {"pk": "PR#x", "sk": "FINDING#a"}


# ---------- one file per invocation, and continuing a file across invocations ----------
#
# The pipeline's Map state (terraform/step_functions.tf) invokes the handler
# once per file, and a file with more findings than fit in one invocation is
# continued by feeding the output back in as the next input.

def _context(*remaining_ms):
    """A Lambda context whose clock reads each value in turn, then the last one."""
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.side_effect = list(remaining_ms) + [remaining_ms[-1]] * 50
    return ctx


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_file_can_be_remediated_on_its_own(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """`file` narrows the mapped-findings query to that file, so the Map
    state's iterations never touch each other's files, and the answer names
    the file so the state machine's output is readable per iteration."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = _mapped("AWS-0132", 1, "f1")

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Added SSE.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply(after)

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    mapped_query = mock_table.query.call_args_list[0].kwargs
    assert "#file = :file" in mapped_query["FilterExpression"]
    assert mapped_query["ExpressionAttributeValues"][":file"] == "main.tf"
    assert result["file"] == "main.tf"
    assert result["fix_proposed_count"] == 1
    assert result["remaining"] == 0
    assert "resume_from" not in result


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_yields_before_the_clock_runs_out_and_says_where_to_resume(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Being killed by the timeout mid-finding loses the model call in flight
    and, worse, returns nothing -- so the caller cannot tell where the chain
    got to. Stopping *before* a finding costs nothing, and the answer carries
    everything the next invocation needs."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    pair = _encryption_then_logging()

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Added SSE.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply(after)

    # Plenty of time for the first finding, not enough for a second.
    plenty = handler.FINDING_TIME_RESERVE_MS * 2
    result = handler.handler(
        {"pr_id": "chain-1", "file": "main.tf"}, _context(plenty, handler.FINDING_TIME_RESERVE_MS - 1),
    )

    assert mock_get_client.return_value.messages.create.call_count == 1
    assert result["fix_proposed_count"] == 1
    assert result["remaining"] == 1
    # The chain resumes at the fix that was verified, not at the snapshot.
    assert result["resume_from"] == pair[0]["finding_id"]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_continuation_roots_at_the_fix_it_was_told_to(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The previous invocation's output, fed back in. f1 is fix-proposed --
    not accepted, nobody has reviewed it yet -- and the chain still roots at
    it, because restarting from the snapshot would draft f2 as a competing
    rewrite of the lines f1 just changed. The counts carry over too, so the
    file's total is reported rather than this invocation's share."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    drafted = _accepted("f1", status="fix-proposed")
    to_continue = _mapped(LOGGING_RULE, 2, "f2")

    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [to_continue]},                                # mapped, on this file
        {"Items": before["findings"] + [drafted, to_continue]},  # on file
    ]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: ACCEPTED_CONTENT.encode())}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ACCEPTED_CONTENT + 'resource "aws_s3_bucket_logging" "l" {}\n',
        "rationale": "Added logging.", "assumptions": [],
    })
    after_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}
    mock_lambda_client.invoke.side_effect = [
        _scan_reply(after),        # rescan of the resumed root
        _scan_reply(after_both),   # self-check of f2
    ]

    result = handler.handler({
        "pr_id": "chain-1", "file": "main.tf", "resume_from": "f1", "remaining": 1,
        "fix_proposed_count": 1, "needs_human_only_count": 0,
        "superseded_count": 0, "error_count": 0,
    }, None)

    assert "fixes/chain-1/f1/main.tf" in [
        c.kwargs["Key"] for c in mock_s3.get_object.call_args_list
    ]  # the pristine file is also read, for the finding's flagged lines
    assert ACCEPTED_CONTENT in _prompt_of(mock_get_client, 0)
    assert _written(mock_table, 0)[":pf"]["applies_after"] == [
        {"finding_id": "f1", "diff_sha256": handler._diff_sha256(ACCEPTED_DIFF)}
    ]
    assert result["fix_proposed_count"] == 2
    assert result["remaining"] == 0
    assert "resume_from" not in result


@patch.object(handler, "dynamodb")
def test_a_continuation_names_a_fix_that_was_never_drafted(mock_dynamodb):
    """A resume point that is not a drafted fix on the file has no content to
    root at. Failing the file is right: drafting against the snapshot instead
    would silently produce the competing rewrites the chain exists to avoid."""
    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [_mapped(LOGGING_RULE, 2, "f2")]},
        {"Items": [_mapped(LOGGING_RULE, 2, "f2")]},   # no f1 on the file
    ]
    mock_dynamodb.Table.return_value = mock_table

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf", "resume_from": "f1"}, None)

    assert result["error_count"] == 1
    assert result["remaining"] == 0


def test_resume_from_needs_a_file():
    with pytest.raises(ValueError):
        handler.handler({"pr_id": "chain-1", "resume_from": "f1"}, None)


# ---------- questions: asking the repository instead of assuming ----------
#
# docs/context-agent-spec.md. The model may return `questions`; context-agent
# answers them with citations; the fix is redrafted knowing the answers.

QUESTION = "Does anything in this repository serve the bucket `data` anonymously?"


def _answered(answer, explanation="A CloudFront origin reads it with OAC.", citations=None):
    return {"question": QUESTION, "answer": answer, "explanation": explanation,
            "citations": citations if citations is not None else
            [{"file": "cdn.tf", "line_range": [12, 18], "excerpt": "origin_access_control_id ="}]}


def _questions_run(mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch,
                   first_reply, context_reply, second_reply):
    monkeypatch.setattr(handler, "CONTEXT_AGENT_FUNCTION_NAME", "ctx-fn")
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    finding = {**next(f for f in before["findings"] if f["rule_id"] == "AWS-0132"), "status": "mapped"}
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response(first_reply), _fake_anthropic_response(second_reply),
    ]
    mock_lambda_client.invoke.side_effect = [
        {"Payload": SimpleNamespace(read=lambda: json.dumps({"answers": context_reply}).encode())},
        _scan_reply(after),
    ]
    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)
    return result, mock_table


def _fix_reply(**overrides):
    reply = {
        "corrected_file_content": _read_fixture_tf("s3-bucket-encryption", "after"),
        "rationale": "Encrypted with KMS.", "assumptions": [], "questions": [],
    }
    reply.update(overrides)
    return reply


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_question_is_answered_and_the_fix_is_redrafted_on_the_answer(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch
):
    """The point of the component. The first draft asked; context-agent was
    invoked with exactly that question; the second draft saw the cited
    answer; the answered question is not an assumption, so the fix passes."""
    result, mock_table = _questions_run(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch,
        first_reply=_fix_reply(questions=[QUESTION], assumptions=[]),
        context_reply=[_answered("no")],
        second_reply=_fix_reply(),
    )

    # context-agent got the question, before the self-check scan.
    ctx_call = mock_lambda_client.invoke.call_args_list[0].kwargs
    assert ctx_call["FunctionName"] == "ctx-fn"
    assert json.loads(ctx_call["Payload"]) == {
        "pr_id": "fixture-s3-enc-before", "s3_prefix": "scans/fixture-s3-enc-before/",
        "questions": [QUESTION],
    }
    # The redraft saw the answer and its citation, verbatim.
    redraft_prompt = _prompt_of(mock_get_client, 1)
    assert f"Q: {QUESTION}" in redraft_prompt
    assert "A: no -- A CloudFront origin reads it with OAC." in redraft_prompt
    assert "[cdn.tf:12-18] origin_access_control_id =" in redraft_prompt
    assert "Draft the fix knowing this" in redraft_prompt
    # And the first draft was asked to consider questions at all.
    assert "put it in `questions`" in _prompt_of(mock_get_client, 0)

    assert result["fix_proposed_count"] == 1
    written = _written(mock_table, 0)
    assert written[":status"] == "fix-proposed"
    assert written[":pf"]["assumptions"] == []
    assert written[":pf"]["questions"] == [_answered("no")]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_an_unknown_answer_holds_the_fix_without_becoming_an_assumption(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch
):
    """'We looked and the repository does not say' is still something the
    fix may rest on, so it holds the fix like an assumption does -- but from
    the questions record, where it reads as what it is. It is not copied
    into assumptions as a question-shaped fact, even when the redraft did
    not restate it as a claim."""
    result, mock_table = _questions_run(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch,
        first_reply=_fix_reply(questions=[QUESTION]),
        context_reply=[_answered("unknown", "Nothing in the snapshot references the bucket.", citations=[])],
        second_reply=_fix_reply(),  # the redraft did not carry it as an assumption
    )

    assert result["needs_human_only_count"] == 1
    written = _written(mock_table, 0)
    assert written[":status"] == "needs-human-only"
    assert written[":pf"]["assumptions"] == []
    assert written[":pf"]["questions"][0]["answer"] == "unknown"
    assert written[":pf"]["cleared"] is True  # the scanner was satisfied; the hold is the gate


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_without_a_context_agent_questions_are_recorded_unanswered_and_hold(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch
):
    """CONTEXT_AGENT_FUNCTION_NAME unset: one model call as before, no
    invoke, and anything the model wanted to ask is an assumption."""
    monkeypatch.setattr(handler, "CONTEXT_AGENT_FUNCTION_NAME", None)

    result, mock_table = _run_one_finding(
        mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client,
        _fix_reply(questions=[QUESTION]),
    )

    assert mock_get_client.return_value.messages.create.call_count == 1
    assert "Return an empty `questions` list." in _prompt_of(mock_get_client, 0)
    # The only invoke was the self-check scan.
    assert mock_lambda_client.invoke.call_count == 1
    assert result["needs_human_only_count"] == 1
    # Recorded as asked and unanswered, with the reason; not as an assumption.
    assert _written(mock_table, 0)[":pf"]["assumptions"] == []
    [q] = _written(mock_table, 0)[":pf"]["questions"]
    assert q["question"] == QUESTION and q["answer"] == "unknown"
    assert "No context-agent" in q["explanation"]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_failed_context_lookup_leaves_the_finding_for_a_retry(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, monkeypatch
):
    """Drafting on an answer that was never given is worse than not drafting."""
    monkeypatch.setattr(handler, "CONTEXT_AGENT_FUNCTION_NAME", "ctx-fn")
    before = _load_fixture("s3-bucket-encryption", "before")
    finding = {**next(f for f in before["findings"] if f["rule_id"] == "AWS-0132"), "status": "mapped"}
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [finding]}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {
        "Body": SimpleNamespace(read=lambda: _read_fixture_tf("s3-bucket-encryption", "before").encode())
    }
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        _fix_reply(questions=[QUESTION])
    )
    mock_lambda_client.invoke.return_value = {
        "FunctionError": "Unhandled",
        "Payload": SimpleNamespace(read=lambda: b'{"errorType": "RuntimeError"}'),
    }

    result = handler.handler({"pr_id": "fixture-s3-enc-before"}, None)

    assert result["error_count"] == 1
    mock_table.update_item.assert_not_called()


# ---------- line drift: a finding's lines vs the chain's content ----------
#
# Observed on pugetscope-ctx-2: the first fix on the file inserted a locals
# block near the top, and every later finding -- whose line_range is from the
# pristine snapshot -- was drafted against lines that had moved. "Line 48"
# (port 80) pointed into the 6443 rule, and that is what got fixed.

DRIFT_ORIGINAL = "\n".join(f"line {n}" for n in range(1, 21)) + "\n"


def test_flagged_lines_are_taken_from_the_original_with_their_numbers():
    finding = _mapped("r", 10, "f1")
    finding["line_range"] = [10, 11]

    out = handler._flagged_lines(DRIFT_ORIGINAL, finding)

    assert out.splitlines() == ["8: line 8", "9: line 9", "10: line 10", "11: line 11",
                                "12: line 12", "13: line 13"]


def test_flagged_lines_clip_to_the_file_and_tolerate_a_missing_end():
    finding = _mapped("r", 1, "f1")
    finding["line_range"] = [1, None]

    assert handler._flagged_lines(DRIFT_ORIGINAL, finding).splitlines() == [
        "1: line 1", "2: line 2", "3: line 3",
    ]


def test_flagged_lines_are_empty_without_a_line_or_past_the_end():
    no_line = {**_mapped("r", None, "f1"), "line_range": [None, None]}
    past_end = {**_mapped("r", 99, "f1"), "line_range": [99, 99]}

    assert handler._flagged_lines(DRIFT_ORIGINAL, no_line) == ""
    assert handler._flagged_lines(DRIFT_ORIGINAL, past_end) == ""


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_draft_on_a_shifted_base_is_shown_the_original_lines(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Two findings on one file. The first fix prepends a block, so the
    second finding's line numbers no longer point at its rule in the base
    the second draft is given. That draft's prompt must carry the flagged
    lines as they were, numbered as the scanner numbered them, and say the
    file may have moved."""
    before = _load_fixture("s3-bucket-encryption", "before")
    after = _load_fixture("s3-bucket-encryption", "after")
    original = _read_fixture_tf("s3-bucket-encryption", "before")
    # The first fix inserts three lines at the top of the file.
    first_fix = 'locals {\n  x = 1\n}\n' + _read_fixture_tf("s3-bucket-encryption", "after")
    second_fix = first_fix + '\nresource "aws_s3_bucket_logging" "l" {}\n'
    after_both = {"findings": [f for f in after["findings"] if f["rule_id"] != LOGGING_RULE]}
    pair = _encryption_then_logging()
    pair[1]["line_range"] = [2, 3]  # the logging finding, at its pristine lines

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": before["findings"]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: original.encode())}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": first_fix, "rationale": "SSE.", "assumptions": [], "questions": []}),
        _fake_anthropic_response({"corrected_file_content": second_fix, "rationale": "Logging.", "assumptions": [], "questions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply(after), _scan_reply(after_both)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 2
    second_prompt = _prompt_of(mock_get_client, 1)
    original_lines = original.splitlines()
    # The pristine lines 2-3, numbered as the scanner numbered them ...
    assert f"2: {original_lines[1]}" in second_prompt
    assert f"3: {original_lines[2]}" in second_prompt
    # ... with the instruction, and against the shifted base.
    assert "lines may have moved" in second_prompt
    assert "Locate that configuration in the file below by its content" in second_prompt
    assert "locals {" in second_prompt


# ---------- the prompt says what the rule means ----------

def test_the_prompt_carries_the_rule_s_title_description_resource_and_control():
    """A Trivy id is a number. On terragoat's s3.tf the model was given
    `rule_id: AWS-0091` and added versioning; AWS-0091 is "ignore public
    ACLs". Everything the scanner and the mapping already know about the
    rule goes in front of the model, in the order it reads: what the rule
    is, on what, and which control it has to satisfy."""
    finding = {
        **_mapped("AWS-0091", 42, "f1"),
        "title": "S3 Access Block should Ignore Public Acls",
        "description": "S3 buckets should ignore public ACLs on buckets and any objects they contain.",
        "resource": "aws_s3_bucket.financials",
        "control_mappings": [{
            "framework": "CIS-AWS-1.4", "control_id": "2.1.5",
            "citation_span": "All four S3 Block Public Access settings",
        }],
    }
    with patch.object(handler, "_get_anthropic_client") as mock_get_client:
        mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
            {"corrected_file_content": "x", "rationale": "r", "assumptions": []}
        )
        handler._call_remediation_agent(finding, "x")

    prompt = _prompt_of(mock_get_client, 0)
    assert (
        "  rule_id: AWS-0091\n"
        "  title: S3 Access Block should Ignore Public Acls\n"
        "  description: S3 buckets should ignore public ACLs on buckets and any objects they contain.\n"
        "  resource: aws_s3_bucket.financials\n"
        "  mapped control: CIS-AWS-1.4 2.1.5 -- All four S3 Block Public Access settings\n"
        "  severity: HIGH\n"
    ) in prompt


def test_a_record_without_those_fields_gets_the_prompt_it_always_had():
    """Findings written before the scanner carried them, a checkov
    finding's empty description, and a raw finding drafted with no control
    (C11): no line is emitted for an absent or empty field, rather than
    "title: " with nothing after it."""
    finding = {**_mapped("CKV_AWS_18", 1, "f1"), "title": "", "description": "", "resource": "",
               "control_mappings": []}
    with patch.object(handler, "_get_anthropic_client") as mock_get_client:
        mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
            {"corrected_file_content": "x", "rationale": "r", "assumptions": []}
        )
        handler._call_remediation_agent(finding, "x")

    prompt = _prompt_of(mock_get_client, 0)
    assert "  rule_id: CKV_AWS_18\n  severity: HIGH\n" in prompt
    for absent in ("title:", "description:", "resource:", "mapped control:"):
        assert absent not in prompt


# ---------- supersede per resource ----------

def _on(finding, resource):
    return {**finding, "resource": resource}


def _two_buckets():
    """One file, two buckets, and Trivy's block-public-ACLs rule on each. The
    checkov finding on bucket a comes first in chain order, and its fix (a
    complete public-access block) also settles AWS-0086 on that bucket."""
    return sorted([
        _on(_mapped("CKV2_AWS_6", 1, "f1", source="checkov"), "aws_s3_bucket.a"),
        _on(_mapped("AWS-0086", 1, "f2"), "aws_s3_bucket.a"),
        _on(_mapped("AWS-0086", 10, "f3"), "aws_s3_bucket.b"),
    ], key=handler._remediation_order)


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_rule_a_chained_fix_settled_on_this_resource_is_superseded_while_it_still_fires_elsewhere(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """terragoat's s3.tf, 2026-09-21: five buckets, and a per-bucket fix takes
    AWS-0086 from 5 to 4, never to 0, so the count-based supersede never
    fired. Thirteen findings an earlier fix had already resolved were
    drafted, the model returned the file unchanged, and each was scored as
    a fix that failed to clear. The resource address is the difference
    between "this bucket is done" and "the rule still fires on another"."""
    trio = _two_buckets()
    assert [f["finding_id"] for f in trio] == ["f1", "f2", "f3"]
    # After f1's fix: AWS-0086 is gone from bucket a, still on bucket b.
    after_f1 = {"findings": [_on(_mapped("AWS-0086", 10, "r3"), "aws_s3_bucket.b")]}
    after_f3 = {"findings": []}

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": trio}, {"Items": trio}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"original")}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": "fix a", "rationale": "block a", "assumptions": []}),
        _fake_anthropic_response({"corrected_file_content": "fix a b", "rationale": "block b", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply(after_f1), _scan_reply(after_f3)]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["fix_proposed_count"] == 2
    assert result["superseded_count"] == 1
    assert result["needs_human_only_count"] == 0
    # f2 cost nothing: no draft, no scan.
    assert mock_get_client.return_value.messages.create.call_count == 2
    assert mock_lambda_client.invoke.call_count == 2

    superseded = mock_table.update_item.call_args_list[1].kwargs
    assert superseded["Key"]["sk"] == "FINDING#f2"
    assert superseded["ExpressionAttributeValues"][":status"] == "superseded"
    assert superseded["ExpressionAttributeValues"][":by"] == "f1"
    # f3 was drafted against f1's content, as the chain says.
    assert "fix a" in _prompt_of(mock_get_client, 1)


@pytest.mark.parametrize("rescanned_as", ["main.tf:11-14", "DataBucket"])
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_resource_given_by_position_is_not_settled_by_moving(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, rescanned_as
):
    """c11-smoke-1, 2026-12-19: a fix inserted a resource above the bucket,
    and AWS-0089, still firing on it, was superseded because "main.tf:5-8"
    was no longer among the rescan's resources. The same would happen to a
    finding stored with a position once the scanner names the bucket."""
    analyzer = _on(_mapped("8d29754a", 1, "f1", source="kics"), "n/a")
    logging = _on(_mapped("AWS-0089", 5, "f2"), "main.tf:5-8")
    still = _on(_mapped("AWS-0089", 11, "r2"), rescanned_as)
    # One the file had all along, on a named resource, so the baseline after
    # the first fix names something and the per-resource question is asked.
    other = {**_on(_mapped("AWS-0090", 20, "f9"), "Other"), "status": "needs-human-only"}
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [analyzer, logging]}, {"Items": [analyzer, logging, other]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"original")}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": "fix 1", "rationale": "add", "assumptions": []}),
        _fake_anthropic_response({"corrected_file_content": "fix 2", "rationale": "log", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply({"findings": [still, other]}),
                                             _scan_reply({"findings": [other]})]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["superseded_count"] == 0
    # Both passed, the second drafted on the first.
    assert result["fix_proposed_count"] == 2
    assert "fix 1" in _prompt_of(mock_get_client, 1)


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_baseline_that_names_no_resources_never_supersedes_by_resource(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """A rescan from a scanner that does not carry the field leaves the
    baseline's resource set empty, and "not in an empty set" would
    supersede every finding behind the first fix. The per-resource check
    is skipped, and the count-based one decides as it did before: AWS-0086
    went 2 -> 1, not to 0, so f2 is drafted."""
    trio = _two_buckets()
    after_f1 = {"findings": [_mapped("AWS-0086", 10, "r3")]}  # no resource field

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": trio}, {"Items": [
        {k: v for k, v in f.items() if k != "resource"} for f in trio
    ]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"original")}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": "fix", "rationale": "r", "assumptions": []}
    )
    mock_lambda_client.invoke.return_value = _scan_reply(after_f1)

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["superseded_count"] == 0
    assert mock_get_client.return_value.messages.create.call_count == 3


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_draft_that_fixes_the_wrong_resource_is_held(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The per-resource baseline has to reach the self-check, not stop at
    the supersede. f1's draft narrows the other group: held, cleared false.
    f2's draft, on the original file since f1's never became a base, is
    the same edit and is right for f2."""
    pair = sorted([
        _on(_mapped("CKV_AWS_24", 1, "f1", source="checkov"), "aws_security_group.bastion"),
        _on(_mapped("CKV_AWS_24", 10, "f2", source="checkov"), "aws_security_group.legacy"),
    ], key=handler._remediation_order)
    bastion_still_open = {"findings": [
        _on(_mapped("CKV_AWS_24", 1, "f1", source="checkov"), "aws_security_group.bastion"),
    ]}

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": pair}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"original")}
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response(
        {"corrected_file_content": "legacy narrowed", "rationale": "r", "assumptions": []}
    )
    mock_lambda_client.invoke.return_value = _scan_reply(bastion_still_open)

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["needs_human_only_count"] == 1
    assert result["fix_proposed_count"] == 1
    held, proposed = _written(mock_table, 0), _written(mock_table, 1)
    assert held[":pf"]["cleared"] is False
    assert held[":pf"]["self_check_passed"] is False
    assert proposed[":pf"]["cleared"] is True
    assert proposed[":pf"]["self_check_passed"] is True


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_one_of_two_instances_fixed_on_a_resource_does_not_supersede_the_other(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """The baseline counts per resource now, and the supersede still asks
    whether the rule stopped firing on it at all. Subtracting the counts
    instead would call the group resolved after f1, with f2's ingress rule
    still open on it."""
    pair = sorted([
        _on(_mapped("AWS-0107", 3, "f1"), "aws_security_group.bastion"),
        _on(_mapped("AWS-0107", 8, "f2"), "aws_security_group.bastion"),
    ], key=handler._remediation_order)
    after_f1 = {"findings": [_on(_mapped("AWS-0107", 8, "f2"), "aws_security_group.bastion")]}

    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": pair}, {"Items": pair}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = {"Body": SimpleNamespace(read=lambda: b"original")}
    mock_get_client.return_value.messages.create.side_effect = [
        _fake_anthropic_response({"corrected_file_content": "first", "rationale": "r", "assumptions": []}),
        _fake_anthropic_response({"corrected_file_content": "both", "rationale": "r", "assumptions": []}),
    ]
    mock_lambda_client.invoke.side_effect = [_scan_reply(after_f1), _scan_reply({"findings": []})]

    result = handler.handler({"pr_id": "chain-1"}, None)

    assert result["superseded_count"] == 0
    assert result["fix_proposed_count"] == 2
    assert mock_get_client.return_value.messages.create.call_count == 2


# ---------- stale fixes: a base the PR head has moved away from ----------
#
# write-back-spec §7 and §8. A fix is a whole corrected file, so it can only
# replace the version it was drafted on. cascadesec-testbed #3: the KMS
# rotation fix was drafted on commit A, commit B appended an alias below the
# key, and the fix stayed fix-proposed -- Draft fixes never redrafted it,
# because it only drafts mapped findings.

KEY_AT_A = 'resource "aws_kms_key" "k" {\n  description = "reports"\n}\n'
ALIAS = 'resource "aws_kms_alias" "a" {\n  name = "alias/reports"\n}\n'
ROTATED_AT_B = ('resource "aws_kms_key" "k" {\n  description = "reports"\n'
                '  enable_key_rotation = true\n}\n' + ALIAS)


def _kms_fix(status="fix-proposed", base=KEY_AT_A, **extra):
    return {**_mapped("CKV_AWS_7", 1, "kms", source="checkov"), "status": status,
            "proposed_fix": {"diff": ACCEPTED_DIFF, "applies_after": [],
                             "base_sha256": handler._content_sha256(base) if base else None,
                             "self_check_passed": True, **extra}}


def _snapshot(content):
    return {"Body": SimpleNamespace(read=lambda: content.encode())}


def _events(mock_table):
    return [c.kwargs["Item"] for c in mock_table.put_item.call_args_list]


@pytest.mark.parametrize("status", ["fix-proposed", "resolved"])
@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_fix_drafted_before_the_file_changed_is_redrafted_on_it(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client, status
):
    """Nothing on the file is mapped, and the pipeline asks for it anyway
    (select_files). The stale fix goes back to mapped with a system event,
    and is redrafted from the snapshot -- the file as it is now, alias and
    all -- not rooted on, which would carry commit A's file forward."""
    stale = _kms_fix(status=status)
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": []}, {"Items": [stale]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A + ALIAS)
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ROTATED_AT_B, "rationale": "Rotate.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply({"findings": []})

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    reopen = mock_table.update_item.call_args_list[0].kwargs
    assert reopen["ExpressionAttributeValues"][":reopened"] == "mapped"
    # Conditional on what was read: a decision made meanwhile is not undone.
    assert reopen["ConditionExpression"] == "#status = :was"
    assert reopen["ExpressionAttributeValues"][":was"] == status
    assert "has changed since" in reopen["ExpressionAttributeValues"][":reason"]
    [event] = _events(mock_table)
    assert (event["actor"], event["action"]) == ("system", "reopened")
    assert event["pk"] == "PR#chain-1#FINDING#kms"

    # Drafted on the snapshot, and records the snapshot as its base.
    assert "aws_kms_alias" in _prompt_of(mock_get_client, 0)
    redraft = _written(mock_table, 1)[":pf"]
    assert redraft["applies_after"] == []
    assert redraft["base_sha256"] == handler._content_sha256(KEY_AT_A + ALIAS)
    assert result["fix_proposed_count"] == 1


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_fix_with_no_recorded_base_is_redrafted_too(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """Drafted before fixes recorded their base, so it can never be posted
    or committed (it fails closed there). Redrafting is the only way on."""
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": []}, {"Items": [_kms_fix(base=None)]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A)
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ROTATED_AT_B, "rationale": "Rotate.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply({"findings": []})

    handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    assert "before fixes recorded" in _written(mock_table, 0)[":reason"]


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_current_fix_leaves_a_file_with_nothing_mapped_alone(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": []}, {"Items": [_kms_fix(base=KEY_AT_A)]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A)

    result = handler.handler({"pr_id": "chain-1", "file": "main.tf"}, None)

    mock_table.update_item.assert_not_called()
    mock_lambda_client.invoke.assert_not_called()
    mock_get_client.assert_not_called()
    assert result["fix_proposed_count"] == 0 and result["error_count"] == 0


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_continuation_does_not_reopen_the_chain_it_resumes(
    mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client
):
    """A push landing mid-run replaces the snapshot, and the resume root's
    base stops matching it. Reopening it then would unpick the chain; the
    next Draft fixes run is where the push is caught."""
    root = _kms_fix()
    to_continue = _mapped(LOGGING_RULE, 2, "f2")
    mock_table = MagicMock()
    mock_table.query.side_effect = [{"Items": [to_continue]}, {"Items": [root, to_continue]}]
    mock_dynamodb.Table.return_value = mock_table
    mock_s3.get_object.return_value = _snapshot(KEY_AT_A + ALIAS)
    mock_get_client.return_value.messages.create.return_value = _fake_anthropic_response({
        "corrected_file_content": ROTATED_AT_B, "rationale": "Log.", "assumptions": [],
    })
    mock_lambda_client.invoke.return_value = _scan_reply({"findings": []})

    handler.handler({"pr_id": "chain-1", "file": "main.tf", "resume_from": "kms"}, None)

    assert all(":reopened" not in c.kwargs["ExpressionAttributeValues"]
               for c in mock_table.update_item.call_args_list)
    mock_table.put_item.assert_not_called()


def test_a_committed_fix_is_neither_reopened_nor_a_root():
    """Its content is on the branch: the snapshot now has it, so its base no
    longer matches, and that is not staleness. Rooting on its stored copy
    would redraft on a file without whatever was pushed after it."""
    committed = _kms_fix(status="resolved", committed={"sha": "c" * 40, "request_id": "r1", "at": "t"})
    table = MagicMock()
    table.query.return_value = {"Items": [committed]}
    with patch.object(handler, "dynamodb") as mock_dynamodb, patch.object(handler, "s3") as mock_s3, \
            patch.object(handler, "_invoke_self_check") as rescan:
        mock_dynamodb.Table.return_value = table
        mock_s3.get_object.return_value = _snapshot(ROTATED_AT_B)

        assert handler._reopen_stale_fixes("chain-1", "main.tf", [committed]) == []
        content, _, _, chain, base = handler._chain_root("chain-1", "main.tf")

    table.update_item.assert_not_called()
    rescan.assert_not_called()
    assert (content, chain) == (ROTATED_AT_B, [])
    assert base == handler._content_sha256(ROTATED_AT_B)


@pytest.mark.parametrize("finding", [
    _kms_fix(status="needs-human-only"),
    {**_kms_fix(), "no_longer_detected": "t"},
    _mapped("CKV_AWS_7", 1, "kms"),
], ids=["held-or-rejected", "no-longer-detected", "no-fix"])
def test_only_a_proposed_or_accepted_fix_is_ever_stale(finding):
    assert handler._stale_reason(finding, "some-other-hash") is None


def test_a_finding_the_stale_fix_superseded_is_reopened_with_it():
    """The redraft has to clear its rule again for it to stay superseded,
    as after an edit (review-api's _reopen_dependents)."""
    stale = _kms_fix()
    by_it = {**_mapped("CKV_AWS_8", 2, "s1"), "status": "superseded", "superseded_by": "kms"}
    by_other = {**_mapped("CKV_AWS_9", 3, "s2"), "status": "superseded", "superseded_by": "x"}
    table = MagicMock()
    with patch.object(handler, "dynamodb") as mock_dynamodb, patch.object(handler, "s3") as mock_s3:
        mock_dynamodb.Table.return_value = table
        mock_s3.get_object.return_value = _snapshot(KEY_AT_A + ALIAS)

        reopened = handler._reopen_stale_fixes("chain-1", "main.tf", [stale, by_it, by_other])

    assert [f["finding_id"] for f in reopened] == ["kms", "s1"]
    assert by_it["status"] == "mapped" and "superseded_by" not in by_it
    assert "REMOVE superseded_by" in table.update_item.call_args_list[1].kwargs["UpdateExpression"]
    assert by_other["status"] == "superseded"
    assert len(_events(table)) == 2


def test_a_fix_decided_while_being_reopened_is_left_as_decided():
    from botocore.exceptions import ClientError

    stale = _kms_fix()
    table = MagicMock()
    table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
    with patch.object(handler, "dynamodb") as mock_dynamodb, patch.object(handler, "s3") as mock_s3:
        mock_dynamodb.Table.return_value = table
        mock_s3.get_object.return_value = _snapshot(KEY_AT_A + ALIAS)

        assert handler._reopen_stale_fixes("chain-1", "main.tf", [stale]) == []

    assert stale["status"] == "fix-proposed"
    table.put_item.assert_not_called()


@patch.object(handler, "_get_anthropic_client")
@patch.object(handler, "lambda_client")
@patch.object(handler, "s3")
@patch.object(handler, "dynamodb")
def test_a_cdk_finding_is_never_drafted(mock_dynamodb, mock_s3, mock_lambda_client, mock_get_client):
    """Detection only until a fix can be verified by synthesizing again
    (docs/sandbox-spec.md §9 step 3): no model call, no write."""
    finding = {"pk": "PR#gh-1-2", "sk": "FINDING#c1", "finding_id": "c1", "status": "mapped",
               "target_type": "cdk", "file": "infra/cdk.out/Stack.template.json",
               "rule_id": "CKV_AWS_24", "source": "checkov", "line_range": [180, 198]}
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [finding]}
    mock_dynamodb.Table.return_value = mock_table

    result = handler.handler({"pr_id": "gh-1-2"}, None)

    mock_get_client.return_value.messages.create.assert_not_called()
    mock_table.update_item.assert_not_called()
    assert result["fix_proposed_count"] == 0 and result["error_count"] == 0
