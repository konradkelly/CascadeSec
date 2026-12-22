"""Tests for iac-scanner's handler.

No AWS calls are made -- S3, DynamoDB, and both scanner subprocesses are
mocked. The focus is the distinction the scanner owes its callers: a scan
that ran and found nothing, versus a scan that did not run or could not read
its input. Those used to be the same empty list, and remediation-agent reads
an empty list as proof that a fix worked.
"""

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

import handler

FIXTURES = Path(__file__).parent / "fixtures"

WORK_DIR = "/tmp/scan-abc123"

# Captured verbatim from trivy 0.74.0 on 2026-09-12, scanning a directory of
# one good file and one with an unclosed block. Trivy reports the parse
# failure on stderr, once per module that loads the file (twice here for the
# root module), and carries on: stdout is still a full JSON report with the
# good file's findings in it.
TRIVY_PARSE_FAILURE_STDERR = (
    '2026-09-12T16:44:07-07:00\tERROR\t[terraform parser] Error parsing file\t'
    'module="root" file_path="bad.tf" cause="resource \\"aws_s3_bucket\\" \\"b\\" {" '
    'err="bad.tf:1,30-31: Unclosed configuration block; There is no closing brace '
    'for this block before the end of the file. This may be caused by incorrect '
    'brace nesting elsewhere in this file."\n'
) * 2

# One misconfiguration as Trivy emits it (Code and References trimmed).
TRIVY_SQS_MISCONF = {
    "Type": "Terraform Security Check",
    "ID": "AWS-0096",
    "Title": "Unencrypted SQS queue.",
    "Severity": "HIGH",
    "Status": "FAIL",
    "PrimaryURL": "https://avd.aquasec.com/misconfig/aws-0096",
    "CauseMetadata": {"Resource": "aws_sqs_queue.plain", "Provider": "AWS", "Service": "sqs",
                      "StartLine": 1, "EndLine": 3},
}


def _trivy_report(results=()):
    """Trivy's JSON report shape: Results is absent when nothing was found,
    and a scanned directory also gets a Result for "." with no findings."""
    report = {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem"}
    if results:
        report["Results"] = [{"Target": ".", "Class": "config", "Type": "terraform"}] + [
            {"Target": target, "Class": "config", "Type": "terraform", "Misconfigurations": list(misconfs)}
            for target, misconfs in results
        ]
    return report


def _proc(stdout="", stderr="", returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _checkov_report(failed_checks=(), parsing_errors=()):
    """checkov's non-quiet JSON shape (Report.get_dict upstream)."""
    return {
        "check_type": "terraform",
        "results": {
            "passed_checks": [],
            "failed_checks": list(failed_checks),
            "skipped_checks": [],
            "parsing_errors": list(parsing_errors),
        },
        "summary": {"passed": 0, "failed": len(failed_checks), "skipped": 0,
                    "parsing_errors": len(parsing_errors)},
    }


# ---------- a tool that failed is not a tool that found nothing ----------

def test_a_go_panic_is_kept_from_its_panic_line():
    """cfn-json-syntax, 2026-12-21: the first 500 characters were INFO lines
    and Trivy's upgrade notice, and the panic itself was cut off."""
    stderr = (
        "2026-12-22T06:43:08Z\tINFO\t[misconfig] Misconfiguration scanning is enabled\n" * 6
        + "\n📣 Notices:\n  - Version 0.77.0 of Trivy is now available\n\n"
        + "panic: runtime error: slice bounds out of range [-1:]\n\ngoroutine 1 [running]:\n"
        + "github.com/aquasecurity/trivy/pkg/iac/adapters/cloudformation/aws/s3.getBucketPolicies(...)\n"
        + "\truntime frame\n" * 400
    )

    excerpt = handler._stderr_excerpt(stderr)

    assert excerpt.startswith("panic: runtime error: slice bounds out of range")
    assert "s3.getBucketPolicies" in excerpt
    assert len(excerpt) == handler.STDERR_EXCERPT_CHARS


def test_any_other_failure_is_kept_from_its_end():
    """A Python traceback puts the exception last."""
    stderr = "INFO starting\n" * 300 + "Traceback (most recent call last):\n  ...\nKeyError: 'Resources'\n"

    excerpt = handler._stderr_excerpt(stderr)

    assert excerpt.endswith("KeyError: 'Resources'")
    assert len(excerpt) == handler.STDERR_EXCERPT_CHARS
    assert handler._stderr_excerpt("  fork/exec: permission denied \n") == "fork/exec: permission denied"


@patch.object(handler.subprocess, "run")
def test_trivy_producing_no_output_raises_rather_than_scanning_clean(mock_run):
    """The false-pass path. Trivy always emits a report object with --format
    json, so empty stdout means the binary failed -- and returning [] for that
    would tell remediation-agent the file is clean."""
    mock_run.return_value = _proc(stdout="", stderr="fork/exec: permission denied", returncode=126)

    with pytest.raises(handler.ScannerError, match="trivy produced no output"):
        handler._run_trivy(WORK_DIR)


@patch.object(handler.subprocess, "run")
def test_trivy_output_that_is_not_json_raises(mock_run):
    """A genuine crash still has to raise. Trivy never puts a parse failure
    on stdout, so unlike tfsec there is nothing to downgrade here."""
    mock_run.return_value = _proc(stdout="panic: runtime error\n", returncode=2)

    with pytest.raises(handler.ScannerError, match="unparseable"):
        handler._run_trivy(WORK_DIR)


@patch.object(handler.subprocess, "run")
def test_trivy_parse_failure_is_reported_not_raised(mock_run):
    """Against the real captured output. Raising here would be safe but wrong:
    remediation-agent turns a raised error into a retry with the finding left
    at "mapped", so an agent that drops a brace would loop -- re-drafting, re-
    failing, and costing a model call each time -- while no reviewer ever sees
    it. Reported, it becomes needs-human-only with the reason attached.

    And unlike tfsec, the other file's findings survive: Trivy skips the
    broken file rather than abandoning the scan."""
    mock_run.return_value = _proc(
        stdout=json.dumps(_trivy_report([("good.tf", [TRIVY_SQS_MISCONF])])),
        stderr=TRIVY_PARSE_FAILURE_STDERR, returncode=0,
    )

    results, parse_errors = handler._run_trivy(WORK_DIR)

    assert [(r["ID"], r["Target"]) for r in results] == [("AWS-0096", "good.tf")]
    assert parse_errors == ["bad.tf"]


# What the scanner is expected to ask each tool for. Spelled out here rather
# than read off the handler, so a change to either has to be made twice --
# once in the code and once as a claim about what the code should say.
TRIVY_SCANNERS = "terraform,terraformplan-json,kubernetes,cloudformation"
CHECKOV_FRAMEWORKS = "terraform,terraform_plan,kubernetes,arm,bicep,cloudformation,secrets"


@patch.object(handler.subprocess, "run")
def test_trivy_is_run_offline_with_the_projects_own_checks(mock_run):
    """The flags that make a scan reproducible, complete, and confined to
    the languages we have gates for: the embedded bundle rather than a
    fetch; the checks shipped in the image under the namespace Trivy has to
    be told to evaluate, without which a check from disk loads and silently
    never fires; and an explicit scanner list, because Trivy scans every
    config type it knows by default."""
    mock_run.return_value = _proc(stdout=json.dumps(_trivy_report()), returncode=0)

    handler._run_trivy(WORK_DIR)

    args = mock_run.call_args.args[0]
    assert args[:3] == [handler.TRIVY_BIN, "config", WORK_DIR]
    assert "--skip-check-update" in args
    assert args[args.index("--config-check") + 1] == handler.TRIVY_CHECKS_DIR
    assert args[args.index("--check-namespaces") + 1] == "user"
    # The second half of language admission -- the download filter is the
    # first. Terraform covers OpenTofu; anything else needs its gates built
    # before it appears here (docs/multi-iac-spec.md §4). kubernetes joined
    # on 2026-09-20. azure-arm joined on 2026-09-22 and left again on
    # 2026-09-23: Trivy's ARM adapter cannot satisfy four of its own checks,
    # so KICS scans ARM and Bicep instead
    # (docs/trivy-azure-arm-adapter-gap.md).
    assert args[args.index("--misconfig-scanners") + 1] == TRIVY_SCANNERS


@patch.object(handler.subprocess, "run")
def test_trivy_report_without_results_is_a_clean_scan_not_an_error(mock_run):
    """Trivy's genuine clean scan: a report with no Results key at all. Must
    stay distinguishable from the failures above -- if this raised, every
    clean self-check would fail."""
    mock_run.return_value = _proc(stdout=json.dumps(_trivy_report()), returncode=0)

    assert handler._run_trivy(WORK_DIR) == ([], [])


def test_trivy_findings_normalize_to_the_record_shape():
    """ID as Trivy emits it ("AWS-0096", the form rule_mappings.json is keyed
    on), the per-Result Target as the file, CauseMetadata's lines, and the
    two axes off the Result's Type and Class."""
    [finding] = handler._normalize_trivy(
        [{**TRIVY_SQS_MISCONF, "Target": "queues/main.tf", "Type": "terraform", "Class": "config"}],
        "pr-1",
    )

    assert finding["source"] == "trivy"
    assert finding["rule_id"] == "AWS-0096"
    assert finding["file"] == "queues/main.tf"
    assert finding["line_range"] == [1, 3]
    assert finding["severity"] == "HIGH"
    assert finding["target_type"] == "terraform"
    assert finding["finding_class"] == "misconfiguration"
    assert "iac_type" not in finding


def test_findings_carry_the_tool_s_own_words_and_the_resource_address():
    """A Trivy id is a number. On terragoat's s3.tf the model drafting a fix
    for AWS-0091 (ignore public ACLs) had only that id in front of it and
    added versioning instead; the title is what tells it what the rule
    means. The resource address is what lets remediation-agent see that a
    fix to one of five buckets in a file resolved *this* finding. Neither is
    in the id hash, so an old record gains them on its next scan."""
    [trivy] = handler._normalize_trivy(
        [{**TRIVY_SQS_MISCONF, "Description": "Queues should be encrypted at rest.",
          "Target": "main.tf", "Type": "terraform", "Class": "config"}],
        "pr-1",
    )
    assert trivy["title"] == "Unencrypted SQS queue."
    assert trivy["description"] == "Queues should be encrypted at rest."
    assert trivy["resource"] == "aws_sqs_queue.plain"

    [checkov] = handler._normalize_checkov(_checkov_report(failed_checks=[{
        "check_id": "CKV_AWS_145", "check_name": "Ensure that S3 buckets are encrypted with KMS by default",
        "resource": "aws_s3_bucket.financials", "file_path": "/main.tf",
        "file_line_range": [1, 3], "severity": None,
    }]), "pr-1")
    assert checkov["title"] == "Ensure that S3 buckets are encrypted with KMS by default"
    assert checkov["description"] == ""
    assert checkov["resource"] == "aws_s3_bucket.financials"

    # A report field the tool left out is an empty string, not a KeyError:
    # every record has the field, so readers need no fallback.
    [bare] = handler._normalize_trivy(
        [{"ID": "AWS-0001", "Target": "main.tf", "Type": "terraform", "Class": "config",
          "CauseMetadata": {"StartLine": 1, "EndLine": 1}}],
        "pr-1",
    )
    assert (bare["title"], bare["description"], bare["resource"]) == ("", "", "")


# ---------- the two axes ----------
#
# docs/multi-iac-spec.md §3.1. One field could not answer both "what do I
# re-run to verify a fix" and "what kind of problem is this", and npm is
# what forced the split.

@pytest.mark.parametrize("path,expected", [
    ("main.tf", "terraform"),
    ("main.tf.json", "terraform"),
    ("terraform.tfvars", "terraform"),
    ("terraform.tfvars.json", "terraform"),
    ("main.tofu", "opentofu"),
    ("main.tofu.json", "opentofu"),
])
def test_the_suffix_decides_target_type_where_it_is_more_specific(path, expected):
    """Trivy reports .tofu as "terraform" because it is the same HCL. A
    reviewer still wants to know which file they are looking at, and a
    repository can hold both."""
    assert handler._target_type_for(path, "terraform") == expected


def test_an_unrecognised_suffix_falls_back_to_what_the_tool_said():
    assert handler._target_type_for("deploy.yaml", "kubernetes") == "kubernetes"
    assert handler._target_type_for("deploy.yaml", None) == "unknown"


def test_an_opentofu_finding_is_labelled_opentofu_though_trivy_says_terraform():
    """Trivy has no OpenTofu scanner -- it parses .tofu with its terraform
    one and reports Type=terraform. The record says opentofu anyway, because
    a repository can hold both and a reviewer needs to know which file they
    are looking at. This is the only place the two disagree."""
    [finding] = handler._normalize_trivy([{
        **TRIVY_SQS_MISCONF, "Target": "main.tofu", "Type": "terraform", "Class": "config",
    }], "pr-1")

    assert finding["target_type"] == "opentofu"
    assert finding["finding_class"] == "misconfiguration"
    assert finding["rule_id"] == "AWS-0096"  # the same rules, unchanged


def test_a_checkov_secret_is_a_secret_found_in_terraform():
    """checkov's check_type names a discipline here, not a target, so the
    target has to come from the file. This is the case that proves the two
    axes do not derive from each other."""
    report = {
        "check_type": "secrets",
        "results": {"failed_checks": [{
            "check_id": "CKV_SECRET_6", "file_path": "/terraform.tfvars",
            "file_line_range": [1, 1], "severity": "HIGH",
        }]},
    }

    [finding] = handler._normalize_checkov(report, "pr-1")

    assert finding["finding_class"] == "secret"
    assert finding["target_type"] == "terraform"


def test_a_checkov_misconfiguration_takes_its_target_from_check_type():
    report = {
        "check_type": "terraform",
        "results": {"failed_checks": [{
            "check_id": "CKV_AWS_24", "file_path": "/main.tf",
            "file_line_range": [1, 9], "severity": "HIGH",
        }]},
    }

    [finding] = handler._normalize_checkov(report, "pr-1")

    assert finding["finding_class"] == "misconfiguration"
    assert finding["target_type"] == "terraform"


def test_check_type_is_read_per_report_not_flattened():
    """checkov returns a list of reports when more than one framework had
    something to say, and check_type lives on the report. Flattening the
    failed_checks first -- which this did until 2026-09-16 -- loses which
    framework each came from."""
    report = [
        {"check_type": "terraform", "results": {"failed_checks": [
            {"check_id": "CKV_AWS_24", "file_path": "/main.tf", "file_line_range": [1, 9]}]}},
        {"check_type": "secrets", "results": {"failed_checks": [
            {"check_id": "CKV_SECRET_6", "file_path": "/terraform.tfvars", "file_line_range": [1, 1]}]}},
    ]

    by_rule = {f["rule_id"]: f for f in handler._normalize_checkov(report, "pr-1")}

    assert by_rule["CKV_AWS_24"]["finding_class"] == "misconfiguration"
    assert by_rule["CKV_SECRET_6"]["finding_class"] == "secret"


@patch.object(handler.subprocess, "run")
def test_checkov_producing_no_output_raises(mock_run):
    mock_run.return_value = _proc(stdout="", stderr="MemoryError", returncode=137)

    with pytest.raises(handler.ScannerError, match="checkov produced no output"):
        handler._run_checkov(WORK_DIR)


@patch.object(handler.subprocess, "run")
def test_checkov_producing_unparseable_output_raises(mock_run):
    mock_run.return_value = _proc(stdout="Traceback (most recent call last):\n", returncode=1)

    with pytest.raises(handler.ScannerError, match="unparseable"):
        handler._run_checkov(WORK_DIR)


@patch.object(handler.subprocess, "run")
def test_a_scan_timeout_propagates(mock_run):
    """Already the behaviour before ScannerError existed, and worth pinning:
    a timeout must not be swallowed into an empty result either."""
    mock_run.side_effect = subprocess.TimeoutExpired(cmd="trivy", timeout=240)

    with pytest.raises(subprocess.TimeoutExpired):
        handler._run_trivy(WORK_DIR)


# ---------- snapshot surface ----------

@patch.object(handler, "s3")
def test_snapshot_download_takes_every_file_type_the_scanner_reads(mock_s3):
    """Until this, only .tf came down. A hardcoded password lives in the
    .tfvars that was never uploaded, and a .tf.json module was invisible.
    .tofu/.tofu.json joined on 2026-09-16 -- and this is the test that
    notices if they leave: without them here, dropping either from
    SNAPSHOT_SUFFIXES fails nothing, because every other scanner test hands
    the file list in ready-made."""
    mock_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "scans/pr-1/main.tf"},
        {"Key": "scans/pr-1/modules/vpc/main.tf.json"},
        {"Key": "scans/pr-1/terraform.tfvars"},
        {"Key": "scans/pr-1/prod.auto.tfvars.json"},
        {"Key": "scans/pr-1/main.tofu"},
        {"Key": "scans/pr-1/modules/vpc/net.tofu.json"},
        {"Key": "scans/pr-1/k8s/deploy.yaml"},
        {"Key": "scans/pr-1/k8s/service.yml"},
        {"Key": "scans/pr-1/infra/main.bicep"},
        {"Key": "scans/pr-1/README.md"},
        {"Key": "scans/pr-1/.terraform.lock.hcl"},
    ]}]

    with patch.object(handler.os, "makedirs"):
        downloaded, unreadable, _classified = handler._download_snapshot("bucket", "scans/pr-1/", "/tmp/x")

    assert [pathlib_name(p) for p in downloaded] == [
        "main.tf", "main.tf.json", "terraform.tfvars", "prod.auto.tfvars.json",
        "main.tofu", "net.tofu.json", "deploy.yaml", "service.yml", "main.bicep",
    ]
    assert unreadable == []


@patch.object(handler, "s3")
def test_the_snapshot_stops_at_the_languages_the_scanner_admits(mock_s3):
    """A language reaches the scanner only once its remediation gates exist
    (docs/multi-iac-spec.md §4). npm and Dockerfile have none, so their
    files are not downloaded however well the tools would parse them. The
    download filter is the first of the two guards; --misconfig-scanners is
    the other.

    Bicep left this list on 2026-09-22 when its gates were built, and
    CloudFormation on 2026-09-23. Neither the lockfile nor the .template
    survives here, for the stronger reason than a suffix: both are
    downloaded, sniffed, found to carry neither template language's marker
    and removed again -- which is what admits a template named anything while
    excluding a .json that is not one. A `.template` is checkov's own
    CloudFormation extension, and is sniffed rather than trusted, so a file
    merely named like one is not admitted on the name."""
    mock_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "scans/pr-1/package-lock.json"},
        {"Key": "scans/pr-1/Dockerfile"},
        {"Key": "scans/pr-1/cloudformation.template"},
    ]}]

    with patch.object(handler.os, "makedirs"), \
         patch.object(handler.os, "remove") as mock_remove, \
         patch("builtins.open", _reading('{"name": "decoy", "lockfileVersion": 3}')):
        downloaded, unreadable, _classified = handler._download_snapshot("bucket", "scans/pr-1/", "/tmp/x")

    assert downloaded == []
    assert unreadable == []
    # Removed from the work dir, not merely left off the list: checkov's
    # secrets runner is given --enable-secret-scan-all-files and reads the
    # directory. Both the .json and the .template are sniffed, so both go.
    assert mock_remove.call_count == 2


@patch.object(handler.subprocess, "run")
def test_helm_is_not_admitted_even_though_trivy_supports_it(mock_run):
    """The one exclusion that is not about missing gates. Chart files are in
    the snapshot already (they are .yaml), and Trivy renders charts natively,
    so enabling `helm` would be one word. It stays off because the self-check
    scans a single corrected file in isolation: a template without its
    Chart.yaml and values.yaml renders nothing, no findings come back, and
    this pipeline reads no findings as "the fix worked". That is the
    fail-open §4 exists to prevent, so the word stays out until the
    self-check can render a chart. See multi-iac-spec §6 step 3."""
    mock_run.return_value = _proc(stdout=json.dumps(_trivy_report()), returncode=0)

    handler._run_trivy(WORK_DIR)

    args = mock_run.call_args.args[0]
    scanners = args[args.index("--misconfig-scanners") + 1].split(",")
    assert "helm" not in scanners
    # The same reasoning, from the other side: these have no gates at all.
    # cloudformation left this list on 2026-09-23, when its gates were built.
    assert not {"dockerfile", "ansible"} & set(scanners)
    # azure-arm is excluded for a different reason from the rest: not missing
    # gates but a broken adapter, with KICS covering the language instead.
    assert "azure-arm" not in scanners


# ---------- KICS: ARM and Bicep ----------

def _kics_report(queries=(), files_scanned=1, files_parsed=1):
    """KICS's JSON report shape, as v2.1.20 emits it."""
    return {
        "files_scanned": files_scanned,
        "files_parsed": files_parsed,
        "files_failed_to_scan": 0,
        "total_counter": sum(len(q.get("files") or []) for q in queries),
        "queries": list(queries),
    }


def _no_kics(work_dir):
    """KICS returning nothing, for the handler() tests that are about the
    other two tools. Applied with `new=` so it adds no positional argument to
    the test signatures it decorates."""
    return _kics_report()


KICS_STORAGE_QUERY = {
    "query_id": "1367dd13-0ee9-4c8a-8a2b-2b2b6c2ba1ba",
    "query_name": "Storage Account Allows Unsecure Transfer",
    "severity": "MEDIUM",
    "category": "Encryption",
    "description": "Make sure that Storage Accounts only allow secure transfer.",
    "files": [{
        "file_name": "main.bicep",
        "line": 10,
        "resource_name": "stgevalinsecure",
        "resource_type": "Microsoft.Storage/storageAccounts",
        "search_key": "resources.name=stgevalinsecure.properties.supportsHttpsTrafficOnly",
    }],
}


def test_kics_findings_normalize_to_the_record_shape():
    """The query's UUID as the rule id, not its name: the name is prose and
    has been reworded upstream, where the id is the rule's identity and is
    what corpus/rule_mappings.json is keyed on. The name rides along as the
    title so a reviewer and the remediation prompt still get words."""
    [finding] = handler._normalize_kics(_kics_report([KICS_STORAGE_QUERY]), ".", "pr-1")

    assert finding["source"] == "kics"
    assert finding["rule_id"] == "1367dd13-0ee9-4c8a-8a2b-2b2b6c2ba1ba"
    assert finding["title"] == "Storage Account Allows Unsecure Transfer"
    assert finding["file"] == "main.bicep"
    assert finding["line_range"] == [10, 10]
    assert finding["severity"] == "MEDIUM"
    assert finding["target_type"] == "bicep"
    assert finding["finding_class"] == "misconfiguration"
    assert finding["resource"] == "stgevalinsecure"


def test_a_kics_finding_on_a_yaml_template_takes_the_platform_kics_names():
    """Found on the first deployed run, 2026-09-23. A .yaml is claimed by no
    suffix and classified by no sniff -- Trivy and checkov name their own
    type, but _normalize_kics passed none -- so every KICS finding on a
    CloudFormation template in YAML came back target_type "unknown", which
    remediation-agent's structural guard refuses outright. Ten findings on
    one template. KICS names a platform per query, and that is the reported
    type now."""
    query = {**KICS_STORAGE_QUERY, "platform": "CloudFormation",
             "files": [{**KICS_STORAGE_QUERY["files"][0], "file_name": "template.yaml"}]}

    [finding] = handler._normalize_kics(_kics_report([query]), ".", "pr-1")

    assert finding["target_type"] == "cloudformation"


def test_the_kics_platform_never_outranks_the_suffix_or_the_sniff():
    """AzureResourceManager covers Bicep as well as ARM, so it maps to "arm"
    only as a fallback. A .bicep is claimed by its suffix and a .json by the
    sniff before the platform is read."""
    bicep = {**KICS_STORAGE_QUERY, "platform": "AzureResourceManager"}
    [finding] = handler._normalize_kics(_kics_report([bicep]), ".", "pr-1")
    assert finding["target_type"] == "bicep"

    cfn_json = {**KICS_STORAGE_QUERY, "platform": "AzureResourceManager",
                "files": [{**KICS_STORAGE_QUERY["files"][0], "file_name": "stack.json"}]}
    [finding] = handler._normalize_kics(_kics_report([cfn_json]), ".", "pr-1",
                                        {"stack.json": "cloudformation"})
    assert finding["target_type"] == "cloudformation"


def test_kics_reports_a_severity_where_checkov_reports_none():
    """The reason a severity floor was ruled out for Azure (multi-iac-spec
    §5.1 fact 1) was that checkov reports no severity and Trivy was the only
    source. KICS reports one on every finding, so that reasoning no longer
    holds for ARM and Bicep."""
    report = _kics_report([{**KICS_STORAGE_QUERY, "severity": "CRITICAL"}])

    [finding] = handler._normalize_kics(report, ".", "pr-1")

    assert finding["severity"] == "CRITICAL"


def test_a_kics_secret_finding_is_classed_as_a_secret():
    """finding_class branches the pipeline, and KICS puts its credential
    queries in one category rather than naming them individually."""
    report = _kics_report([{
        **KICS_STORAGE_QUERY,
        "query_id": "487f4be7-3fd9-4506-a07a-eae252180c08",
        "query_name": "Passwords And Secrets - Generic Password",
        "category": "Secret Management",
    }])

    [finding] = handler._normalize_kics(report, ".", "pr-1")

    assert finding["finding_class"] == "secret"
    assert finding["target_type"] == "bicep"


def test_a_kics_path_is_reported_relative_to_the_work_dir(tmp_path):
    """KICS reports each file relative to its own working directory, which it
    inherits from this process -- so a file in /tmp/scan-abc comes back as
    ../../tmp/scan-abc/main.bicep. Every other path in a finding is
    work_dir-relative and remediation-agent matches on it."""
    work_dir = str(tmp_path / "scan-abc")
    reported = os.path.join(work_dir, "modules", "storage.bicep")

    assert handler._relativize_kics_path(reported, work_dir) == "modules/storage.bicep"


def test_kics_writing_no_report_is_a_failed_scan_not_a_clean_one(tmp_path):
    """The same false-pass path Trivy's empty stdout guards: KICS writes a
    report even when it finds nothing, so a missing one means the binary
    failed -- and returning no findings for that would tell
    remediation-agent the file is clean."""
    with patch.object(handler.subprocess, "run") as mock_run:
        mock_run.return_value = _proc(stdout="", stderr="exec format error", returncode=126)

        with pytest.raises(handler.ScannerError, match="kics wrote no report"):
            handler._run_kics(str(tmp_path))


def test_kics_is_run_offline_against_the_bundled_queries(tmp_path):
    """No egress from the function: --disable-full-descriptions stops the one
    call KICS would otherwise make, and the queries come from the bundle in
    the image rather than a fetch. Verified under `--network none`
    2026-09-23."""
    report_dir = {}

    def fake_run(argv, **kwargs):
        # write the report where the handler will look for it
        out = argv[argv.index("-o") + 1]
        report_dir["path"] = out
        with open(os.path.join(out, "kics.json"), "w", encoding="utf-8") as fh:
            json.dump(_kics_report(), fh)
        return _proc(returncode=0)

    with patch.object(handler.subprocess, "run", side_effect=fake_run) as mock_run:
        handler._run_kics(str(tmp_path))

    argv = mock_run.call_args.args[0]
    assert argv[0] == handler.KICS_BIN
    assert "--disable-full-descriptions" in argv
    assert set(handler.KICS_PLATFORMS) == {
        argv[i + 1] for i, a in enumerate(argv) if a == "-t"}
    assert argv[argv.index("-q") + 1].startswith(handler.KICS_ASSETS_DIR)
    assert argv[argv.index("-b") + 1].startswith(handler.KICS_ASSETS_DIR)
    # the report directory is cleaned up whatever happened
    assert not os.path.exists(report_dir["path"])


def test_kics_covers_bicep_so_it_is_no_longer_single_source():
    """The measurement that retires multi-iac-spec §4's Bicep caveat: Trivy
    has no Bicep scanner, but KICS parses .bicep natively, so a Bicep
    finding's self-check now compares two sources rather than one."""
    report = _kics_report([KICS_STORAGE_QUERY])

    findings = handler._normalize_kics(report, ".", "pr-1")

    assert {f["target_type"] for f in findings} == {"bicep"}
    assert {f["source"] for f in findings} == {"kics"}


def test_kics_files_it_could_not_parse_are_counted_even_though_unnamed():
    """KICS reports files_failed_to_scan: 0 even when it has silently dropped
    a file -- measured 2026-09-23 on a deliberately broken template. The gap
    between scanned and parsed is the only signal it gives, and it is a count
    without names, so it is logged rather than put in scan_errors, which is a
    list of files."""
    assert handler._kics_unparsed_count(_kics_report(files_scanned=3, files_parsed=1)) == 2
    assert handler._kics_unparsed_count(_kics_report(files_scanned=2, files_parsed=2)) == 0


def pathlib_name(path):
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _reading(text):
    """A `builtins.open` stand-in whose file reads back as `text`."""
    handle = MagicMock()
    handle.__enter__.return_value.read.return_value = text
    return MagicMock(return_value=handle)


ARM_TEMPLATE = json.dumps({
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "resources": [{"type": "Microsoft.Storage/storageAccounts", "name": "stg"}],
})


@patch.object(handler, "s3")
def test_a_json_is_downloaded_only_if_its_schema_says_arm(mock_s3):
    """ARM is admitted by content, not by name. On
    azure-quickstart-templates the tree holds 519 .json files of which 175
    are templates and 159 of the rest are azuredeploy.parameters.json -- a
    name-based rule admits those and this one does not, while still admitting
    a template called anything at all."""
    mock_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "scans/pr-1/infra/whatever-we-called-it.json"},
    ]}]

    with patch.object(handler.os, "makedirs"), patch("builtins.open", _reading(ARM_TEMPLATE)):
        downloaded, unreadable, _classified = handler._download_snapshot("bucket", "scans/pr-1/", "/tmp/x")

    assert [pathlib_name(p) for p in downloaded] == ["whatever-we-called-it.json"]
    assert unreadable == []


@patch.object(handler, "s3")
def test_an_arm_template_that_is_not_valid_json_is_a_scan_error_not_a_silent_skip(mock_s3):
    """The fail-open this sniff has to avoid. A .json that claims the ARM
    schema and will not parse might be the template a fix just broke, and
    dropping it silently gives the self-check zero findings to read as "the
    fix worked". Neither tool reports it -- Trivy logs nothing for ARM at all
    (measured 2026-09-22) -- so this is the only detection there is."""
    mock_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "scans/pr-1/azuredeploy.json"},
    ]}]
    broken = ARM_TEMPLATE[: ARM_TEMPLATE.index('"resources"') + 14]

    with patch.object(handler.os, "makedirs"), patch.object(handler.os, "remove"), \
         patch("builtins.open", _reading(broken)):
        downloaded, unreadable, _classified = handler._download_snapshot("bucket", "scans/pr-1/", "/tmp/x")

    assert downloaded == []
    assert unreadable == ["azuredeploy.json"]


def test_a_json_that_merely_mentions_the_schema_string_is_not_admitted():
    """The regex is a cheap gate so json.loads is never called on a large
    lockfile; the parsed check behind it is what decides. A file with the
    words in its data does not become a template."""
    assert handler._json_template_verdict(json.dumps({"docs": "see deploymentTemplate.json for the $schema"})) == "other"
    assert handler._json_template_verdict(ARM_TEMPLATE) == "arm"
    assert handler._json_template_verdict('{"name": "lockfile"}') == "other"


# ---------- CloudFormation: the second content-admitted language ----------

CFN_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"LogsBucket": {"Type": "AWS::S3::Bucket", "Properties": {}}},
})

# Legal, and what `cdk synth` writes: AWSTemplateFormatVersion is optional.
CFN_TEMPLATE_NO_VERSION = json.dumps({
    "Resources": {
        "LogsBucket": {"Type": "AWS::S3::Bucket", "Properties": {}},
        "Custom": {"Type": "Custom::Thing", "Properties": {}},
    },
})


def test_the_two_content_sniffs_do_not_overlap():
    """ARM and CloudFormation share the .json suffix, so one function decides
    between them and the answer has to be exclusive. Measured over the whole
    azure-quickstart-templates tree (4849 .json, 2026-09-23): 1887 sniff as
    ARM, 0 as CloudFormation, 0 as both."""
    assert handler._json_template_verdict(ARM_TEMPLATE) == "arm"
    assert handler._json_template_verdict(CFN_TEMPLATE) == "cloudformation"


def test_a_cloudformation_template_without_a_format_version_is_still_admitted():
    """AWSTemplateFormatVersion is optional, and cdk synth omits it, so the
    parsed fallback carries real weight rather than being a second opinion:
    every Resources entry carrying a Type in one of CloudFormation's own
    namespaces."""
    assert handler._json_template_verdict(CFN_TEMPLATE_NO_VERSION) == "cloudformation"


def test_a_json_with_a_resources_key_that_is_not_cloudformation_is_not_admitted():
    """`Resources` is not a rare word. Requiring every entry to carry a Type
    in an AWS::/Alexa::/Custom:: namespace is what keeps an unrelated
    document out."""
    assert handler._json_template_verdict(json.dumps(
        {"Resources": {"a": {"Type": "my.custom/thing"}}})) == "other"
    assert handler._json_template_verdict(json.dumps(
        {"Resources": {"a": "just a string"}})) == "other"
    assert handler._json_template_verdict(json.dumps({"Resources": {}})) == "other"


def test_a_broken_cloudformation_template_is_a_scan_error_not_a_silent_skip():
    """Same reasoning as ARM's: a .json that will not parse might be the
    template a fix just broke, and no findings is what the self-check reads
    as "the fix worked"."""
    assert handler._json_template_verdict(CFN_TEMPLATE[:40]) == "unreadable"


def test_a_cloudformation_json_is_not_labelled_arm():
    """The conflict this change exists to resolve. Until 2026-09-23 a bare
    .json mapped to "arm" unconditionally -- sound while ARM was the only
    content-admitted language, wrong the moment a second one shares the
    suffix. The wrong label means the wrong structural guard, the wrong
    suppression dialect and the wrong dashboard group."""
    classifications = {"stack.json": "cloudformation", "azuredeploy.json": "arm"}

    assert handler._target_type_for("stack.json", "", classifications) == "cloudformation"
    assert handler._target_type_for("azuredeploy.json", "", classifications) == "arm"


def test_the_sniff_outranks_the_tool_because_two_paths_have_no_tool_answer():
    """checkov reports check_type "secrets" for a literal in a template,
    which names a discipline and not a target, and _normalize_kics passes no
    `reported` at all -- so for KICS this would have mislabelled every
    finding, not only the secrets ones."""
    classifications = {"stack.json": "cloudformation"}

    assert handler._target_type_for("stack.json", "", classifications) == "cloudformation"
    # And a file the sniff never classified still falls through to the tool.
    assert handler._target_type_for("manifest.yaml", "kubernetes", classifications) == "kubernetes"


@patch.object(handler, "s3")
def test_the_download_classifies_each_template_by_the_language_it_declares(mock_s3):
    """The map _target_type_for reads, keyed by the path the tools report a
    finding under."""
    mock_s3.get_paginator.return_value.paginate.return_value = [{"Contents": [
        {"Key": "scans/pr-1/stack.json"},
    ]}]

    with patch.object(handler.os, "makedirs"), patch.object(handler.os, "remove"), \
         patch("builtins.open", _reading(CFN_TEMPLATE)):
        downloaded, unreadable, classified = handler._download_snapshot(
            "bucket", "scans/pr-1/", "/tmp/x")

    assert len(downloaded) == 1
    assert unreadable == []
    assert classified == {"stack.json": "cloudformation"}


def test_a_tf_json_is_terraform_not_arm():
    """Suffix order matters: .tf.json and .tofu.json are claimed before the
    bare .json entry that exists for ARM."""
    assert handler._target_type_for("main.tf.json", "terraform") == "terraform"
    assert handler._target_type_for("net.tofu.json", "terraform") == "opentofu"
    assert handler._target_type_for("prod.auto.tfvars.json", "") == "terraform"
    assert handler._target_type_for("azuredeploy.json", "azure-arm") == "arm"


def test_trivys_azure_arm_and_checkovs_arm_become_one_target_type():
    """Trivy calls the target azure-arm and checkov calls it arm. Two
    spellings would be two dashboard groups and, worse, one target_type with
    no structural guard registered against it."""
    assert handler._target_type_for("templates/deploy", "azure-arm") == "arm"
    assert handler._target_type_for("templates/deploy", "arm") == "arm"


def test_a_secret_in_a_bicep_file_is_bicep_and_a_secret():
    """checkov's secrets runner reports check_type "secrets", which names a
    discipline and no target, so the suffix has to supply it. Left as
    "unknown" this finding would be refused by remediation-agent's structural
    guard rather than remediated."""
    assert handler._target_type_for("infra/main.bicep", "") == "bicep"


def test_checkov_reports_may_be_a_list_when_two_frameworks_fire():
    """With `terraform,secrets`, checkov unwraps a lone report to a dict and
    leaves several as a list. Every consumer has to accept both, or a scan
    that finds a secret would drop every terraform finding alongside it."""
    terraform = _checkov_report(failed_checks=[{
        "check_id": "CKV_AWS_145", "file_path": "/main.tf",
        "file_line_range": [1, 3], "severity": None,
    }])
    secrets = {
        "check_type": "secrets",
        "results": {"failed_checks": [{
            "check_id": "CKV_SECRET_10", "file_path": "/terraform.tfvars",
            "file_line_range": [2, 2], "severity": None,
        }], "parsing_errors": []},
        "summary": {},
    }

    findings = handler._normalize_checkov([terraform, secrets], "pr-1")

    assert [(f["rule_id"], f["file"]) for f in findings] == [
        ("CKV_AWS_145", "main.tf"), ("CKV_SECRET_10", "terraform.tfvars"),
    ]
    # And the dict shape still works exactly as before.
    assert len(handler._normalize_checkov(terraform, "pr-1")) == 1


def test_parse_errors_are_collected_across_every_report():
    reports = [
        _checkov_report(parsing_errors=[f"{WORK_DIR}/a.tf"]),
        {"check_type": "secrets", "results": {"parsing_errors": [f"{WORK_DIR}/b.tfvars"]}},
    ]
    assert handler._checkov_parse_errors(reports, WORK_DIR) == ["a.tf", "b.tfvars"]


@patch.object(handler.subprocess, "run")
def test_checkov_runs_the_secrets_framework_too(mock_run):
    mock_run.return_value = _proc(stdout=json.dumps(_checkov_report()))

    handler._run_checkov(WORK_DIR)

    argv = mock_run.call_args.args[0]
    assert argv[argv.index("--framework") + 1] == CHECKOV_FRAMEWORKS
    # Without this the secrets runner skips .tfvars: it is not on checkov's
    # SUPPORTED_FILE_EXTENSIONS, and that is where the passwords are.
    assert "--enable-secret-scan-all-files" in argv


# ---------- parse errors ----------

def test_parse_errors_are_reported_relative_to_the_work_dir():
    """checkov reports parsing_errors as the absolute path it walked, unlike
    its check records -- callers key on the same relative path the findings
    use, so both have to come back in the same form."""
    report = _checkov_report(parsing_errors=[f"{WORK_DIR}/main.tf", f"{WORK_DIR}/modules/vpc/net.tf"])

    assert handler._checkov_parse_errors(report, WORK_DIR) == ["main.tf", "modules/vpc/net.tf"]


def test_paths_are_relativized_whether_or_not_the_leading_slash_survived():
    """checkov's parsing_errors are absolute; tfsec, before Trivy, kept the
    leading slash in its findings and dropped it in its parse errors. Both
    forms are still accepted."""
    assert handler._relativize_path(f"{WORK_DIR}/main.tf", WORK_DIR) == "main.tf"
    assert handler._relativize_path(f"{WORK_DIR.lstrip('/')}/main.tf", WORK_DIR) == "main.tf"
    assert handler._relativize_path("/main.tf", WORK_DIR) == "main.tf"


def test_a_clean_report_has_no_parse_errors():
    assert handler._checkov_parse_errors(_checkov_report(), WORK_DIR) == []


def test_checkovs_bare_summary_shape_is_not_read_as_unknown():
    """When a report holds nothing at all, checkov drops "results" and emits
    only a summary. Parsing errors would themselves make the report non-empty
    (Report.is_empty counts them upstream), so this shape means zero parse
    errors -- not that the answer is unavailable."""
    bare_summary = {"passed": 0, "failed": 0, "skipped": 0, "parsing_errors": 0,
                    "resource_count": 0, "checkov_version": "3.2.0"}

    assert handler._checkov_parse_errors(bare_summary, WORK_DIR) == []


# ---------- the parse check neither tool performs ----------

BROKEN_MANIFEST = """apiVersion: v1
kind: Pod
metadata:
  name: broken
spec:
  containers:
  - name: c
    image: nginx
   badly: [indented
"""

VALID_MANIFEST = """apiVersion: v1
kind: Pod
metadata:
  name: fine
spec:
  containers:
  - name: c
    image: nginx:1.27
"""


def test_a_manifest_that_does_not_parse_is_a_scan_error_though_neither_tool_reports_it(tmp_path):
    """The hole this function exists for, measured 2026-09-22 against the
    pinned tools: Trivy says "Detected config files num=0" and logs nothing,
    and checkov's kubernetes runner emits no report at all -- not even a
    parsing_errors entry. So a fix that broke a manifest's YAML came back
    with zero findings and an empty scan_errors, which is exactly what
    remediation-agent's self-check reads as "the fix worked"."""
    (tmp_path / "manifest.yaml").write_text(BROKEN_MANIFEST, encoding="utf-8")
    downloaded = [str(tmp_path / "manifest.yaml")]

    assert handler._unparseable_admitted_files(downloaded, str(tmp_path)) == ["manifest.yaml"]


def test_a_valid_manifest_is_not_a_scan_error(tmp_path):
    (tmp_path / "manifest.yaml").write_text(VALID_MANIFEST, encoding="utf-8")
    downloaded = [str(tmp_path / "manifest.yaml")]

    assert handler._unparseable_admitted_files(downloaded, str(tmp_path)) == []


# A CloudFormation template in the style people actually write: short-form
# intrinsics throughout, in all three node shapes a constructor has to take.
CFN_TEMPLATE_WITH_INTRINSICS = """AWSTemplateFormatVersion: '2010-09-09'

Conditions:
  HasTags: !Equals [!Ref Env, prod]

Resources:
  LogsBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub '${AWS::StackName}-logs'
      LoggingConfiguration: !If [HasTags, {DestinationBucketName: !Ref Other}, !Ref 'AWS::NoValue']

Outputs:
  Arn:
    Value: !GetAtt LogsBucket.Arn
  Joined:
    Value: !Join [',', [!Ref LogsBucket, !GetAtt LogsBucket.Arn]]
"""


def test_a_cloudformation_template_is_not_reported_as_unparseable(tmp_path):
    """CloudFormation's short-form intrinsics are YAML *tags*, and a stock
    PyYAML has no constructor for them -- `!Sub` raises ConstructorError,
    which is a YAMLError and so was caught here as an unreadable file.

    A .yaml is downloaded whatever it turns out to be, so this misreported
    every idiomatic template from the day .yaml was admitted, well before
    CloudFormation was a target. The direction is the safe one -- a scan
    error holds a fix rather than passing it -- but it is still a readable
    file reported as unreadable, and it would block remediation across the
    whole language once CloudFormation is admitted."""
    (tmp_path / "template.yaml").write_text(CFN_TEMPLATE_WITH_INTRINSICS,
                                            encoding="utf-8")
    downloaded = [str(tmp_path / "template.yaml")]

    assert handler._unparseable_admitted_files(downloaded, str(tmp_path)) == []


def test_an_unknown_tag_is_still_a_scan_error(tmp_path):
    """The tags are enumerated, not matched as a `!` prefix. A prefix rule is
    the shorter version of this and would accept any tag at all -- so a
    genuinely broken file would parse and this check would under-report,
    which is the failure it exists to prevent."""
    (tmp_path / "manifest.yaml").write_text("spec: !Whatever value\n",
                                            encoding="utf-8")
    downloaded = [str(tmp_path / "manifest.yaml")]

    assert handler._unparseable_admitted_files(downloaded, str(tmp_path)) == \
        ["manifest.yaml"]


def test_the_cfn_tags_do_not_make_a_broken_manifest_parse(tmp_path):
    """The Kubernetes guarantee is unchanged by the CloudFormation one. The
    tab-indented Service from argocd-example-apps is the case found in the
    wild, and it has to keep failing."""
    (tmp_path / "svc.yaml").write_text("metadata:\n\tname: guestbook\n",
                                       encoding="utf-8")
    downloaded = [str(tmp_path / "svc.yaml")]

    assert handler._unparseable_admitted_files(downloaded, str(tmp_path)) == \
        ["svc.yaml"]


def test_admitted_yaml_is_classified_by_what_it_declares(tmp_path):
    """A .yaml is claimed by no suffix, so the pass that already parses it
    also says what it is. CloudFormation by the rule the .json sniff uses,
    Kubernetes by apiVersion + kind; a CI workflow is neither and gets no
    entry, since no admitted scanner reads it."""
    (tmp_path / "template.yaml").write_text(CFN_TEMPLATE_WITH_INTRINSICS, encoding="utf-8")
    (tmp_path / "manifest.yaml").write_text(VALID_MANIFEST, encoding="utf-8")
    (tmp_path / "workflow.yml").write_text("on: [push]\njobs: {}\n", encoding="utf-8")
    downloaded = [str(tmp_path / n) for n in ("template.yaml", "manifest.yaml", "workflow.yml")]

    unparseable, classified = handler._read_admitted_yaml(downloaded, str(tmp_path))

    assert unparseable == []
    assert classified == {"template.yaml": "cloudformation", "manifest.yaml": "kubernetes"}


def test_a_secret_on_a_yaml_file_takes_the_files_language():
    """checkov reports a literal secret as check_type "secrets", which names
    a discipline and not a target, and a .yaml has no suffix entry -- so
    CKV_SECRET_6 on a manifest came back "unknown" from the day .yaml was
    admitted. run_eval.py's target_type check found it on its first run,
    2026-09-23, on a manifest and a template alike."""
    classifications = {"db/template.yaml": "cloudformation", "k8s/secret.yaml": "kubernetes"}

    assert handler._target_type_for("db/template.yaml", "", classifications) == "cloudformation"
    assert handler._target_type_for("k8s/secret.yaml", "", classifications) == "kubernetes"


def test_a_kics_platform_that_is_not_a_language_names_no_target():
    """KICS files its generic-password query under platform "Common". Passed
    through verbatim, that became a target_type for an hour on 2026-09-23 --
    a language no structural guard exists for. An unlisted platform now
    defers to the file's classification."""
    query = {**KICS_STORAGE_QUERY, "platform": "Common",
             "files": [{**KICS_STORAGE_QUERY["files"][0], "file_name": "template.yaml"}]}

    [classified] = handler._normalize_kics(_kics_report([query]), ".", "pr-1",
                                           {"template.yaml": "cloudformation"})
    [unclassified] = handler._normalize_kics(_kics_report([query]), ".", "pr-1")

    assert classified["target_type"] == "cloudformation"
    assert unclassified["target_type"] == "unknown"


def test_a_helm_template_is_not_reported_as_unparseable(tmp_path):
    """A chart template is not valid YAML until it is rendered, and helm is
    deliberately not admitted -- so this is a file the scanner does not
    handle, not one it failed to read. Reporting it would put a scan error on
    every repository carrying a chart, and two of the external baselines
    carry one; multi-iac-spec §6 step 3 measured that cost as zero noise and
    this keeps it there."""
    template = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
        '  name: {{ include "web.fullname" . }}\n'
        "spec:\n  replicas: {{ .Values.replicaCount }}\n"
    )
    (tmp_path / "deployment.yaml").write_text(template, encoding="utf-8")

    assert handler._unparseable_admitted_files([str(tmp_path / "deployment.yaml")],
                                               str(tmp_path)) == []


def test_the_parse_check_reports_paths_relative_to_the_work_dir(tmp_path):
    """Every other entry in scan_errors is work_dir-relative, and
    remediation-agent matches them against a finding's file path."""
    nested = tmp_path / "k8s" / "base"
    nested.mkdir(parents=True)
    (nested / "deploy.yml").write_text(BROKEN_MANIFEST, encoding="utf-8")

    assert handler._unparseable_admitted_files([str(nested / "deploy.yml")],
                                               str(tmp_path)) == ["k8s/base/deploy.yml"]


def test_a_snapshot_with_no_yaml_never_reaches_pyyaml(tmp_path):
    """A Terraform-only scan must not depend on the import at all -- that is
    what makes reading PyYAML off /opt/python safe rather than a new runtime
    dependency."""
    with patch.object(handler, "_yaml_module", side_effect=AssertionError("must not import")):
        assert handler._unparseable_admitted_files([str(tmp_path / "main.tf")], str(tmp_path)) == []


def test_a_missing_pyyaml_is_a_failed_scan_not_an_unchecked_one(tmp_path):
    """A parse check that quietly does not run is the same fail-open it was
    written to close, so the scan is refused rather than reported."""
    (tmp_path / "manifest.yaml").write_text(VALID_MANIFEST, encoding="utf-8")

    with patch.dict("sys.modules", {"yaml": None}):
        with pytest.raises(handler.ScannerError, match="PyYAML"):
            handler._unparseable_admitted_files([str(tmp_path / "manifest.yaml")], str(tmp_path))


def test_a_parse_error_from_a_non_terraform_parser_is_still_a_scan_error():
    """The regex names the parser generically. Trivy does not in fact log one
    for ARM or Kubernetes (measured 2026-09-22, which is why the check above
    exists), but a hardcoded "terraform" would make any it ever does log
    invisible -- and invisible is the direction that hands out a verified
    badge for a scan that did not happen."""
    stderr = (
        '2026-09-22T23:15:28Z\tERROR\t[azure-arm parser] Error parsing file\t'
        'module="root" file_path="azuredeploy.json" cause="..." err="unexpected end of JSON input"\n'
    )

    assert handler.TRIVY_PARSE_ERROR_RE.findall(stderr) == ["azuredeploy.json"]


def test_the_terraform_parse_error_line_still_matches_verbatim():
    """The widening must not lose the form it was built from."""
    assert handler.TRIVY_PARSE_ERROR_RE.findall(TRIVY_PARSE_FAILURE_STDERR) == ["bad.tf", "bad.tf"]


def _emf_lines(captured_out):
    """Every EMF record in stdout, parsed, with the shape CloudWatch requires
    checked: an _aws block whose metric names and dimension keys all exist as
    top-level fields. A record that fails this is silently ignored by
    CloudWatch, which is the failure mode a test has to catch."""
    records = []
    for line in captured_out.splitlines():
        if not line.startswith("{"):
            continue
        rec = json.loads(line)
        if "_aws" not in rec:
            continue
        aws = rec["_aws"]
        assert isinstance(aws["Timestamp"], int)
        for block in aws["CloudWatchMetrics"]:
            assert block["Namespace"] == "IaCPosture"
            for dim_set in block["Dimensions"]:
                for key in dim_set:
                    assert key in rec, f"dimension {key} has no value"
            for m in block["Metrics"]:
                assert m["Name"] in rec, f"metric {m['Name']} has no value"
                assert isinstance(rec[m["Name"]], (int, float))
        records.append(rec)
    return records


# ---------- handler() ----------

@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_handler_surfaces_parse_errors_without_discarding_real_findings(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    """One unparseable file among several doesn't invalidate the others'
    findings, so this is reported rather than raised."""
    mock_download.return_value = (["main.tf", "broken.tf"], [], {})
    mock_trivy.return_value = ([{
        "ID": "AWS-0132", "Target": "main.tf", "Severity": "HIGH",
        "CauseMetadata": {"StartLine": 1, "EndLine": 3},
    }], [])
    mock_checkov.return_value = _checkov_report(parsing_errors=["broken.tf"])

    result = handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)

    assert result["scan_errors"] == ["broken.tf"]
    assert result["finding_count"] == 1
    mock_write.assert_called_once()


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_a_persisted_scan_emits_findings_per_scan_as_emf(
    mock_download, mock_trivy, mock_checkov, mock_write, capsys
):
    """Spec §4.1's findings-per-scan metric, as one Embedded Metric Format
    line on stdout. Printed rather than logged: Lambda prefixes logger output
    and EMF needs the whole event to be the JSON."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([{
        "ID": "AWS-0132", "Target": "main.tf", "Severity": "HIGH",
        "CauseMetadata": {"StartLine": 1, "EndLine": 3},
    }] * 3, [])
    mock_checkov.return_value = _checkov_report(parsing_errors=["broken.tf"])

    handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)

    records = _emf_lines(capsys.readouterr().out)
    assert len(records) == 1
    rec = records[0]
    assert rec["FindingsPerScan"] == 3
    assert rec["ScanParseErrors"] == 1
    assert rec["Environment"] == handler.ENVIRONMENT
    assert rec["pr_id"] == "pr-1"


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_a_self_check_scan_emits_no_metric(
    mock_download, mock_trivy, mock_checkov, mock_write, capsys
):
    """persist=False is a rescan of one patched file for a self-check, not a
    scan of a PR. Counting it would make every remediation run look like a
    burst of tiny scans."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([], [])
    mock_checkov.return_value = _checkov_report()

    handler.handler({"pr_id": "pr-1", "s3_prefix": "fixes/pr-1/f1/", "persist": False}, None)

    assert _emf_lines(capsys.readouterr().out) == []


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_handler_reports_no_scan_errors_on_a_clean_scan(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([], [])
    mock_checkov.return_value = _checkov_report()

    result = handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/", "persist": False}, None)

    assert result["scan_errors"] == []
    assert result["findings"] == []
    mock_write.assert_not_called()


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_handler_merges_parse_errors_from_both_tools(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    """The two parsers disagree on what they can read, so neither alone is the
    oracle -- and a file they both choke on must be listed once, not twice.

    Paths are given already-relative here because handler() scans into a work
    dir it names itself; relativizing the absolute forms the tools really emit
    is covered by _relativize_path and _checkov_parse_errors directly."""
    mock_download.return_value = (["main.tf", "odd.tf"], [], {})
    mock_trivy.return_value = ([], ["main.tf"])
    mock_checkov.return_value = _checkov_report(parsing_errors=["main.tf", "odd.tf"])

    result = handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/", "persist": False}, None)

    assert result["scan_errors"] == ["main.tf", "odd.tf"]


@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_handler_lets_a_scanner_failure_reach_the_caller(mock_download, mock_trivy):
    """remediation-agent turns this into a failed Lambda invocation and leaves
    the finding at status "mapped" for a retry, rather than scoring the fix."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.side_effect = handler.ScannerError("trivy produced no output (exit 126)")

    with pytest.raises(handler.ScannerError):
        handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_a_mixed_snapshot_labels_each_file_by_its_own_suffix(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    """OpenTofu and Terraform in one repository -- which OpenTofu itself
    allows, preferring .tofu where both exist. target_type is per finding,
    not per scan, so the two do not smear into one label."""
    mock_download.return_value = (["main.tf", "main.tofu"], [], {})
    mock_trivy.return_value = ([
        {"ID": "AWS-0132", "Target": "main.tf", "Severity": "HIGH",
         "Type": "terraform", "Class": "config",
         "CauseMetadata": {"StartLine": 1, "EndLine": 3}},
        {"ID": "AWS-0132", "Target": "main.tofu", "Severity": "HIGH",
         "Type": "terraform", "Class": "config",
         "CauseMetadata": {"StartLine": 1, "EndLine": 3}},
    ], [])
    mock_checkov.return_value = _checkov_report()

    result = handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)

    by_file = {f["file"]: f for f in result["findings"]}
    assert by_file["main.tf"]["target_type"] == "terraform"
    assert by_file["main.tofu"]["target_type"] == "opentofu"
    # Same rule, same class, different target: the id hashes the rule and
    # location, so these stay two findings rather than colliding.
    assert by_file["main.tf"]["finding_id"] != by_file["main.tofu"]["finding_id"]


# ---------- the fixture ----------

def test_the_unparseable_fixture_is_actually_unparseable():
    """Guards the fixture itself: it only tests anything if the brace really is
    missing. A well-meant edit that balanced it would leave every test above
    passing while the case they describe quietly stopped existing."""
    content = (FIXTURES / "unparseable" / "main.tf").read_text()

    assert content.count("{") > content.count("}")


# ---------- a re-scan does not reset what was decided ----------
#
# A plain put_item overwrote the whole record, so every re-scan sent each
# finding that still fired back to status "raw" with no mapping and no fix.
# The review of the previous push cannot be erased by the next one.

def _finding(finding_id="f1", pr_id="pr-1", **over):
    f = {
        "pk": f"PR#{pr_id}", "sk": f"FINDING#{finding_id}", "finding_id": finding_id,
        "target_type": "terraform", "finding_class": "misconfiguration",
        "source": "trivy", "rule_id": "AWS-0107",
        "file": "main.tf", "line_range": [10, 10], "severity": "HIGH",
        "control_mappings": [], "status": "raw", "proposed_fix": None,
        "created_at": "2026-09-01T00:00:00+00:00", "updated_at": "2026-09-01T00:00:00+00:00",
    }
    f.update(over)
    return f


def _write(mock_dynamodb, findings, known_ids=(), marked_ids=()):
    """Run _write_findings against a table holding known_ids already, of
    which marked_ids were already marked no_longer_detected."""
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [
        {"finding_id": i, **({"no_longer_detected": "2026-09-28T00:00:00+00:00"} if i in marked_ids else {})}
        for i in known_ids]}
    mock_dynamodb.Table.return_value = mock_table
    preserved, stale = handler._write_findings("pr-1", findings)
    return mock_table, preserved, stale


def _update_for(mock_table, finding_id):
    for call in mock_table.update_item.call_args_list:
        if call.kwargs["Key"]["sk"] == f"FINDING#{finding_id}":
            return call.kwargs
    raise AssertionError(f"no update for {finding_id}")


@patch.object(handler, "dynamodb")
def test_a_finding_that_fires_again_keeps_what_was_decided(mock_dynamodb):
    """The point of the change. status, control_mappings and proposed_fix are
    written only if absent, so a reviewed finding survives the next scan;
    severity and the timestamps are the scanner's and are refreshed."""
    mock_table, preserved, stale = _write(mock_dynamodb, [_finding()], known_ids=["f1"])

    assert (preserved, stale) == (1, 0)
    expr = _update_for(mock_table, "f1")["UpdateExpression"]
    # The two axes are the scanner's to refresh, and the field they replaced
    # is dropped so a re-scanned record migrates itself.
    assert "target_type = :target_type" in expr
    assert "finding_class = :finding_class" in expr
    assert "REMOVE no_longer_detected, iac_type" in expr
    for owned in ("#status = if_not_exists(#status, :raw)",
                  "control_mappings = if_not_exists(control_mappings, :empty)",
                  "proposed_fix = if_not_exists(proposed_fix, :null)",
                  "created_at = if_not_exists(created_at, :now)"):
        assert owned in expr
    for scanner_owned in ("severity = :severity", "last_seen_at = :now", "updated_at = :now"):
        assert scanner_owned in expr
    # And nothing is put: a put would overwrite the whole item.
    mock_table.put_item.assert_not_called()


@patch.object(handler, "dynamodb")
def test_a_finding_seen_for_the_first_time_is_not_counted_as_preserved(mock_dynamodb):
    _, preserved, stale = _write(mock_dynamodb, [_finding()], known_ids=[])

    assert (preserved, stale) == (0, 0)


@patch.object(handler, "dynamodb")
def test_a_finding_that_stops_firing_is_marked_not_deleted(mock_dynamodb):
    """The fix may have landed, the file may be gone, or a tool upgrade may
    have dropped the rule -- they read the same from here, and deleting would
    take the audit trail with them (spec §8.1)."""
    mock_table, preserved, stale = _write(mock_dynamodb, [_finding("f1")], known_ids=["f1", "gone"])

    assert (preserved, stale) == (1, 1)
    mock_table.delete_item.assert_not_called()
    marked = _update_for(mock_table, "gone")
    assert marked["UpdateExpression"] == "SET no_longer_detected = :now"
    # Only the first scan that stops seeing it records when; a later scan
    # must not move the date forward.
    assert marked["ConditionExpression"] == "attribute_not_exists(no_longer_detected)"


@patch.object(handler, "dynamodb")
def test_a_later_scan_leaves_an_existing_mark_alone(mock_dynamodb):
    """cascadesec-testbed #3: the push to commit C marked the KMS key's old
    findings, and the Draft fixes run on the same commit -- the next scan --
    failed on ConditionalCheckFailedException writing the mark again. Every
    scan of a PR after one of its findings stopped firing failed that way."""
    mock_table, _, stale = _write(mock_dynamodb, [_finding("f1")],
                                  known_ids=["f1", "gone"], marked_ids=["gone"])

    assert stale == 1  # still not seen, and still counted as such
    assert [c.kwargs["Key"]["sk"] for c in mock_table.update_item.call_args_list] == ["FINDING#f1"]


@patch.object(handler, "dynamodb")
def test_losing_the_race_to_mark_a_finding_is_not_a_failure(mock_dynamodb):
    """Two scans of one PR can both see a finding unmarked. The one that
    writes second finds the mark there and must not move it -- or fail."""
    lost = ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [{"finding_id": "gone"}]}
    mock_table.update_item.side_effect = lost
    mock_dynamodb.Table.return_value = mock_table

    assert handler._write_findings("pr-1", []) == (0, 1)


@patch.object(handler, "dynamodb")
def test_any_other_error_marking_a_finding_still_fails_the_scan(mock_dynamodb):
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [{"finding_id": "gone"}]}
    mock_table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException"}}, "UpdateItem")
    mock_dynamodb.Table.return_value = mock_table

    with pytest.raises(ClientError):
        handler._write_findings("pr-1", [])


@patch.object(handler, "dynamodb")
def test_a_finding_that_comes_back_loses_the_mark(mock_dynamodb):
    mock_table, _, _ = _write(mock_dynamodb, [_finding()], known_ids=["f1"])

    assert "REMOVE no_longer_detected" in _update_for(mock_table, "f1")["UpdateExpression"]


@patch.object(handler, "dynamodb")
def test_existing_ids_are_read_before_the_writes_and_projected(mock_dynamodb):
    """Read first, so "already there" means before this scan -- and only what
    identifies a finding and the mark are fetched, since a PR's findings
    carry whole file diffs."""
    mock_table, _, _ = _write(mock_dynamodb, [_finding()], known_ids=["f1"])

    query = mock_table.query.call_args.kwargs
    assert query["ProjectionExpression"] == ("finding_id, no_longer_detected, #source, rule_id, "
                                             "#file, #resource, line_range")
    assert "proposed_fix" not in query["ProjectionExpression"]
    assert query["ExpressionAttributeValues"][":pk"] == "PR#pr-1"


@patch.object(handler, "dynamodb")
def test_the_known_id_query_pages_to_exhaustion(mock_dynamodb):
    """A Query caps at 1MB of read items. Under-reading would treat a known
    finding as new -- harmless -- but also miss that one stopped firing."""
    mock_table = MagicMock()
    mock_table.query.side_effect = [
        {"Items": [{"finding_id": "a"}], "LastEvaluatedKey": {"pk": "x", "sk": "y"}},
        {"Items": [{"finding_id": "b", "no_longer_detected": "2026-09-28T00:00:00+00:00"}]},
    ]
    mock_dynamodb.Table.return_value = mock_table

    assert set(handler._existing_findings(mock_table, "pr-1")) == {"a", "b"}


@patch.object(handler, "_write_findings", return_value=(3, 2))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_the_handler_reports_what_the_rescan_preserved(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([], [])
    mock_checkov.return_value = _checkov_report()

    result = handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)

    assert result["preserved_count"] == 3
    assert result["no_longer_detected_count"] == 2


@patch.object(handler, "_write_findings")
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_a_self_check_rescan_touches_nothing(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    """persist=false is remediation-agent proving a fix. It must not write --
    least of all mark every finding on the PR as no longer detected, which a
    rescan of one patched file would otherwise do."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([], [])
    mock_checkov.return_value = _checkov_report()

    result = handler.handler(
        {"pr_id": "pr-1", "s3_prefix": "fixes/pr-1/f1/", "persist": False}, None
    )

    mock_write.assert_not_called()
    assert result["preserved_count"] == 0
    assert result["no_longer_detected_count"] == 0


@patch.object(handler, "dynamodb")
def test_findings_that_collide_on_one_id_are_written_once(mock_dynamodb):
    """A finding id hashes the rule and location but not the resource
    address, so one rule on several resources sharing a line range collapses
    to one id -- four times each for AWS-0031 and CKV_AWS_51 on PugetScope's
    ecr module. The table holds one record per id, so the write and the
    counts have to agree with that."""
    twice = [_finding("f1"), _finding("f1"), _finding("f2")]

    mock_table, preserved, stale = _write(mock_dynamodb, twice, known_ids=["f1", "f2"])

    assert mock_table.update_item.call_count == 2
    assert preserved == 2  # distinct findings, not the three reported
    assert stale == 0


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_return_findings_false_keeps_only_the_counts(
    mock_download, mock_trivy, mock_checkov, mock_write
):
    """The pipeline's Scan state asks for counts only: a Step Functions task
    result is capped at 256KB before a ResultSelector can trim it, and a whole
    repository's findings exceeded it on PugetScope. The findings are still
    written; only the response omits them."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([{
        "ID": "AWS-0132", "Target": "main.tf", "Severity": "HIGH",
        "CauseMetadata": {"StartLine": 1, "EndLine": 3},
    }], [])
    mock_checkov.return_value = _checkov_report()

    result = handler.handler(
        {"pr_id": "pr-1", "s3_prefix": "scans/pr-1/", "return_findings": False}, None)

    assert "findings" not in result
    assert result["finding_count"] == 1
    mock_write.assert_called_once()


@patch.object(handler, "_write_findings", return_value=(0, 0))
@patch.object(handler, "_run_kics", new=_no_kics)
@patch.object(handler, "_run_checkov")
@patch.object(handler, "_run_trivy")
@patch.object(handler, "_download_snapshot")
def test_findings_are_returned_by_default(mock_download, mock_trivy, mock_checkov, mock_write):
    """remediation-agent's self-check, the eval and the external runner read
    the list; the default must not change under them."""
    mock_download.return_value = (["main.tf"], [], {})
    mock_trivy.return_value = ([], [])
    mock_checkov.return_value = _checkov_report()

    assert "findings" in handler.handler({"pr_id": "pr-1", "s3_prefix": "scans/pr-1/"}, None)


# ---------- a finding that only moved lines keeps its id ----------
#
# The id hashes the line range. On cascadesec-testbed #2, write-back's first
# commit added one line to ledger.tf, and the scan of its push stranded 16
# findings below it: each came back under a new id at "raw", and the old
# record -- held fixes, audit trails -- was marked no_longer_detected.

def _known(finding_id, rule_id="CKV_AWS_24", resource="aws_security_group.bastion",
           lines=(30, 40), source="checkov", file="ledger.tf", marked=False):
    item = {"finding_id": finding_id, "source": source, "rule_id": rule_id, "file": file,
            "resource": resource, "line_range": list(lines)}
    if marked:
        item["no_longer_detected"] = "2026-09-28T00:00:00+00:00"
    return item


def _seen(finding_id, rule_id="CKV_AWS_24", resource="aws_security_group.bastion",
          lines=(31, 41), source="checkov", file="ledger.tf"):
    return _finding(finding_id, source=source, rule_id=rule_id, file=file,
                    resource=resource, line_range=list(lines))


def _write_known(mock_dynamodb, findings, known):
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": known}
    mock_dynamodb.Table.return_value = mock_table
    preserved, stale = handler._write_findings("pr-1", findings)
    return mock_table, preserved, stale


def _written_sks(mock_table):
    return [c.kwargs["Key"]["sk"] for c in mock_table.update_item.call_args_list]


@patch.object(handler, "dynamodb")
def test_a_finding_that_moved_lines_keeps_its_id_and_record(mock_dynamodb):
    mock_table, preserved, stale = _write_known(
        mock_dynamodb, [_seen("new-ssh")], [_known("old-ssh")])

    # Written under the old id, with the new lines, and nothing marked gone.
    assert _written_sks(mock_table) == ["FINDING#old-ssh"]
    values = _update_for(mock_table, "old-ssh")["ExpressionAttributeValues"]
    assert values[":line_range"] == [31, 41] and values[":finding_id"] == "old-ssh"
    # The update never overwrites what was decided (status, fix, mappings).
    assert "#status = if_not_exists(#status, :raw)" in _update_for(mock_table, "old-ssh")["UpdateExpression"]
    assert (preserved, stale) == (1, 0)


@patch.object(handler, "dynamodb")
def test_the_testbed_commit_clears_the_fix_and_moves_the_rest(mock_dynamodb):
    """The rotation fix added a line in the KMS key. CKV_AWS_7 really stopped
    firing and has no counterpart, so it is marked; the bastion's SSH finding
    below it only moved, and keeps its record."""
    known = [_known("kms", rule_id="CKV_AWS_7", resource="aws_kms_key.ledger", lines=(3, 17)),
             _known("ssh")]
    mock_table, preserved, stale = _write_known(mock_dynamodb, [_seen("ssh-moved")], known)

    assert (preserved, stale) == (1, 1)
    assert _update_for(mock_table, "kms")["UpdateExpression"] == "SET no_longer_detected = :now"
    assert _update_for(mock_table, "ssh")["ExpressionAttributeValues"][":line_range"] == [31, 41]
    assert "FINDING#ssh-moved" not in _written_sks(mock_table)


@pytest.mark.parametrize("seen", [
    _seen("new", resource="aws_security_group.other"),
    _seen("new", rule_id="CKV_AWS_25"),
    _seen("new", source="trivy"),
    _seen("new", file="other.tf"),
], ids=["other-resource", "other-rule", "other-source", "other-file"])
@patch.object(handler, "dynamodb")
def test_only_the_same_rule_on_the_same_resource_is_paired(mock_dynamodb, seen):
    mock_table, preserved, stale = _write_known(mock_dynamodb, [seen], [_known("old")])

    assert (preserved, stale) == (0, 1)
    assert "FINDING#new" in _written_sks(mock_table)
    assert _update_for(mock_table, "old")["UpdateExpression"] == "SET no_longer_detected = :now"


@patch.object(handler, "dynamodb")
def test_a_finding_with_no_resource_is_never_paired(mock_dynamodb):
    # Nothing tells two of them apart, so they keep today's behaviour.
    mock_table, preserved, stale = _write_known(
        mock_dynamodb, [_seen("new", resource="")], [_known("old", resource="")])

    assert (preserved, stale) == (0, 1)
    assert "FINDING#new" in _written_sks(mock_table)


@patch.object(handler, "dynamodb")
def test_a_finding_already_marked_gone_is_not_revived_by_a_lookalike(mock_dynamodb):
    # It stopped firing in an earlier scan; this one appearing now is new.
    mock_table, _, _ = _write_known(mock_dynamodb, [_seen("new")], [_known("old", marked=True)])

    assert "FINDING#new" in _written_sks(mock_table)
    assert "FINDING#old" not in _written_sks(mock_table)


@patch.object(handler, "dynamodb")
def test_several_instances_on_one_resource_pair_in_line_order(mock_dynamodb):
    # Three open ingress rules in one security group, all pushed down a line.
    known = [_known("a", lines=(10, 12)), _known("b", lines=(20, 22)), _known("c", lines=(30, 32))]
    seen = [_seen("z", lines=(31, 33)), _seen("x", lines=(11, 13)), _seen("y", lines=(21, 23))]
    mock_table, preserved, stale = _write_known(mock_dynamodb, seen, known)

    assert (preserved, stale) == (3, 0)
    assert [_update_for(mock_table, i)["ExpressionAttributeValues"][":line_range"]
            for i in ("a", "b", "c")] == [[11, 13], [21, 23], [31, 33]]


@patch.object(handler, "dynamodb")
def test_when_one_instance_really_went_the_leftover_is_marked(mock_dynamodb):
    known = [_known("a", lines=(10, 12)), _known("b", lines=(20, 22))]
    mock_table, preserved, stale = _write_known(mock_dynamodb, [_seen("x", lines=(11, 13))], known)

    assert (preserved, stale) == (1, 1)
    assert _update_for(mock_table, "a")["ExpressionAttributeValues"][":line_range"] == [11, 13]
    assert _update_for(mock_table, "b")["UpdateExpression"] == "SET no_longer_detected = :now"


@patch.object(handler, "dynamodb")
def test_findings_that_did_not_move_are_left_alone(mock_dynamodb):
    # Same id both times: neither leftover set holds it, so no pairing.
    mock_table, preserved, stale = _write_known(
        mock_dynamodb, [_seen("same"), _seen("new", lines=(50, 51))],
        [_known("same", lines=(31, 41))])

    assert (preserved, stale) == (1, 0)
    assert set(_written_sks(mock_table)) == {"FINDING#same", "FINDING#new"}


# ---------- synthesized CDK templates (docs/sandbox-spec.md §9 step 2) ----------

CDK_TEMPLATE = "infra/cdk.out/ProbeStack.template.json"
CDK_MAP = {
    "app": "infra", "stack": "ProbeStack", "artifact": "ProbeStack",
    "site": {"file": "infra/bin/app.ts", "line": 4},
    "resources": {
        "Data666C94C7": {"lines": [3, 7], "type": "AWS::S3::Bucket", "path": "/ProbeStack/Data/Resource",
                         "file": "infra/lib/storage.ts", "line": 6, "assignments": []},
        "NetSsh9740AB70": {"lines": [174, 198], "type": "AWS::EC2::SecurityGroup",
                           "path": "/ProbeStack/Net/Ssh/Resource", "file": "infra/lib/network.ts", "line": 8,
                           "assignments": [{"property": "SecurityGroupIngress",
                                            "file": "infra/lib/network.ts", "line": 9}]},
        "CDKMetadata": {"lines": [216, 220], "type": "AWS::CDK::Metadata", "path": None,
                        "file": None, "line": None, "assignments": []},
    },
}


def _cdk_finding(line, file=CDK_TEMPLATE, resource="ProbeStack.template.json:3-7"):
    return {"file": file, "line_range": [line, line], "target_type": "cloudformation", "resource": resource}


def test_a_finding_on_a_synthesized_template_is_a_cdk_finding_at_its_source_line():
    finding = _cdk_finding(187)
    handler._cdk_origins([finding], {CDK_TEMPLATE: CDK_MAP})
    assert finding["target_type"] == "cdk"
    assert finding["resource"] == "/ProbeStack/Net/Ssh/Resource"
    origin = finding["origin"]
    assert (origin["file"], origin["line"], origin["logical_id"]) == ("infra/lib/network.ts", 8, "NetSsh9740AB70")
    assert origin["assignments"][0]["line"] == 9


def test_a_resource_with_no_source_line_falls_back_to_the_stacks():
    finding = _cdk_finding(217)
    handler._cdk_origins([finding], {CDK_TEMPLATE: CDK_MAP})
    assert (finding["origin"]["file"], finding["origin"]["line"]) == ("infra/bin/app.ts", 4)
    assert finding["origin"]["logical_id"] == "CDKMetadata"


def test_a_finding_outside_every_resource_is_placed_at_the_stack():
    # KICS's "IAM Access Analyzer Not Enabled" fires on Resources itself.
    finding = _cdk_finding(2)
    handler._cdk_origins([finding], {CDK_TEMPLATE: CDK_MAP})
    assert finding["origin"]["logical_id"] is None
    assert (finding["origin"]["file"], finding["origin"]["line"]) == ("infra/bin/app.ts", 4)
    assert finding["resource"] == "ProbeStack.template.json:3-7"


def test_a_template_without_a_map_is_still_cdk_with_no_origin():
    finding = _cdk_finding(5)
    handler._cdk_origins([finding], {})
    assert finding["target_type"] == "cdk" and finding["origin"] is None


@pytest.mark.parametrize("path", ["infra/template.json", "cdk.out.json", "x/cdk.out",
                                  "infra/cdk.out/manifest.json"])
def test_only_templates_under_cdk_out_are_cdk(path):
    finding = _cdk_finding(5, file=path)
    handler._cdk_origins([finding], {path: CDK_MAP})
    assert finding["target_type"] == "cloudformation" and "origin" not in finding


def test_source_maps_are_read_beside_their_templates(tmp_path):
    work = tmp_path
    (work / "infra" / "cdk.out").mkdir(parents=True)
    downloaded = [str(work / "infra" / "cdk.out" / "ProbeStack.template.json"), str(work / "main.tf")]
    s3 = MagicMock()
    s3.get_object.return_value = {"Body": MagicMock(read=lambda: json.dumps(CDK_MAP).encode())}
    with patch.object(handler, "s3", s3):
        maps = handler._cdk_source_maps("bucket", "scans/pr-1/", downloaded, str(work))
    assert maps == {CDK_TEMPLATE: CDK_MAP}
    assert s3.get_object.call_args.kwargs["Key"] == "scans/pr-1/infra/cdk.out/ProbeStack.template.sources"


def test_a_missing_or_unreadable_map_is_skipped(tmp_path):
    downloaded = [str(tmp_path / "cdk.out" / "A.template.json"), str(tmp_path / "cdk.out" / "B.template.json")]
    s3 = MagicMock()
    s3.get_object.side_effect = [ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject"),
                                 {"Body": MagicMock(read=lambda: b"\xff")}]
    with patch.object(handler, "s3", s3):
        assert handler._cdk_source_maps("bucket", "scans/pr-1/", downloaded, str(tmp_path)) == {}


def test_cdk_dirs_name_the_apps_that_synthesized(tmp_path):
    downloaded = [str(tmp_path / p) for p in (
        "infra/cdk.out/A.template.json", "infra/cdk.out/assembly-Prod/B.template.json",
        "cdk.out/Root.template.json", "main.tf")]
    assert handler._cdk_dirs(downloaded, str(tmp_path)) == {"infra/cdk.out", "cdk.out"}


@patch.object(handler, "dynamodb")
def test_a_cdk_finding_whose_app_did_not_synthesize_is_not_marked_gone(mock_dynamodb):
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": [
        {"finding_id": "held", "file": "infra/cdk.out/ProbeStack.template.json"},
        {"finding_id": "removed-stack", "file": "svc/cdk.out/Old.template.json"},
        {"finding_id": "tf", "file": "main.tf"},
    ]}
    mock_dynamodb.Table.return_value = mock_table
    # svc synthesized this time (without its old stack); infra did not.
    assert handler._write_findings("pr-1", [], {"svc/cdk.out"}) == (0, 2)
    marked = sorted(c.kwargs["Key"]["sk"] for c in mock_table.update_item.call_args_list)
    assert marked == ["FINDING#removed-stack", "FINDING#tf"]


@patch.object(handler, "dynamodb")
def test_a_cdk_findings_origin_is_written_and_others_get_none(mock_dynamodb):
    mock_table = MagicMock()
    mock_table.query.return_value = {"Items": []}
    mock_dynamodb.Table.return_value = mock_table
    cdk = {**_finding("c1"), "target_type": "cdk", "origin": {"file": "a.ts", "line": 3}}
    handler._write_findings("pr-1", [cdk, _finding("t1")])
    calls = {c.kwargs["Key"]["sk"]: c.kwargs for c in mock_table.update_item.call_args_list}
    assert "origin = :origin" in calls["FINDING#c1"]["UpdateExpression"]
    assert calls["FINDING#c1"]["ExpressionAttributeValues"][":origin"] == {"file": "a.ts", "line": 3}
    assert "origin" not in calls["FINDING#t1"]["UpdateExpression"]


@patch.object(handler, "_download_snapshot", return_value=([], [], {}))
def test_an_empty_prefix_is_allowed_when_asked(_download):
    out = handler.handler({"pr_id": "p", "s3_prefix": "scans/p/", "allow_empty": True,
                           "return_findings": False}, None)
    assert out == {"pr_id": "p", "finding_count": 0, "scan_errors": [],
                   "preserved_count": 0, "no_longer_detected_count": 0}
    with pytest.raises(ValueError, match="no IaC files"):
        handler.handler({"pr_id": "p", "s3_prefix": "scans/p/"}, None)


# ---------- checkov's severities, from the corpus ----------
#
# checkov rates none of its findings offline, so a gate on severity left
# all of them out. corpus/checkov_severity.json rates each rule, and the
# finding says the rating is ours.

def _checkov_check(rule_id, severity=None):
    return {"check_id": rule_id, "check_name": rule_id, "resource": "aws_s3_bucket.b",
            "file_path": "/main.tf", "file_line_range": [1, 3], "severity": severity}


def test_a_rated_checkov_rule_takes_the_corpus_severity_and_says_whose():
    [finding] = handler._normalize_checkov(_checkov_report([_checkov_check("CKV_AWS_24")]), "pr-1")
    assert (finding["severity"], finding["severity_source"]) == ("HIGH", "cascadesec")


def test_an_unrated_checkov_rule_stays_unknown():
    [finding] = handler._normalize_checkov(_checkov_report([_checkov_check("CKV_NOT_A_RULE")]), "pr-1")
    assert finding["severity"] == "UNKNOWN"
    assert "severity_source" not in finding


def test_checkovs_own_severity_wins_over_ours():
    """With a Prisma key checkov rates its findings; that rating is the
    tool's, and nothing calls it ours."""
    [finding] = handler._normalize_checkov(_checkov_report([_checkov_check("CKV_AWS_24", "low")]), "pr-1")
    assert finding["severity"] == "LOW"
    assert "severity_source" not in finding


@patch.object(handler, "dynamodb")
def test_the_record_keeps_whose_rating_it_is_and_drops_it_when_the_tool_rates(mock_dynamodb):
    ours = _finding("f1", source="checkov", rule_id="CKV_AWS_24", severity_source="cascadesec")
    tools = _finding("f2", source="trivy")
    mock_table, _, _ = _write(mock_dynamodb, [ours, tools])

    rated = _update_for(mock_table, "f1")
    assert "severity_source = :severity_source" in rated["UpdateExpression"]
    assert rated["ExpressionAttributeValues"][":severity_source"] == "cascadesec"
    plain = _update_for(mock_table, "f2")
    assert plain["UpdateExpression"].endswith("REMOVE no_longer_detected, iac_type, severity_source")


def test_without_the_ratings_file_checkov_findings_stay_unknown(monkeypatch, caplog):
    """A mis-built image must not stop the scan: UNKNOWN is the honest
    severity for a finding nobody rated, and the log says why."""
    monkeypatch.setattr(handler, "_checkov_severity", None)
    monkeypatch.setattr(handler.os.path, "isfile", lambda path: False)
    [finding] = handler._normalize_checkov(_checkov_report([_checkov_check("CKV_AWS_24")]), "pr-1")
    assert finding["severity"] == "UNKNOWN"
    assert "no checkov_severity.json" in caplog.text
    monkeypatch.setattr(handler, "_checkov_severity", None)
