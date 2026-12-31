"""remediation-agent's CDK path (docs/sandbox-spec.md §9 step 3).

The handler drafts one resource's fix, yields a re-synth to the state
machine, and resumes with its result. These tests play the state machine:
each call's output is the next call's input, with `sandbox_result` added
where the sandbox would have run.
"""

import io
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

import handler
from cascadesec_core import cdk
from cascadesec_core.drafting import OUTPUT_SCHEMA
from cascadesec_core.fixes import Runtime
from cascadesec_core.memory import MemoryBlobStore
from conftest import condition, removed, values as written_values

PR = "gh-1-4"
SOURCE = "infra/lib/storage.ts"
TEMPLATE = "infra/cdk.out/ProbeStack.template.json"
RUN = "a" * 32
PROJECT = f"projects/{PR}/sha.tgz"
DATA, LOGS = "/ProbeStack/Data/Resource", "/ProbeStack/Logs/Resource"
B1, B2, K1, S1 = "b1b1b1b1b1b1b1b1", "b2b2b2b2b2b2b2b2", "k1k1k1k1k1k1k1k1", "s1s1s1s1s1s1s1s1"

ORIGINAL = "export function addStorage(scope) {\n  new s3.Bucket(scope, 'Data');\n  new s3.Bucket(scope, 'Logs');\n}\n"


def finding(fid, rule, path, line, severity="HIGH", source="trivy", file=SOURCE, logical_id="X"):
    return {"pk": f"PR#{PR}", "sk": f"FINDING#{fid}", "finding_id": fid, "status": "mapped",
            "target_type": "cdk", "source": source, "rule_id": rule, "severity": severity,
            "file": TEMPLATE, "resource": path or "", "title": f"title of {rule}",
            "line_range": [3, 7],
            "control_mappings": [{"framework": "CIS-AWS-1.4", "control_id": "2.1.1"}],
            "origin": {"app": "infra", "file": file, "line": line, "construct_path": path,
                       "logical_id": logical_id, "type": "AWS::S3::Bucket", "assignments": []}}


class FakeTable:
    def __init__(self, items):
        self.items = {i["sk"]: i for i in items}

    def query(self, **kw):
        return {"Items": [dict(i) for i in self.items.values()]}

    def update_item(self, **kw):
        item, values = self.items[kw["Key"]["sk"]], written_values(kw)
        attribute, expected = condition(kw) or (None, None)
        if attribute and item.get(attribute) != expected:
            raise ClientError({"Error": {"Code": "ConditionalCheckFailedException"}}, "UpdateItem")
        for path, value in values.items():
            *parents, leaf = path.split(".")
            target = item
            for name in parents:
                target = target[name]
            target[leaf] = value
        for name in removed(kw):
            item.pop(name, None)
        return {"Attributes": dict(item)}

    def put_item(self, Item):
        self.events = getattr(self, "events", []) + [Item]


class FakeS3:
    def __init__(self, objects):
        self.objects = dict(objects)

    def get_object(self, Bucket, Key, Range=None):
        if Key not in self.objects:
            raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
        data = self.objects[Key]
        return {"Body": io.BytesIO(data if isinstance(data, bytes) else data.encode())}

    def put_object(self, Bucket, Key, Body, **kw):
        self.objects[Key] = Body


def source_map(paths):
    return json.dumps({"resources": {f"L{i}": {"path": p} for i, p in enumerate(paths)}})


class World:
    """DynamoDB, S3, the scanner and the model, faked together."""

    def __init__(self, items, drafts, scans):
        self.table = FakeTable(items)
        self.s3 = FakeS3({
            f"scans/{PR}/{SOURCE}": ORIGINAL,
            f"scans/{PR}/{TEMPLATE}": json.dumps({"Resources": {"X": {"Type": "AWS::S3::Bucket"}}}),
            f"scans/{PR}/{TEMPLATE[:-5]}.sources": source_map([DATA, LOGS]),
        })
        self.drafts = list(drafts)    # model responses, in order
        self.scans = list(scans)      # (scanner findings, construct paths) per re-synth, in order
        self.prompts, self.scanned = [], []

    def invoke(self, FunctionName, InvocationType, Payload):
        payload = json.loads(Payload)
        self.scanned.append(payload["s3_prefix"])
        findings, paths = self.scans.pop(0)
        self.s3.objects[payload["s3_prefix"] + TEMPLATE[:-5] + ".sources"] = source_map(paths)
        return {"Payload": io.BytesIO(json.dumps({"findings": findings, "scan_errors": []}).encode())}

    def create(self, **kw):
        self.prompts.append(kw["messages"][0]["content"])
        draft = self.drafts.pop(0)
        # A draft is its file's content, or a dict with assumptions or
        # required_elsewhere too.
        draft = draft if isinstance(draft, dict) else {"content": draft}
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=json.dumps({
            "corrected_file_content": draft["content"], "rationale": getattr(self, "create_rationale", "fixed"),
            "assumptions": draft.get("assumptions", []), "questions": [],
            "required_elsewhere": draft.get("required_elsewhere", [])}))])

    def __enter__(self):
        dynamodb = SimpleNamespace(Table=lambda name: self.table)
        client = SimpleNamespace(messages=SimpleNamespace(create=self.create))
        self.patches = [patch.object(handler, "dynamodb", dynamodb), patch.object(handler, "s3", self.s3),
                        patch.object(handler, "lambda_client", SimpleNamespace(invoke=self.invoke)),
                        patch.object(handler, "_get_anthropic_client", lambda: client),
                        patch.object(handler, "CONTEXT_AGENT_FUNCTION_NAME", None)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()

    def status(self, fid):
        return self.table.items[f"FINDING#{fid}"]["status"]


def first_event():
    return {"pr_id": PR, "file": SOURCE,
            "synth": [{"app_dir": "infra", "status": "ok", "run_id": RUN, "templates": [TEMPLATE]}],
            "cdk_runs": [{"app_dir": "infra", "project_key": PROJECT}]}


def resumed(out, status="ok", **extra):
    """What the state machine passes back after running out["sandbox"]."""
    event = {k: v for k, v in out.items() if k != "sandbox"}
    event["sandbox_result"] = {"status": status, "templates": [TEMPLATE], **extra}
    return event


def scanned(*triples):
    return [{"finding_id": f"r{i}", "source": s, "rule_id": r, "resource": res, "title": f"title of {r}"}
            for i, (s, r, res) in enumerate(triples)]


def items():
    return [finding(B1, "AWS-0086", DATA, 2), finding(B2, "CKV_AWS_18", DATA, 2, severity="UNKNOWN", source="checkov"),
            finding(K1, "AWS-0132", LOGS, 3)]


def test_a_file_is_fixed_one_resource_at_a_time_through_the_sandbox():
    fix_data = ORIGINAL.replace("'Data')", "'Data', { versioned: true })")
    fix_logs_1 = fix_data.replace("'Logs')", "'Logs', { encryptionKey: new kms.Key(scope, 'LogsKey') })")
    fix_logs_2 = fix_logs_1.replace("new kms.Key(scope, 'LogsKey')", "new kms.Key(scope, 'LogsKey', { enableKeyRotation: true })")
    world = World(items(), drafts=[fix_data, fix_logs_1, fix_logs_2], scans=[
        # the bucket's fix: both its findings gone, the log bucket's still there
        (scanned(("trivy", "AWS-0132", LOGS)), [DATA, LOGS]),
        # the log bucket's first draft: cleared, but its new key has no rotation
        (scanned(("trivy", "AWS-0065", "/ProbeStack/LogsKey/Resource")), [DATA, LOGS, "/ProbeStack/LogsKey/Resource"]),
        # the redraft: nothing left
        (scanned(), [DATA, LOGS, "/ProbeStack/LogsKey/Resource"]),
    ])
    with world:
        out = handler.handler(first_event(), None)
        # 1. The bucket, most severe finding first: drafted and handed to the sandbox.
        req = out["sandbox"]
        assert req == {"kind": "cdk-resynth", "phases": ["execute"], "timeout_seconds": 600, "pr_id": PR,
                       "app_dir": "infra", "project_key": PROJECT, "deps_run_id": RUN, "finding_id": B1,
                       "patch_path": SOURCE, "attempt": 1}
        assert world.s3.objects[f"fixes/{PR}/{B1}/{SOURCE}"] == fix_data.encode()
        assert "AWS-0086" in world.prompts[0] and "CKV_AWS_18" in world.prompts[0]
        assert world.status(B1) == "mapped"  # nothing decided until the re-synth is scanned

        # 2. Re-synthesized: both bucket findings cleared; the next resource is drafted.
        out = handler.handler(resumed(out), None)
        assert world.scanned == [f"fixes/{PR}/{B1}/synth-1/"]
        assert world.status(B1) == "fix-proposed" and world.status(B2) == "superseded"
        fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
        assert fix["file"] == SOURCE and fix["self_check_passed"] and fix["applies_after"] == []
        assert out["sandbox"]["finding_id"] == K1

        # 3. The log bucket's fix brought a finding on the key it made: one redraft.
        out = handler.handler(resumed(out), None)
        assert out["sandbox"]["attempt"] == 2 and out["sandbox"]["finding_id"] == K1
        assert "AWS-0065" in world.prompts[2] and "previous draft" in world.prompts[2]
        assert world.status(K1) == "mapped"

        # 4. The redraft is clean, and chained on the bucket's fix.
        out = handler.handler(resumed(out), None)
        assert world.scanned[-1] == f"fixes/{PR}/{K1}/synth-2/"
        assert "sandbox" not in out and out["remaining"] == 0
        assert world.status(K1) == "fix-proposed"
        fix = world.table.items[f"FINDING#{K1}"]["proposed_fix"]
        assert [a["finding_id"] for a in fix["applies_after"]] == [B1]
        assert out["fix_proposed_count"] == 2 and out["superseded_count"] == 1


def test_new_findings_still_there_after_the_redraft_hold_the_fix():
    key = "/ProbeStack/LogsKey/Resource"
    world = World([finding(K1, "AWS-0132", LOGS, 3)], drafts=["a", "b"], scans=[
        (scanned(("trivy", "AWS-0065", key)), [DATA, LOGS, key]),
        (scanned(("trivy", "AWS-0065", key)), [DATA, LOGS, key]),
    ])
    with world:
        out = handler.handler(first_event(), None)
        out = handler.handler(resumed(out), None)
        out = handler.handler(resumed(out), None)
    fix = world.table.items[f"FINDING#{K1}"]["proposed_fix"]
    assert world.status(K1) == "needs-human-only"
    assert fix["cleared"] is True and fix["self_check_new_findings"] == [f"trivy:AWS-0065 on {key}"]
    assert "sandbox" not in out


def test_a_finding_the_fix_did_not_clear_is_left_for_the_next_run():
    world = World(items()[:2], drafts=["fixed"], scans=[
        (scanned(("checkov", "CKV_AWS_18", DATA)), [DATA, LOGS]),
    ])
    with world:
        out = handler.handler(first_event(), None)
        handler.handler(resumed(out), None)
    assert world.status(B1) == "fix-proposed"
    assert world.status(B2) == "not-drafted"
    assert "did not clear it" in world.table.items[f"FINDING#{B2}"]["not_drafted_reason"]


def test_the_fix_is_held_on_the_first_finding_it_cleared():
    world = World(items()[:2], drafts=["fixed"], scans=[
        (scanned(("trivy", "AWS-0086", DATA)), [DATA, LOGS]),
    ])
    with world:
        out = handler.handler(first_event(), None)
        handler.handler(resumed(out), None)
    # B1 led the draft, but only B2 cleared: the fix is on B2, copied there.
    assert world.status(B2) == "fix-proposed"
    assert world.s3.objects[f"fixes/{PR}/{B2}/{SOURCE}"] == b"fixed"
    assert world.status(B1) == "not-drafted"


def test_a_construct_the_fix_removed_holds_it_for_review():
    world = World(items()[:2], drafts=["no bucket"], scans=[(scanned(), [LOGS])])
    with world:
        out = handler.handler(first_event(), None)
        handler.handler(resumed(out), None)
    fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
    assert world.status(B1) == "needs-human-only" and fix["dropped_resources"] == [DATA]
    # The rescan did clear it, so the finding it took with it is superseded.
    assert world.status(B2) == "superseded"


def test_work_required_elsewhere_holds_a_cdk_fix_too():
    """The CDK prompt carries the same definition, and its gate reads the
    same field: a clean re-synth does not make a key usable by the role
    that has to read through it."""
    needs = ["Grant the role that reads Data kms:Decrypt on the new key."]
    world = World(items()[:2], drafts=[{"content": "fixed", "required_elsewhere": needs}],
                  scans=[(scanned(), [DATA, LOGS])])
    with world:
        out = handler.handler(first_event(), None)
        handler.handler(resumed(out), None)
    fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
    assert world.status(B1) == "needs-human-only"
    assert fix["self_check_passed"] is False and fix["required_elsewhere"] == needs
    assert "such as a required parameter or variable with no default" in " ".join(world.prompts[0].split())


def test_a_draft_saved_before_required_elsewhere_still_decides():
    """A CDK draft waits in S3 for its re-synth. One saved by the previous
    version has no required_elsewhere key, and must not fail the resume."""
    world = World(items()[:2], drafts=["fixed"], scans=[(scanned(), [DATA, LOGS])])
    with world:
        out = handler.handler(first_event(), None)
        key = f"fixes/{PR}/{B1}/pending.json"
        saved = json.loads(world.s3.objects[key])
        del saved["required_elsewhere"]
        world.s3.objects[key] = json.dumps(saved).encode()
        handler.handler(resumed(out), None)
    assert world.status(B1) == "fix-proposed"


@pytest.mark.parametrize("status,reason", [("failed", "the app exited 1"), ("error", "States.Timeout")])
def test_a_fix_that_does_not_synthesize_is_unverified(status, reason):
    world = World(items()[:2], drafts=["broken"], scans=[])
    with world:
        out = handler.handler(first_event(), None)
        out = handler.handler(resumed(out, status=status, reason=reason), None)
    fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
    assert world.status(B1) == "needs-human-only"
    assert fix["scan_errors"] == [f"the fixed app did not synthesize ({status}): {reason}"]
    assert world.status(B2) == "not-drafted"
    assert world.scanned == []


@pytest.mark.parametrize("suppression", [
    "Bucket.node.addMetadata('checkov', { skip: [{ id: 'CKV_AWS_18' }] });",
    "NagSuppressions.addResourceSuppressions(bucket, [{ id: 'AwsSolutions-S1' }]);",
    "// checkov:skip=CKV_AWS_18",
])
def test_a_fix_that_silences_the_scanner_never_reaches_the_sandbox(suppression):
    world = World(items()[:2], drafts=[ORIGINAL + suppression + "\n"], scans=[])
    with world:
        out = handler.handler(first_event(), None)
    assert "sandbox" not in out
    fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
    assert world.status(B1) == "needs-human-only" and fix["suppression_attempt"]
    assert world.status(B2) == "not-drafted"


def test_a_finding_about_the_whole_stack_is_not_drafted():
    stack_level = finding(S1, "8d29754a", None, 4, source="kics", file=SOURCE)
    world = World([stack_level], drafts=[], scans=[])
    with world:
        out = handler.handler(first_event(), None)
    assert "sandbox" not in out and world.status(S1) == "not-drafted"
    assert "stack as a whole" in world.table.items[f"FINDING#{S1}"]["not_drafted_reason"]


def test_without_a_synth_this_run_nothing_is_drafted():
    world = World(items(), drafts=[], scans=[])
    with world:
        event = first_event()
        event["synth"] = [{"app_dir": "infra", "status": "unavailable", "templates": []}]
        out = handler.handler(event, None)
    assert "sandbox" not in out
    assert {world.status(f) for f in (B1, B2, K1)} == {"not-drafted"}
    assert world.prompts == []


def test_the_budget_counts_model_calls(monkeypatch):
    monkeypatch.setattr(handler, "MAX_DRAFTS_PER_FILE", 1)
    world = World(items(), drafts=["fixed"], scans=[(scanned(("trivy", "AWS-0132", LOGS)), [DATA, LOGS])])
    with world:
        out = handler.handler(first_event(), None)
        out = handler.handler(resumed(out), None)
    assert world.status(B1) == "fix-proposed"
    assert world.status(K1) == "not-drafted" and "sandbox" not in out


def test_only_a_cdk_source_takes_this_path():
    assert cdk.is_cdk_source("infra/lib/storage.ts")
    assert not cdk.is_cdk_source("main.tf") and not cdk.is_cdk_source(None)


def test_a_fix_drafted_on_an_older_file_is_reopened_and_redrafted():
    stale = finding(B1, "AWS-0086", DATA, 2)
    stale.update(status="fix-proposed", proposed_fix={
        "diff": "-old\n+new", "file": SOURCE, "base_sha256": "not-the-current-file"})
    world = World([stale], drafts=["fixed again"], scans=[])
    with world:
        out = handler.handler(first_event(), None)
    # Back to mapped, on the record and in the audit trail, then redrafted.
    assert world.table.events and "stale" in json.dumps(world.table.events[0])
    assert out["sandbox"]["finding_id"] == B1
    assert world.s3.objects[f"fixes/{PR}/{B1}/{SOURCE}"] == b"fixed again"


# --- the empty rationale (27 of 154 fixes, Sept-Oct 2026) ---------------------------

def test_the_rationale_is_asked_for_before_the_file():
    assert list(OUTPUT_SCHEMA["properties"])[:2] == ["rationale", "corrected_file_content"]
    assert OUTPUT_SCHEMA["required"][0] == "rationale"


@pytest.mark.parametrize("rationale,empty", [("", 1), ("   \n", 1), (None, 1), ("Encrypts the bucket.", 0)])
def test_every_draft_counts_whether_it_came_with_a_rationale(capsys, rationale, empty):
    out = handler._record_rationale({"rationale": rationale}, finding_id="f", call="draft")
    assert out == {"rationale": rationale}
    line = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert line["RationaleEmpty"] == empty and line["call"] == "draft"
    assert line["_aws"]["CloudWatchMetrics"][0]["Metrics"] == [{"Name": "RationaleEmpty", "Unit": "Count"}]


def test_a_fix_without_a_rationale_says_so_on_the_record():
    world = World(items()[:2], drafts=["fixed"], scans=[(scanned(), [DATA, LOGS])])
    world.create_rationale = ""
    with world:
        out = handler.handler(first_event(), None)
        handler.handler(resumed(out), None)
    fix = world.table.items[f"FINDING#{B1}"]["proposed_fix"]
    assert fix["rationale"] == "" and fix["rationale_missing"] is True


def test_the_three_cdk_calls_are_told_apart():
    calls = []

    def draft(prompt, finding_id, call):
        calls.append(call)
        return {"corrected_file_content": "x", "rationale": "r", "questions": ["Is it public?"] if len(calls) == 1 else []}

    blobs = MemoryBlobStore()
    blobs.put(SOURCE, b"c")
    rt = Runtime(records=None, blobs=blobs, draft=draft, scan=None, ask=lambda pr_id, questions: [
        {"question": q, "answer": "no", "explanation": "", "citations": []} for q in questions])
    state = {"drafts": 0, "chain": {"content_key": SOURCE, "templates_prefix": "t/", "applies_after": [],
                                    "base_sha256": "h"}}
    run = {"app_dir": "infra", "project_key": PROJECT, "run_id": RUN}
    group = [finding(B1, "AWS-0086", DATA, 2)]
    cdk._draft(rt, PR, SOURCE, run, state, DATA, group, attempt=1)
    cdk._draft(rt, PR, SOURCE, run, state, DATA, group, attempt=2, introduced=["trivy AWS-0065 on k"])
    assert calls == ["cdk-draft", "cdk-answers", "cdk-redraft"]


def test_a_held_fix_branches_off_and_the_next_is_drafted_without_it():
    # Decided 2026-10-11: on testbed #4 the security group's passing fix was
    # drafted on two held ones, and none of the three could be posted.
    held = {"content": ORIGINAL.replace("'Data')", "'Data', { encryptionKey: key })"),
            "assumptions": ["nothing else needs the key"]}
    world = World(items(), drafts=[held, "logs fixed"], scans=[
        (scanned(("trivy", "AWS-0132", LOGS)), [DATA, LOGS]),
        (scanned(("trivy", "AWS-0086", DATA), ("checkov", "CKV_AWS_18", DATA)), [DATA, LOGS]),
    ])
    with world:
        out = handler.handler(first_event(), None)
        out = handler.handler(resumed(out), None)
        assert world.status(B1) == "needs-human-only" and world.status(B2) == "superseded"
        # The log bucket is drafted on the original file, not on the held fix.
        assert "encryptionKey: key" not in world.prompts[1]
        handler.handler(resumed(out), None)
    fix = world.table.items[f"FINDING#{K1}"]["proposed_fix"]
    assert world.status(K1) == "fix-proposed" and fix["applies_after"] == []
    # Its rescan baseline is the original scan's, so the held fix's findings
    # still firing in it are not "new".
    assert fix["self_check_new_findings"] == []
