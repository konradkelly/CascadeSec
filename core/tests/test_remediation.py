"""Remediation with no AWS under it: the loop over the memory stores, with a
scripted model and a scanner that reads the corrected file. What each gate
and rule does is tested where remediation-agent runs them (lambda/
remediation-agent); this holds the core to working from its ports alone,
which is what the local runtime will give it."""

import re

import pytest

from cascadesec_core.blobs import NotFound
from cascadesec_core.chain import content_sha256, diff_sha256
from cascadesec_core.fixes import Runtime
from cascadesec_core.memory import MemoryBlobStore, MemoryRecordStore
from cascadesec_core.remediation import remediate

PR, FILE = "local-1", "main.tf"
ORIGINAL = 'resource "aws_s3_bucket" "a" {\n  open = true\n  logs = false\n}\n'


def scan_text(text):
    """A scanner with two rules, on the lines that break them."""
    rules = {"OPEN": "open = true", "LOGS": "logs = false"}
    return [{"finding_id": f"scan-{rule}", "source": "toy", "rule_id": rule, "resource": "aws_s3_bucket.a", "file": FILE}
            for rule, line in rules.items() if line in text]


class World:
    def __init__(self, drafts, **runtime):
        self.records, self.blobs = MemoryRecordStore(), MemoryBlobStore()
        self.blobs.put(f"scans/{PR}/{FILE}", ORIGINAL.encode())
        for finding_id, rule, line in (("f1", "OPEN", 2), ("f2", "LOGS", 3)):
            self.records.put({
                "pk": f"PR#{PR}", "sk": f"FINDING#{finding_id}", "finding_id": finding_id, "status": "mapped",
                "source": "toy", "rule_id": rule, "resource": "aws_s3_bucket.a", "severity": "HIGH", "file": FILE,
                "line_range": [line, line], "target_type": "terraform",
                "control_mappings": [{"framework": "CIS-AWS-1.4", "control_id": "2.1.1"}]})
        self.drafts, self.prompts, self.scans = list(drafts), [], []
        self.rt = Runtime(records=self.records, blobs=self.blobs, draft=self.draft, scan=self.scan, **runtime)

    def draft(self, prompt, finding_id, call):
        self.prompts.append((finding_id, call, prompt))
        base = prompt.split("Current file contents:\n", 1)[1].split("\n\nReturn the complete corrected", 1)[0]
        made = self.drafts.pop(0)
        made = made if isinstance(made, dict) else {"edit": made}
        return {"corrected_file_content": base.replace(*made.pop("edit")), "rationale": "why", "assumptions": [],
                "questions": [], "required_elsewhere": [], **made}

    def scan(self, label, prefix):
        self.scans.append((label, prefix))
        [key] = self.blobs.list(prefix)
        return scan_text(self.blobs.get(key).decode()), []

    def finding(self, finding_id):
        return self.records.get(f"PR#{PR}", f"FINDING#{finding_id}")


CLOSE = ("open = true", "open = false")
LOG = ("logs = false", "logs = true")


def test_a_file_is_fixed_and_chained_with_no_cloud():
    world = World([CLOSE, LOG])
    result = remediate(world.rt, {"pr_id": PR, "file": FILE})

    assert (result["fix_proposed_count"], result["error_count"], result["remaining"]) == (2, 0, 0)
    first, second = world.finding("f1"), world.finding("f2")
    assert first["status"] == second["status"] == "fix-proposed"
    assert first["proposed_fix"]["base_sha256"] == second["proposed_fix"]["base_sha256"] == content_sha256(ORIGINAL)
    assert second["proposed_fix"]["applies_after"] == [
        {"finding_id": "f1", "diff_sha256": diff_sha256(first["proposed_fix"]["diff"])}]
    # The chain's last file carries both edits.
    assert world.blobs.get(f"fixes/{PR}/f2/{FILE}").decode() == ORIGINAL.replace(*CLOSE).replace(*LOG)
    assert world.scans == [(f"{PR}-self-check-f1", f"fixes/{PR}/f1/"), (f"{PR}-self-check-f2", f"fixes/{PR}/f2/")]


def test_line_numbers_read_as_numbers_in_the_prompt():
    """DynamoDB's own library gives Decimal, and the prompt printed it:
    `line_range: [Decimal('2'), Decimal('2')]`."""
    world = World([CLOSE, LOG])
    remediate(world.rt, {"pr_id": PR, "file": FILE})
    assert re.search(r"^  line_range: \[2, 2\]$", world.prompts[0][2], re.M)


def test_a_fix_that_clears_nothing_is_held_and_never_built_on():
    world = World([("aws_s3_bucket", "aws_s3_bucket"), LOG])
    result = remediate(world.rt, {"pr_id": PR, "file": FILE})
    assert (result["needs_human_only_count"], result["fix_proposed_count"]) == (1, 1)
    assert world.finding("f1")["proposed_fix"]["cleared"] is False
    assert world.finding("f2")["proposed_fix"]["applies_after"] == []


def test_without_a_time_limit_the_loop_never_yields_and_with_one_it_resumes():
    left = iter([10, 0])
    world = World([CLOSE, LOG], time_left_ms=lambda: next(left), reserve_ms=5)
    stopped = remediate(world.rt, {"pr_id": PR, "file": FILE})
    assert (stopped["remaining"], stopped["resume_from"]) == (1, "f1")
    finished = remediate(world.rt._replace(time_left_ms=lambda: float("inf")), stopped)
    assert (finished["remaining"], finished["fix_proposed_count"]) == (0, 2)
    assert world.finding("f2")["proposed_fix"]["applies_after"][0]["finding_id"] == "f1"


@pytest.mark.parametrize("can_ask", [True, False])
def test_a_draft_may_ask_only_when_something_can_answer(can_ask):
    asked = []

    def ask(pr_id, questions):
        asked.append((pr_id, questions))
        return [{"question": q, "answer": "no", "explanation": "nothing reads it", "citations": []} for q in questions]

    drafts = [{"edit": CLOSE, "questions": ["Is it public?"]}] + ([CLOSE] if can_ask else []) + [LOG]
    world = World(drafts, ask=ask if can_ask else None)
    remediate(world.rt, {"pr_id": PR, "file": FILE})
    assert asked == ([(PR, ["Is it public?"])] if can_ask else [])
    # Unanswered, the question holds the fix.
    assert world.finding("f1")["status"] == ("fix-proposed" if can_ask else "needs-human-only")
    assert [call for finding_id, call, _ in world.prompts if finding_id == "f1"] == (
        ["draft", "redraft"] if can_ask else ["draft"])


def test_a_scan_that_did_not_happen_decides_nothing():
    world = World([CLOSE, LOG])

    def crashed(label, prefix):
        raise RuntimeError("the scanner crashed")

    result = remediate(world.rt._replace(scan=crashed), {"pr_id": PR, "file": FILE})
    assert result["error_count"] == 2
    assert world.finding("f1")["status"] == world.finding("f2")["status"] == "mapped"


def test_a_missing_snapshot_fails_the_file_and_no_other():
    world = World([])
    world.blobs.delete(f"scans/{PR}/{FILE}")
    with pytest.raises(NotFound):
        world.blobs.get(f"scans/{PR}/{FILE}")
    assert remediate(world.rt, {"pr_id": PR, "file": FILE})["error_count"] == 2


def test_a_reviewers_decision_made_meanwhile_is_not_reopened():
    """G3, through the loop: the fix is stale, and is rejected between the
    read and the write."""
    world = World([LOG])
    world.records.update(f"PR#{PR}", "FINDING#f1", set={
        "status": "fix-proposed", "proposed_fix": {"diff": "d", "base_sha256": "an older file", "applies_after": []}})
    update = world.records.update

    def rejected_first(pk, sk, **kwargs):
        if sk == "FINDING#f1" and kwargs.get("condition"):
            update(pk, sk, set={"status": "needs-human-only"})
        return update(pk, sk, **kwargs)

    world.records.update = rejected_first
    remediate(world.rt, {"pr_id": PR, "file": FILE})
    assert world.finding("f1")["status"] == "needs-human-only"
    assert world.records.query(f"PR#{PR}#FINDING#f1") == []
