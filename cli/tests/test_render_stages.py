"""What `cascadesec show` says about a fix's stage: approved is not
resolved, an edit is not a failure, and a pass says what it means
(docs/completion.md phase 1 step 6)."""

import io

from cascadesec import render


def show(status, fix):
    stream = io.StringIO()
    render.show({
        "pr_id": "gh-1-2",
        "finding": {"finding_id": "f1", "source": "trivy", "rule_id": "AWS-0086", "file": "s3.tf",
                    "line_range": [1, 3], "severity": "HIGH", "status": status,
                    "control_mappings": [{"framework": "NIST-800-53-r5", "control_id": "AC-3"}],
                    "proposed_fix": fix},
        "unmet_prerequisites": [],
        "events": [],
    }, render.Out(stream))
    return stream.getvalue()


def test_an_approved_edit_is_not_rechecked_and_not_told_do_not_apply():
    out = show("resolved", {"diff": "--- a\n+++ b\n+x\n", "agent_diff": "--- a\n+++ b\n+y\n",
                            "rationale": "Block public ACLs.", "self_check_passed": False,
                            "cleared": False, "self_check_new_findings": [], "scan_errors": []})

    assert "Approved, edited, not re-checked" in out
    assert "Not re-checked" in out
    assert "the scan of the commit it lands in is its check" in out
    # The failure alert used to fire here: "the fix did not clear it. Do not
    # apply as-is", about an edit nothing had scanned.
    assert "did not clear it" not in out
    assert "Do not apply as-is" not in out
    assert "Resolved" not in out


def test_a_passing_fix_says_what_it_passed_and_what_none_stated_means():
    out = show("fix-proposed", {"diff": "--- a\n+++ b\n+x\n", "rationale": "Block public ACLs.",
                                "self_check_passed": True, "cleared": True})

    assert "What this fix passed." in out
    assert "none stated is not the same as none needed" in out.replace("\n    ", " ")


def test_a_fix_held_for_work_elsewhere_lists_the_work():
    out = show("needs-human-only", {"diff": "--- a\n+++ b\n+x\n", "rationale": "Use a CMK.",
                                    "self_check_passed": False, "cleared": True,
                                    "required_elsewhere": ["Grant role/app kms:Decrypt on the new key."]})

    assert "Rescan clean, held for review" in out
    assert "This fix needs changes outside this file." in out
    assert "Grant role/app kms:Decrypt on the new key." in out
    assert "Do not apply as-is" not in out


def test_a_passed_fix_names_the_inputs_it_adds():
    out = show("fix-proposed", {"diff": "--- a\n+++ b\n+x\n", "rationale": "Narrowed SSH.",
                                "self_check_passed": True, "cleared": True,
                                "required_inputs": ["ssh_allowed_cidrs"]})

    assert "This fix adds inputs with no default." in out
    assert "ssh_allowed_cidrs" in out
    assert "Self-check passed" in out


def test_a_committed_fix_names_its_commit():
    out = show("resolved", {"diff": "--- a\n+++ b\n+x\n", "rationale": "r", "self_check_passed": True,
                            "committed": {"sha": "c0ffee1234567890", "request_id": "r1", "at": "t"}})

    assert "Committed in c0ffee1" in out


def test_a_severity_cascadesec_rated_says_so():
    stream = io.StringIO()
    render.show({
        "pr_id": "gh-1-2",
        "finding": {"finding_id": "f1", "source": "checkov", "rule_id": "CKV_AWS_24", "file": "sg.tf",
                    "line_range": [1, 3], "severity": "HIGH", "severity_source": "cascadesec",
                    "status": "mapped", "control_mappings": []},
        "unmet_prerequisites": [], "events": [],
    }, render.Out(stream))
    assert "HIGH (CascadeSec's rating; checkov rates none)" in stream.getvalue()


def test_the_rated_wording_matches_the_dashboard():
    import pathlib
    import re
    tsx = (pathlib.Path(__file__).parents[2] / "dashboard" / "src" / "components" / "SeverityBadge.tsx").read_text(encoding="utf-8")
    body = tsx.split("export const RATED_BY_CASCADESEC =")[1].split("\n\n")[0]
    assert "".join(re.findall(r'"([^"]*)"', body)) == render.RATED_BY_CASCADESEC


def test_a_fix_with_no_control_says_why_it_cites_none():
    """Drafted without a control (C11): the finding keeps the reason it was
    left raw with, and show says it instead of "not yet mapped"."""
    stream = io.StringIO()
    render.show({
        "pr_id": "gh-1-2",
        "finding": {"finding_id": "f1", "source": "checkov", "rule_id": "CKV_AWS_999", "file": "s3.tf",
                    "line_range": [1, 3], "severity": "HIGH", "status": "fix-proposed",
                    "control_mappings": [], "unmapped_reason": "no-control",
                    "proposed_fix": {"diff": "--- a\n+++ b\n+x\n", "rationale": "Fix.",
                                     "self_check_passed": True, "cleared": True,
                                     "self_check_new_findings": [], "scan_errors": []}},
        "unmet_prerequisites": [],
        "events": [],
    }, render.Out(stream))
    out = stream.getvalue()

    assert "No control in the loaded frameworks" in out
    assert "Not yet mapped" not in out
