"""run_regression.py: the subset's list, the committed last, scoring and the
comparison's flags, with no AWS."""

import copy
import json
import pathlib
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_regression as reg  # noqa: E402
from run_eval import CASE_FILE_TARGET_TYPES  # noqa: E402

CASES = reg.load_subset()


def test_the_subset_is_eleven_eval_cases_in_all_six_languages():
    assert len(CASES) == len(set(CASES)) == 11
    languages = set()
    for case in CASES:
        files = {p.name for p in (reg.CASES / case).iterdir()}
        assert "expected.json" in files, case
        languages |= {CASE_FILE_TARGET_TYPES[f] for f in files if f in CASE_FILE_TARGET_TYPES}
    assert languages == {"terraform", "opentofu", "cloudformation", "kubernetes", "arm", "bicep"}


def test_the_committed_last_was_made_on_this_list():
    """A changed list makes every comparison with the last meaningless, so
    the list and the last change together."""
    last = json.loads(reg.LAST.read_text(encoding="utf-8"))
    assert last["subset"] == CASES
    assert last["runs"] and all(len(v) == len(last["runs"]) for v in last["findings"].values())
    assert last["made"]["date"] and last["made"]["pr_ids"]


PAIRS = reg.mapping.load_pairs()
_, CONTROLS = reg.mapping.load_corpus()


def right_mapping(case, source, rule):
    """The case's first expected control, cited by its text's first eight
    words, which is what a right, faithful mapping looks like."""
    pair = next(p for p in PAIRS if (p["case"], p["source"], p["rule_id"]) == (case, source, rule))
    framework, control_id = sorted(pair["expected"])[0]
    text = CONTROLS[(framework, control_id)]["text"]
    return {"framework": framework, "control_id": control_id, "citation_span": " ".join(text.split()[:8])}


def item(case, rule="CKV_AWS_7", source="checkov", status="fix-proposed", fix=None, resource="aws_kms_key.k"):
    i = {"finding_id": f"{case}-{rule}", "file": f"{case}/main.tf", "source": source, "rule_id": rule,
         "resource": resource, "status": status, "target_type": "terraform",
         "created_at": "2026-12-01T10:00:00Z", "updated_at": "2026-12-01T10:03:00Z",
         "control_mappings": [right_mapping(case, source, rule)]}
    if status != "raw":
        i["proposed_fix"] = fix if fix is not None else {"cleared": True, "diff": "+  enable_key_rotation = true\n"}
    return i


def fake_usage(logs, items):
    return {"remediation_dollars": 0.5, "context_dollars": 0.1, "wall_minutes": 3.0,
            "models": ["claude-sonnet-5-5"], "context_models": ["claude-opus-5"]}


def scored(items, pr_id="regress-1"):
    return reg.score(pr_id, items, CASES, reg.mapping.load_pairs(), reg.mapping.load_corpus(), None,
                     validate=False, usage=fake_usage)


def test_a_run_is_scored_on_the_subset_alone():
    items = [item("kms-no-rotation"),
             item("kms-no-rotation", rule="AWS-0065", source="trivy", status="needs-human-only",
                  fix={"cleared": True, "diff": "+x\n", "assumptions": ["rotation is allowed"]}),
             item("lambda-env-unencrypted", rule="CKV_AWS_173")]
    run = scored(items)
    assert run["fixes"]["passed"] == 1 and run["fixes"]["held"] == 1
    assert run["fixes"]["gate_counts"] == {"assumption": 1}
    assert run["mapping"]["outcomes"] == {"right": 2}
    assert run["mapping"]["citations_faithful"] == 2
    assert run["cost"] == {"dollars": 0.6, "minutes": 3.0, "context_exact": False}
    assert set(run["findings"]) == {"kms-no-rotation/main.tf checkov:CKV_AWS_7 aws_kms_key.k",
                                    "kms-no-rotation/main.tf trivy:AWS-0065 aws_kms_key.k"}


def snap(*runs_items):
    return reg.snapshot([scored(items, f"regress-{n}") for n, items in enumerate(runs_items, 1)], CASES,
                        {"commit": "abc1234"})


BASE = [item("kms-no-rotation"), item("sg-ssh-from-anywhere", rule="AWS-0107", source="trivy",
                                      resource="aws_security_group.ssh")]


def test_runs_like_the_last_flag_nothing():
    last = snap(BASE, BASE, BASE)
    lines = []
    assert reg.show(snap(BASE, BASE, BASE), last, out=lines.append) == []
    assert any("nothing outside the last's range" in line for line in lines)


def test_a_fix_that_stopped_passing_and_one_that_started_are_both_flagged():
    held = copy.deepcopy(BASE)
    held[0]["status"] = "needs-human-only"
    held[0]["proposed_fix"]["assumptions"] = ["x"]
    found = reg.flags(snap(BASE, BASE, BASE), snap(held, held, held))
    assert any("CKV_AWS_7" in f and "passed in every last run, in none now" in f for f in found)
    found = reg.flags(snap(held, held, held), snap(BASE, BASE, BASE))
    assert any("CKV_AWS_7" in f and "did a gate loosen?" in f for f in found)


def test_a_wrong_mapping_a_new_suppression_and_a_new_finding_are_flagged():
    now = copy.deepcopy(BASE)
    now[0]["control_mappings"] = [{"framework": "CIS-AWS-1.4", "control_id": "1.4",
                                   "citation_span": "quokkas bounce merrily over turquoise mountains"}]
    now[1]["status"] = "needs-human-only"
    now[1]["proposed_fix"]["suppression_attempt"] = True
    now.append(item("rds-literal-password", rule="CKV_SECRET_6", resource="aws_db_instance.db"))
    found = reg.flags(snap(BASE, BASE, BASE), snap(now, now, now))
    assert sum("labelled finding(s) not mapped right" in f for f in found) == 3
    assert any("gate 'suppression' fired" in f for f in found)
    assert any("rds-literal-password" in f and "not in the last" in f for f in found)
    assert any("fewer faithful citations" in f for f in found)


def test_a_total_inside_the_last_range_is_not_flagged_and_one_outside_is():
    one_held = copy.deepcopy(BASE)
    one_held[1]["status"] = "needs-human-only"
    one_held[1]["proposed_fix"]["assumptions"] = ["x"]
    both_held = copy.deepcopy(one_held)
    both_held[0]["status"] = "needs-human-only"
    both_held[0]["proposed_fix"]["assumptions"] = ["x"]
    last = snap(BASE, one_held, BASE)              # passed 2, 1, 2
    assert not [f for f in reg.flags(last, snap(one_held, BASE, BASE)) if f.startswith("fixes passed")]
    assert [f for f in reg.flags(last, snap(one_held, both_held, one_held)) if f.startswith("fixes passed")]


def test_the_subset_is_assembled_and_each_run_is_scan_py_with_its_own_id(tmp_path):
    reg.assemble(CASES, tmp_path / "subset")
    assert sorted(p.name for p in (tmp_path / "subset").iterdir()) == sorted(CASES)
    calls = []

    class Done:
        returncode = 0

    reg.run_pipeline(tmp_path / "subset", "regress-x-1", run=lambda cmd: calls.append(cmd) or Done())
    assert calls[0][1].endswith("scan.py") and calls[0][2:] == [str(tmp_path / "subset"), "--pr-id",
                                                               "regress-x-1", "--yes"]
    Done.returncode = 1
    with pytest.raises(SystemExit, match="--score"):
        reg.run_pipeline(tmp_path / "subset", "regress-x-2", run=lambda cmd: Done())
