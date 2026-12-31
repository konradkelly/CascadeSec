"""Integrity checks for the control corpus and the eval labels.

These are data tests, not code tests. Nothing here imports a Lambda or
touches AWS; they read the files in this directory and assert the things
the pipeline assumes about them at runtime.

The one that earns the file: **every (framework, control_id) in
rule_mappings.json must resolve to a control that exists.** mapping-agent
looks a reference up with `_FRAMEWORK_FILES[framework]` and
`next(c for c in ... if c["control_id"] == control_id)` -- neither guarded,
and neither inside a per-finding try/except. So a typo in this directory
does not mis-map one finding, it raises KeyError or StopIteration and takes
the whole MapToControls stage down with the pipeline execution behind it.
Catching that here costs nothing and catches it at commit time.

Run from anywhere: paths are relative to this file.
"""

import ast
import json
import pathlib
import re

import pytest

CORPUS = pathlib.Path(__file__).parent
FRAMEWORKS = sorted((CORPUS / "frameworks").glob("*.json"))
EVAL_CASES = sorted(p for p in (CORPUS / "eval" / "cases").iterdir() if p.is_dir())

# What a finding's `source` may be. The three scanners, and nothing else:
# an eval label naming a fourth would be a typo, not a new tool. kics
# joined 2026-09-23 for ARM and Bicep, where Trivy's adapter cannot
# satisfy its own checks (docs/trivy-azure-arm-adapter-gap.md).
KNOWN_SOURCES = {"trivy", "checkov", "kics"}

# What a candidate's optional `target_type` scope may say. Must stay in step
# with iac-scanner's SUFFIX_TARGET_TYPES and the types the tools report
# (multi-iac-spec §3.1); the ones not yet admitted to the scanner are listed
# so a mapping can be written the day a language lands.
KNOWN_TARGET_TYPES = {"terraform", "opentofu", "kubernetes", "helm",
                      "cloudformation", "arm", "bicep", "npm", "dockerfile"}


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _framework_index():
    """{framework_name: {control_id, ...}}, keyed by each file's own
    declaration rather than its filename."""
    index = {}
    for path in FRAMEWORKS:
        data = _load(path)
        index[data["framework"]] = {c["control_id"] for c in data["controls"]}
    return index


def _mappings():
    return _load(CORPUS / "rule_mappings.json")["mappings"]


# ---------- the framework files ----------

@pytest.mark.parametrize("path", FRAMEWORKS, ids=lambda p: p.name)
def test_a_framework_file_has_the_shape_mapping_agent_reads(path):
    data = _load(path)
    assert data["framework"], "a framework must name itself; the name is the mapping key"
    assert data["controls"], "a framework with no controls can never be cited"
    for control in data["controls"]:
        # mapping-agent puts title and text in the prompt and the citation
        # is quoted from text, so an empty one is an uncitable candidate.
        for field in ("control_id", "title", "text"):
            assert control.get(field), f"{path.name}: {control.get('control_id')!r} has no {field}"


@pytest.mark.parametrize("path", FRAMEWORKS, ids=lambda p: p.name)
def test_control_ids_are_unique_within_a_framework(path):
    ids = [c["control_id"] for c in _load(path)["controls"]]

    assert len(ids) == len(set(ids)), f"{path.name}: duplicate control_id"


def test_no_two_framework_files_claim_the_same_framework_name():
    names = [_load(p)["framework"] for p in FRAMEWORKS]

    assert len(names) == len(set(names))


# Each control a rule can map to carries one excerpt, reviewed once, which
# is what a finding cites (docs/completion.md phase 2 step 5, C10). It was
# a model's quotation per finding, 98.0-99.7% faithful; now it is data, and
# these two tests are the citation-fidelity measure of phase 2 step 1.
EXCERPT_CUT = "…"
EXCERPT_MAX_WORDS = 15


def _controls():
    return {(data["framework"], c["control_id"]): c
            for data in map(_load, FRAMEWORKS) for c in data["controls"]}


def test_every_control_a_rule_maps_to_has_an_excerpt():
    controls = _controls()
    offered = {(c["framework"], c["control_id"]) for refs in _mappings().values() for c in refs}
    missing = sorted(k for k in offered if not controls[k].get("excerpt"))

    assert not missing, f"no excerpt for {missing}"


def test_an_excerpt_is_verbatim_from_its_controls_text_and_under_the_limit():
    """Verbatim, piece by piece: a cut is marked with an ellipsis and the
    pieces appear in the text in order, so a template's [Assignment: ...]
    can be left out but nothing can be reworded or added."""
    for key, control in _controls().items():
        excerpt = control.get("excerpt")
        if excerpt is None:
            continue
        at = 0
        for piece in (p.strip() for p in excerpt.split(EXCERPT_CUT)):
            assert piece, f"{key}: an empty piece around a cut"
            found = control["text"].find(piece, at)
            assert found >= 0, f"{key}: {piece!r} is not in the text after what precedes it"
            at = found + len(piece)
        words = len(excerpt.replace(EXCERPT_CUT, " ").split())
        assert words < EXCERPT_MAX_WORDS, f"{key}: {words} words"


# ---------- the mappings ----------

def test_every_mapping_reference_resolves_to_a_real_control():
    """The test this file exists for. An unresolvable reference is not a
    bad mapping, it is a fault: mapping-agent indexes the framework and
    then `next()`s the control, both unguarded, and the per-finding
    isolation turns that into an error_count rather than a crash -- which
    means it would recur silently on every scan that hit the rule."""
    index = _framework_index()
    broken = []
    for key, refs in _mappings().items():
        for ref in refs:
            framework, control_id = ref["framework"], ref["control_id"]
            if framework not in index:
                broken.append(f"{key} -> unknown framework {framework!r}")
            elif control_id not in index[framework]:
                broken.append(f"{key} -> {framework} has no control {control_id!r}")

    assert not broken, "unresolvable mapping(s):\n  " + "\n  ".join(broken)


def test_every_mapping_key_is_a_source_and_a_rule_id():
    """`source:rule_id`, because that is what mapping-agent builds to look
    a finding up. A key missing its prefix silently matches nothing."""
    bad = []
    for key in _mappings():
        source, sep, rule_id = key.partition(":")
        if not sep or source not in KNOWN_SOURCES or not rule_id:
            bad.append(key)

    assert not bad, f"keys that are not <source>:<rule_id> with source in {KNOWN_SOURCES}: {bad}"


def test_a_scoped_candidate_names_a_target_type_that_can_exist():
    """A candidate may carry `target_type` to scope it to one language. A
    typo there is the worst kind of bug this file can hold: the candidate is
    silently never offered, the finding stays `raw`, and nothing anywhere
    reports an error -- it looks exactly like a rule nobody mapped."""
    bad = [
        f"{key} -> {ref['framework']}:{ref['control_id']} scoped to {ref['target_type']!r}"
        for key, refs in _mappings().items()
        for ref in refs
        if "target_type" in ref and ref["target_type"] not in KNOWN_TARGET_TYPES
    ]

    assert not bad, "candidate(s) scoped to an unknown target_type:\n  " + "\n  ".join(bad)


def test_a_rule_does_not_scope_every_candidate_away():
    """A rule whose candidates are all scoped to one language offers nothing
    at all for the others, which is the same as being unmapped there -- fine
    when deliberate, but it should be visible rather than an accident of
    editing. Today every such rule keeps at least one universal candidate."""
    stranded = [
        key for key, refs in _mappings().items()
        if refs and all("target_type" in r for r in refs)
    ]

    assert not stranded, (
        "rule(s) with no universal candidate; intended? then note it here: "
        f"{stranded}"
    )


def test_a_mapping_offers_no_duplicate_candidates():
    """Two identical candidates would show the model the same control
    twice and make one of them unpickable for no reason."""
    dupes = {
        key: refs for key, refs in _mappings().items()
        if len({(r["framework"], r["control_id"]) for r in refs}) != len(refs)
    }

    assert not dupes, f"duplicate candidates: {dupes}"


# ---------- the unmapped section: rules judged and deliberately left raw ----------

# What an `unmapped` entry's reason may be. mapping-agent copies it onto the
# finding verbatim and the dashboard groups by it, so a typo would invent a
# fifth group. `unreviewed` is not here: it is what a rule gets for being in
# neither section, and writing it down would be a contradiction.
UNMAPPED_REASONS = {"no-control", "hygiene", "not-fixable"}


def _unmapped():
    return _load(CORPUS / "rule_mappings.json").get("unmapped", {})


def test_an_unmapped_entry_has_a_known_reason_and_says_why():
    bad = [
        key for key, entry in _unmapped().items()
        if entry.get("reason") not in UNMAPPED_REASONS or not entry.get("note")
    ]

    assert not bad, f"entries without a reason in {UNMAPPED_REASONS} and a note: {bad}"


def test_an_unmapped_key_is_a_source_and_a_rule_id():
    bad = [key for key in _unmapped()
           if key.partition(":")[0] not in KNOWN_SOURCES or not key.partition(":")[2]]

    assert not bad, f"keys that are not <source>:<rule_id>: {bad}"


def test_no_rule_is_both_mapped_and_declared_unmapped():
    """A rule that gains a mapping must leave the unmapped section in the
    same edit. Left in both, the mapping wins at runtime and the entry is a
    stale claim that nobody can see is stale."""
    both = sorted(set(_mappings()) & set(_unmapped()))

    assert not both, f"in both sections: {both}"


def test_the_handlers_framework_map_matches_the_files_on_disk():
    """mapping-agent holds framework -> filename in code while the files
    live here, so the two can drift apart in either direction: a framework
    added here and not there raises KeyError at runtime; one listed there
    and missing here fails on the S3 read. Parsed out of the source rather
    than imported, since importing the handler would pull in boto3 and
    anthropic for a data check."""
    source = (CORPUS.parent / "lambda" / "mapping-agent" / "handler.py").read_text(encoding="utf-8")
    match = re.search(r"^_FRAMEWORK_FILES = (\{.*?^\})", source, re.S | re.M)
    assert match, "could not find _FRAMEWORK_FILES in mapping-agent/handler.py"
    declared = ast.literal_eval(match.group(1))

    on_disk = {_load(p)["framework"]: p.name for p in FRAMEWORKS}

    assert declared == on_disk


def test_every_copy_of_the_snapshot_predicate_says_the_same_thing():
    """What the scanner opens is declared in more than one file.

    SNAPSHOT_SUFFIXES and ARM_SCHEMA_RE live in iac-scanner/handler.py,
    scripts/scan.py, eval/run_eval.py and external/run_external.py, and the
    ARM predicate additionally in context-agent/handler.py, because there is
    no shared package to put them in and the scanner is a container image
    built from its own directory. Each says "keep the copies aligned" in a
    comment; this is what makes that true rather than aspirational.

    A drifted ARM predicate is the worse of the two failures, and it is
    invisible from either end: the uploader stops sending a template the
    scanner would have scanned, so the file is simply absent from the
    findings -- no error, no scan_error, nothing to notice.

    Parsed out of the sources rather than imported, since importing the
    handlers would pull boto3 and anthropic into a data check.
    """
    suffix_copies, schema_copies, cfn_copies = {}, {}, {}
    for rel in ("lambda/iac-scanner/handler.py",
                "scripts/scan.py",
                "corpus/eval/run_eval.py",
                "corpus/external/run_external.py",
                "lambda/context-agent/handler.py",
                # v3: the GitHub App's uploader. It keeps what the scanner
                # opens out of a repository tarball, so a drift here loses
                # files from every PR scan with nothing to say so.
                "lambda/github-gateway/handler.py"):
        source = (CORPUS.parent / rel).read_text(encoding="utf-8")
        schema = re.search(r"^ARM_SCHEMA_RE = re\.compile\((r'[^']*')\)$", source, re.M)
        assert schema, f"{rel}: no ARM_SCHEMA_RE"
        schema_copies[rel] = schema.group(1)
        # CloudFormation's marker, added 2026-09-23. It matters more than
        # ARM's did: the two languages share the .json suffix, so a drifted
        # copy here does not merely lose a file, it can hand a template to
        # the wrong language's structural guard.
        cfn = re.search(r"^CFN_MARKER_RE = re\.compile\((r'[^']*')\)$", source, re.M)
        assert cfn, f"{rel}: no CFN_MARKER_RE"
        cfn_copies[rel] = cfn.group(1)
        # context-agent reads more than the scanner opens -- its list is
        # CONTEXT_SUFFIXES and is allowed to differ -- but "is this an ARM
        # template" is the same question everywhere and must not.
        suffixes = re.search(r"^SNAPSHOT_SUFFIXES = (\(.*?\))$", source, re.S | re.M)
        if suffixes:
            suffix_copies[rel] = ast.literal_eval(suffixes.group(1))

    assert len(suffix_copies) == 5, sorted(suffix_copies)

    assert len(set(suffix_copies.values())) == 1, (
        "SNAPSHOT_SUFFIXES has drifted:\n  "
        + "\n  ".join(f"{rel}: {value}" for rel, value in suffix_copies.items())
    )
    assert len(set(schema_copies.values())) == 1, (
        "ARM_SCHEMA_RE has drifted:\n  "
        + "\n  ".join(f"{rel}: {value}" for rel, value in schema_copies.items())
    )
    assert len(set(cfn_copies.values())) == 1, (
        "CFN_MARKER_RE has drifted:\n  "
        + "\n  ".join(f"{rel}: {value}" for rel, value in cfn_copies.items())
    )


# ---------- the eval labels ----------

@pytest.mark.parametrize("case", EVAL_CASES, ids=lambda p: p.name)
def test_an_eval_case_has_a_sample_and_a_label(case):
    expected = case / "expected.json"
    assert expected.exists(), f"{case.name}: no expected.json"
    samples = [p for p in case.iterdir() if p.name != "expected.json"]
    assert samples, f"{case.name}: nothing to scan"


@pytest.mark.parametrize("case", EVAL_CASES, ids=lambda p: p.name)
def test_an_eval_label_names_a_known_source_and_a_rule(case):
    """run_eval.py compares (source, rule_id) pairs, so a label with a
    misspelled source can never match and would read as a scanner gap
    rather than as the typo it is."""
    data = _load(case / "expected.json")
    assert data.get("description"), f"{case.name}: no description"
    assert data.get("category"), f"{case.name}: no category"
    for entry in data["expected"]:
        assert entry["source"] in KNOWN_SOURCES, f"{case.name}: source {entry['source']!r}"
        assert entry.get("rule_id"), f"{case.name}: an expectation with no rule_id"


@pytest.mark.parametrize("case", EVAL_CASES, ids=lambda p: p.name)
def test_an_eval_label_names_the_controls_a_correct_mapping_may_cite(case):
    """Mapping accuracy (docs/completion.md phase 2 step 1) scores a mapping
    against these. A pair with no label would drop out of the number
    unnoticed, and a control the corpus does not have could never be
    matched, so it would read as the agent's mistake. An empty list is a
    label: no control in the corpus applies (corpus/eval/README.md)."""
    index = _framework_index()
    for entry in _load(case / "expected.json")["expected"]:
        pair = f"{case.name}: {entry['source']}:{entry['rule_id']}"
        assert isinstance(entry.get("expected_controls"), list), f"{pair} has no expected_controls"
        for control in entry["expected_controls"]:
            assert control["control_id"] in index.get(control["framework"], set()), (
                f"{pair} names {control['framework']} {control['control_id']}, which the corpus does not have"
            )


def test_a_case_expecting_nothing_says_why():
    """An empty `expected` is a deliberate statement -- a clean control, or
    a gap neither tool covers -- and is indistinguishable from an unfinished
    case unless the note says which."""
    silent = [
        case.name for case in EVAL_CASES
        if not _load(case / "expected.json")["expected"]
        and not _load(case / "expected.json").get("note")
        and _load(case / "expected.json")["category"] != "clean-control"
    ]

    assert not silent, f"cases expecting nothing with no note explaining why: {silent}"


def test_every_case_file_declares_the_target_type_it_should_scan_as():
    """run_eval.py checks each finding's target_type against the language its
    file's name declares, and refuses to run on a file name it has no entry
    for. That refusal only happens against AWS; this makes the same check in
    CI, so a new case cannot reach the eval with its target unchecked.

    Parsed out of the source rather than imported, like the snapshot
    predicate above, so this data check does not pull in boto3.
    """
    source = (CORPUS / "eval" / "run_eval.py").read_text(encoding="utf-8")
    table = re.search(r"^CASE_FILE_TARGET_TYPES = (\{.*?\n\})$", source, re.S | re.M)
    assert table, "run_eval.py: no CASE_FILE_TARGET_TYPES"
    declared = ast.literal_eval(table.group(1))

    assert set(declared.values()) <= KNOWN_TARGET_TYPES
    for case in EVAL_CASES:
        for path in case.iterdir():
            if path.name == "expected.json":
                continue
            assert path.name in declared, (
                f"{case.name}/{path.name}: add it to CASE_FILE_TARGET_TYPES in run_eval.py")


def test_both_uploaders_skip_the_same_directories_including_cdk_out():
    """scan.py and run_external.py each walk a checkout and each say their
    SKIP_DIRS must match the other's; this makes that true. cdk.out is
    asserted by name because leaving it out is a scope decision rather than
    noise reduction (multi-iac-spec §7.1): CDK's synthesized templates are
    CloudFormation the scanner admits by content, so dropping it from either
    list would have generated templates scanned and remediated as if someone
    wrote them."""
    copies = {}
    for rel in ("scripts/scan.py", "corpus/external/run_external.py",
                "lambda/github-gateway/handler.py", "lambda/iac-scanner/local_main.py"):
        source = (CORPUS.parent / rel).read_text(encoding="utf-8")
        found = re.search(r"^SKIP_DIRS = (\{.*?\})$", source, re.S | re.M)
        assert found, f"{rel}: no SKIP_DIRS"
        copies[rel] = ast.literal_eval(found.group(1))

    assert len({frozenset(v) for v in copies.values()}) == 1, copies
    assert all("cdk.out" in v for v in copies.values())


def _function_bodies(name, *rels):
    """{rel: the body of top-level function `name`, as an AST dump}, without
    its docstring, which each copy words for itself."""
    bodies = {}
    for rel in rels:
        tree = ast.parse((CORPUS.parent / rel).read_text(encoding="utf-8"))
        func = next((n for n in tree.body
                     if isinstance(n, ast.FunctionDef) and n.name == name), None)
        assert func, f"{rel}: no {name}"
        body = func.body
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                and isinstance(body[0].value.value, str):
            body = body[1:]
        bodies[rel] = ast.dump(ast.Module(body=body, type_ignores=[]))
    return bodies


CORE_MAPPING = "core/cascadesec_core/mapping.py"
CORE_CHAIN = "core/cascadesec_core/chain.py"
CORE_GATES = "core/cascadesec_core/gates.py"


def _copy_of_the_cores(name, core, *rels):
    """Whether each handler's `_name` is the core's `name`, for a rule that a
    Lambda without the core in its zip keeps a copy of."""
    original = _function_bodies(name, core)[core]
    return _function_bodies(f"_{name}", *rels) == {rel: original for rel in rels}


def test_remediation_agent_runs_the_cores_rules_not_copies():
    """The other half of the tests below: they hold the other Lambdas'
    copies to the core, which proves nothing about remediation-agent if it
    keeps one of its own. It runs the core's loop, and defines nothing the
    core offers (its public names: a copy was always `_name` for `name`)."""
    tree = ast.parse((CORPUS.parent / "lambda/remediation-agent/handler.py").read_text(encoding="utf-8"))
    defined = {n.name.lstrip("_") for n in tree.body if isinstance(n, ast.FunctionDef)} | {
        t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    core = set()
    for path in sorted((CORPUS.parent / "core/cascadesec_core").glob("*.py")):
        body = ast.parse(path.read_text(encoding="utf-8")).body
        core |= {n.name for n in body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")}
        core |= {t.id for n in body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    assert not defined & core - {"logger"}
    imported = {a.name for n in tree.body if isinstance(n, ast.ImportFrom)
                and (n.module or "").startswith("cascadesec_core.") for a in n.names}
    assert "remediate" in imported


def test_the_agent_and_the_gateway_hash_a_base_alike():
    """remediation-agent records the hash of the file a chain was drafted
    on; github-gateway hashes the PR head and posts only on a match. A drift
    fails closed -- every fix held as "the file has changed" -- which is
    safe, and looks exactly like a broken pipeline (write-back-spec §8)."""
    assert _copy_of_the_cores("content_sha256", CORE_CHAIN, "lambda/github-gateway/handler.py")


def test_the_agent_and_the_gateway_agree_on_what_is_stale():
    """github-gateway offers Draft fixes, and selects a file for it, when a
    fix there is stale; remediation-agent reopens what it finds stale. A
    drift offers a button whose run leaves the file alone -- the §8 bug the
    check was added for -- or never offers it (write-back-spec §7)."""
    assert _copy_of_the_cores("stale_reason", CORE_CHAIN, "lambda/github-gateway/handler.py")


@pytest.mark.parametrize("core_name, local_name", [("candidates_for", "_candidates_for"),
                                                   ("unmapped_reason", "_unmapped_reason")])
def test_local_mode_predicts_mapping_as_mapping_agent_decides_it(core_name, local_name):
    """iac-scanner's local_main.py labels each local finding with its
    candidate controls, or why it will stay raw, so a developer sees what a
    remote scan will make of it (cli-spec §3.3). Its copies drifting from
    the core's, which mapping-agent runs, would show candidates the pipeline
    never offers. Copies until the scanner image ships the core too
    (portable-runtime-spec §8)."""
    core = _function_bodies(core_name, CORE_MAPPING)[CORE_MAPPING]
    local = _function_bodies(local_name, "lambda/iac-scanner/local_main.py")
    assert local == {"lambda/iac-scanner/local_main.py": core}


def test_mapping_agent_runs_the_cores_mapping_not_a_copy():
    """The other half of the test above: it holds local_main's copies to the
    core, which proves nothing if mapping-agent keeps one of its own."""
    tree = ast.parse((CORPUS.parent / "lambda/mapping-agent/handler.py").read_text(encoding="utf-8"))
    defined = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)} | {
        t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    assert not defined & {"_candidates_for", "_unmapped_reason", "candidates_for", "unmapped_reason",
                          "UNREVIEWED", "DETECTION_ONLY_TARGET_TYPES"}
    imported = {(n.module, a.name) for n in tree.body if isinstance(n, ast.ImportFrom) for a in n.names}
    assert {("cascadesec_core.mapping", "candidates_for"), ("cascadesec_core.mapping", "unmapped_reason"),
            ("cascadesec_core.mapping", "DETECTION_ONLY_TARGET_TYPES"),
            ("cascadesec_core.mapping", "awaits_fix")} <= imported
    assert "_awaits_fix" not in defined and "awaits_fix" not in defined


def test_local_mode_and_mapping_agent_agree_on_constants():
    def constants(rel):
        tree = ast.parse((CORPUS.parent / rel).read_text(encoding="utf-8"))
        return {t.id: ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                for t in n.targets if isinstance(t, ast.Name)
                and t.id in ("UNREVIEWED", "DETECTION_ONLY_TARGET_TYPES")}

    core = constants(CORE_MAPPING)
    assert core == constants("lambda/iac-scanner/local_main.py")
    assert set(core) == {"UNREVIEWED", "DETECTION_ONLY_TARGET_TYPES"}


# ---------- C11: which findings get a fix (docs/completion.md phase 2 step 5) ----------
#
# The rule is the core's. mapping-agent imports it to list the files the
# pipeline remediates, and remediation-agent to draft; github-gateway offers
# Draft fixes and selects files by a copy, since it does not vendor the core
# yet. A drift lists a file whose run drafts nothing, or offers a button
# whose run does nothing.

AWAITS_FIX_COPIES = ("lambda/github-gateway/handler.py",)


def test_every_copy_of_the_rule_is_the_cores():
    core = _function_bodies("awaits_fix", CORE_MAPPING)[CORE_MAPPING]
    assert _function_bodies("_awaits_fix", *AWAITS_FIX_COPIES) == {rel: core for rel in AWAITS_FIX_COPIES}


def test_every_copy_excludes_the_same_triage_reasons():
    def no_fix_reasons(rel):
        tree = ast.parse((CORPUS.parent / rel).read_text(encoding="utf-8"))
        return next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                    for tg in n.targets if isinstance(tg, ast.Name) and tg.id == "NO_FIX_REASONS")

    assert {rel: no_fix_reasons(rel) for rel in (CORE_MAPPING, *AWAITS_FIX_COPIES)} == {
        rel: {"hygiene", "not-fixable"} for rel in (CORE_MAPPING, *AWAITS_FIX_COPIES)}


def test_the_excluded_reasons_are_ones_the_corpus_can_give():
    """A reason no `unmapped` entry may carry would exclude nothing, silently."""
    assert {"hygiene", "not-fixable"} <= UNMAPPED_REASONS


def test_the_scanner_and_the_agent_agree_on_what_is_only_a_position():
    """iac-scanner replaces a position with the resource's logical id;
    remediation-agent ignores any that are left. One the agent took for a
    name would be "cleared" by a line inserted above it."""
    assert _copy_of_the_cores("is_position", CORE_GATES, "lambda/iac-scanner/handler.py")


def test_every_reopen_goes_back_to_the_same_status():
    """remediation-agent reopens a stale fix, review-api the dependents of an
    edited or rejected one. Either sends a finding with no control back to
    raw, where its unmapped_reason decides whether it is drafted again."""
    assert _copy_of_the_cores("reopened_status", CORE_MAPPING, "lambda/review-api/handler.py")


@pytest.mark.parametrize("name", ["plan_commit", "approved_tip", "_commit_diff",
                                  "_content_sha256", "_diff_sha256"])
def test_the_preview_and_the_committer_plan_alike(name):
    """review-api previews the commit with its copy of plan_commit;
    github-committer commits with its own. A drift means the reviewer
    confirms one change and another is committed -- the unreviewed change
    write-back-spec §5 closes ("what the reviewer sees is what is
    committed"). The hash helpers ride along: the plan calls them."""
    bodies = _function_bodies(name, "lambda/review-api/handler.py",
                              "lambda/github-committer/handler.py")
    assert len(set(bodies.values())) == 1, bodies


def test_every_lambda_writes_diffs_alike():
    """remediation-agent stores each fix's diff, review-api a reviewer's edit,
    github-gateway the offer and review-api and the committer the commit
    preview. One copy that drops the no-newline marker gives a diff that
    does not apply again."""
    assert _copy_of_the_cores("unified_diff", CORE_CHAIN, "lambda/review-api/handler.py",
                              "lambda/github-gateway/handler.py", "lambda/github-committer/handler.py")


def test_every_lambda_hashes_a_diff_alike():
    """remediation-agent records each prerequisite's diff hash; review-api
    and the committer compare it with the diff as it is now. A drift reads
    every chained fix as built on an edited one."""
    assert _copy_of_the_cores("diff_sha256", CORE_CHAIN, "lambda/review-api/handler.py",
                              "lambda/github-committer/handler.py")


def test_the_core_uses_no_cloud_sdk_and_reads_no_environment():
    """portable-runtime-spec §2: what lets one core run in every runtime."""
    allowed = {"collections", "dataclasses", "datetime", "difflib", "hashlib", "json", "logging", "re", "threading",
               "typing", "cascadesec_core"}
    for path in sorted((CORPUS.parent / "core/cascadesec_core").rglob("*.py")):
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module] \
                if isinstance(n, ast.ImportFrom) else []
            extra = {name.split(".")[0] for name in names} - allowed
            assert not extra, f"{path.name} imports {extra}"


def test_everyone_agrees_on_which_file_a_fix_edits():
    """A CDK finding is on a synthesized template and its fix edits the app's
    source (sandbox-spec §9 step 3). github-gateway selects and posts by
    that file, review-api previews and edits by it, the committer commits
    it. A drift would read one file's content and write it under another's
    name."""
    bodies = _function_bodies("work_file", "lambda/github-gateway/handler.py",
                              "lambda/review-api/handler.py", "lambda/github-committer/handler.py")
    assert len(set(bodies.values())) == 1, bodies


def test_the_receiver_and_the_gateway_agree_on_the_check_run():
    """github-gateway names the check run and its Draft fixes and Commit
    fixes buttons; webhook-receiver recognises a click by the same strings. A drift
    would not fail anything visibly: the button would be on the PR, and a
    click would be ignored as some other app's check run."""
    values = {}
    for rel in ("lambda/webhook-receiver/handler.py", "lambda/github-gateway/handler.py"):
        source = (CORPUS.parent / rel).read_text(encoding="utf-8")
        values[rel] = tuple(
            re.search(rf'^{name} = "([^"]+)"$', source, re.M).group(1)
            for name in ("CHECK_NAME", "DRAFT_FIXES_ACTION", "COMMIT_FIXES_ACTION")
        )
    assert len(set(values.values())) == 1, values


# ---------- a missing file must be told from a forbidden one ----------
#
# S3 answers a read of a missing key with NoSuchKey only to a role that may
# list the bucket, and with AccessDenied otherwise. A read sends no prefix,
# so a grant conditioned on s3:prefix does not count. A handler's own tests
# cannot see this: their fake S3 says NoSuchKey whatever the policy. A handler
# expects a missing file by catching NoSuchKey itself, or by reading through
# S3BlobStore, which turns that error into the core's NotFound.

def _statements_granting_list(function):
    """The s3:ListBucket statements in a function's policy document."""
    name = function.replace("-", "_")
    for path in sorted((CORPUS.parent / "terraform").glob("*.tf")):
        text = path.read_text(encoding="utf-8")
        found = re.search(rf'^data "aws_iam_policy_document" "{name}" \{{$(.*?)^\}}$', text, re.M | re.S)
        if found:
            return [s for s in re.split(r"^  statement \{$", found[1], flags=re.M)[1:] if '"s3:ListBucket"' in s]
    raise AssertionError(f"no policy document named {name}")


def test_a_handler_that_expects_a_missing_file_may_list_the_bucket():
    # sandbox-dispatch reads the sandbox's bucket, under its own root's policy.
    expecting = sorted(p.parent.name for p in (CORPUS.parent / "lambda").glob("*/handler.py")
                       if re.search("NoSuchKey|S3BlobStore", p.read_text(encoding="utf-8"))
                       and p.parent.name != "sandbox-dispatch")
    assert expecting == ["github-committer", "github-gateway", "iac-scanner", "remediation-agent", "review-api"]
    for function in expecting:
        assert any("condition" not in s for s in _statements_granting_list(function)), function


# ---------- checkov_severity.json ----------
#
# checkov rates none of its findings offline, so a --fail-on gate left all
# of them out. The scanner rates them from this file (iac-scanner
# _checkov_ratings). A rule it does not list stays UNKNOWN.

SEVERITY_LEVELS = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
CHECKOV_SEVERITY = json.loads((CORPUS / "checkov_severity.json").read_text(encoding="utf-8"))


def test_every_checkov_rule_the_corpus_knows_is_rated():
    mappings = json.loads((CORPUS / "rule_mappings.json").read_text(encoding="utf-8"))
    known = {k.split(":", 1)[1] for k in [*mappings["mappings"], *mappings["unmapped"]]
             if k.startswith("checkov:")}
    assert sorted(known - set(CHECKOV_SEVERITY["ratings"])) == []


def test_each_rating_is_a_level_with_a_basis_and_a_reason():
    for rule, r in CHECKOV_SEVERITY["ratings"].items():
        assert r["severity"] in SEVERITY_LEVELS, rule
        assert r["basis"] == "rubric" or re.fullmatch(r"(trivy:[A-Z]+-\d{4}|kics:[0-9a-f]{8})", r["basis"]), rule
        assert r["title"].strip() and r["why"].strip(), rule


def test_a_borrowed_rating_is_the_rating_it_borrows():
    """The point of a basis is that the gate treats the same check alike
    whichever tool reports it, so a rating that drifts from its basis is
    the inconsistency this file exists to remove."""
    refs = {k: v for k, v in CHECKOV_SEVERITY["references"].items() if not k.startswith("_")}
    assert set(refs.values()) <= SEVERITY_LEVELS
    for rule, r in CHECKOV_SEVERITY["ratings"].items():
        if r["basis"] != "rubric":
            assert refs.get(r["basis"]) == r["severity"], f"{rule}: {r['basis']} is {refs.get(r['basis'])}"
    cited = {r["basis"] for r in CHECKOV_SEVERITY["ratings"].values()} - {"rubric"}
    assert set(refs) == cited, "a reference nothing cites, or a basis with no reference"
