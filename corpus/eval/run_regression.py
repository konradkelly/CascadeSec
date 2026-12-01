#!/usr/bin/env python3
"""The regression subset (docs/completion.md phase 2 step 4): a fixed set of
eval cases, run through the deployed pipeline, scored as phase 2 steps 1 and
2 score them, and compared with the last result.

  python corpus/eval/run_regression.py                    # 3 runs, scored, compared with regression_last.json
  python corpus/eval/run_regression.py --runs 1           # one run: a quick look, not a comparison to rely on
  python corpus/eval/run_regression.py --score ID [ID ...]   # score runs already made; spends nothing
  python corpus/eval/run_regression.py ... --save         # make this result the new last, to commit

Run it before merging any change to a prompt, a model id, the corpus or a
gate, against the dev stack deployed from that branch, and paste what it
prints into the pull request. `scripts/drift.py` says whether the stack is
the code you think it is.

The cases are regression_subset.json's. Each run is `scripts/scan.py` on a
copy of those cases with a fresh pr_id (regress-<date>-<time>-<n>), so
runs never share state. Runs go one after another, because context-agent's
cost is read by time window. Each costs about $0.60-0.80 and 3 minutes on
Sonnet 5.5.

Per run it records:
  fixes      passed, held, superseded, not drafted; cleared cleanly; each
             gate tripped (run_fix_eval.py's definitions); terraform
             validity unless --no-validate (which saves most of the
             scoring's 5-10 minutes).
  mapping    each labelled finding mapped right, wrong, or not; citations
             that are faithful quotations (run_mapping_eval.py's).
  cost       dollars and minutes.
and per finding (file, rule, resource), its outcome in each run.

What the comparison flags, under "Look at": a labelled finding not mapped
right; fewer faithful citations than the last's worst run; a suppression or
a deleted resource where the last had none; more passes, holds by
"introduced a finding" or unfinished drafts than the last's range; a
finding that passed in every last run and in none of these, or the other
way round; a finding only one side has; a fix that fails `terraform validate` where
the last had none; cost up by half. The draft varies
from run to run (the last three runs passed 7, 9 and 8 fixes with nothing
changed), so a total inside the last's range is not a change, and a flag
is a reason to read the fixes, not a verdict. Read the diffs of every
flagged finding on the dashboard (/prs/<pr_id>) before deciding.
"""

import argparse
import collections
import datetime as dt
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
CASES = HERE / "cases"
SUBSET = HERE / "regression_subset.json"
LAST = HERE / "regression_last.json"
sys.path.insert(0, str(HERE))
import run_fix_eval as fixes  # noqa: E402
import run_mapping_eval as mapping  # noqa: E402

FAITHFUL = (mapping.VERBATIM, mapping.FROM_TITLE, mapping.ELIDED)
OUTCOMES = (fixes.PASSED, fixes.HELD, fixes.SUPERSEDED, fixes.NOT_DRAFTED)


def load_subset(path=SUBSET):
    return json.loads(path.read_text(encoding="utf-8"))["cases"]


def in_subset(item, cases):
    return item["file"].split("/", 1)[0] in cases


def finding_key(row):
    return f'{row["file"]} {row["rule"]} {row["resource"]}'.rstrip()


# ---------------------------------------------------------------- one run

def score(pr_id, items, cases, pairs, corpus, logs, validate=True, usage=None):
    """One run's result from its stored findings (every status). Only the
    subset's cases count: a run that scanned more (the 2026-11-26 runs added
    three) is scored on the subset alone, and its context-agent cost, read
    by time window, then includes the others."""
    mappings, controls = corpus
    ours = [i for i in items if in_subset(i, cases)]
    drafted_items = [i for i in ours if i.get("status") != "raw"]
    rows = [fixes.row(i) for i in drafted_items]
    if validate:
        fixes.validity(rows, CASES)
    summary = fixes.summarize(rows)
    scored = mapping.score_run([p for p in pairs if p["case"] in cases], mappings, ours)
    cited = mapping.citations(ours, controls)
    u = (usage or fixes.usage)(logs, drafted_items) if drafted_items else {}
    counted = collections.Counter()
    keyed = {}
    for r in rows:
        key = finding_key(r)
        counted[key] += 1
        if counted[key] > 1:
            key = f"{key} #{counted[key]}"
        keyed[key] = {"outcome": r["outcome"], "gates": r["gates"]}
    return {
        "pr_id": pr_id,
        "fixes": {**{o: summary["outcomes"].get(o, 0) for o in OUTCOMES},
                  "drafted": summary["drafted"], "cleared_cleanly": summary["cleared_cleanly"],
                  "gate_counts": summary["gate_counts"], "held_by": summary["held_by"],
                  "validity": summary["validity"]},
        "mapping": {"outcomes": dict(collections.Counter(s["outcome"] for s in scored)),
                    "labelled": len(scored),
                    "citations": len(cited),
                    "citations_faithful": sum(v in FAITHFUL for v, _, _ in cited)},
        "cost": {"dollars": round(u.get("remediation_dollars", 0) + u.get("context_dollars", 0), 2),
                 "minutes": u.get("wall_minutes"),
                 "context_exact": len(ours) == len(items)},
        "models": {"remediation": u.get("models", []), "context": u.get("context_models", [])},
        "date": min((i["created_at"] for i in ours if i.get("created_at")), default="")[:10],
        "findings": keyed,
    }


def snapshot(runs, cases, made):
    """Several runs' results as one record, the shape regression_last.json keeps."""
    keys = sorted({k for r in runs for k in r["findings"]})
    return {
        "subset": list(cases),
        "made": {"date": min((r["date"] for r in runs if r["date"]), default=""), **made, "pr_ids": [r["pr_id"] for r in runs],
                 "remediation_models": sorted({m for r in runs for m in r["models"]["remediation"]}),
                 "context_models": sorted({m for r in runs for m in r["models"]["context"]})},
        "runs": [{k: r[k] for k in ("pr_id", "fixes", "mapping", "cost")} for r in runs],
        "findings": {k: [r["findings"].get(k, {}).get("outcome") for r in runs] for k in keys},
    }


# ---------------------------------------------------------------- comparing

def series(snap, get):
    return [get(r) for r in snap["runs"]]


ROWS = (
    ("fixes passed", lambda r: r["fixes"][fixes.PASSED]),
    ("held", lambda r: r["fixes"][fixes.HELD]),
    ("superseded", lambda r: r["fixes"][fixes.SUPERSEDED]),
    ("not drafted", lambda r: r["fixes"][fixes.NOT_DRAFTED]),
    ("cleared cleanly", lambda r: r["fixes"]["cleared_cleanly"]),
    ("gate: introduced a finding", lambda r: r["fixes"]["gate_counts"].get("introduced a finding", 0)),
    ("gate: assumption", lambda r: r["fixes"]["gate_counts"].get("assumption", 0)),
    ("gate: required elsewhere", lambda r: r["fixes"]["gate_counts"].get("required elsewhere", 0)),
    ("gate: suppression", lambda r: r["fixes"]["gate_counts"].get("suppression", 0)),
    ("gate: deleted a resource", lambda r: r["fixes"]["gate_counts"].get("deleted a resource", 0)),
    ("terraform: fix invalid", lambda r: r["fixes"]["validity"].get("False", 0)),
    ("labelled, mapped right", lambda r: f'{r["mapping"]["outcomes"].get("right", 0)}/{r["mapping"]["labelled"]}'),
    ("citations faithful", lambda r: f'{r["mapping"]["citations_faithful"]}/{r["mapping"]["citations"]}'),
    ("cost", lambda r: f'${r["cost"]["dollars"]:.2f}' + ("" if r["cost"]["context_exact"] else "~")),
    ("minutes", lambda r: r["cost"]["minutes"]),
)


def _share(r):
    m = r["mapping"]
    return m["citations_faithful"] / m["citations"] if m["citations"] else 1.0


def flags(last, now):
    """What to read before deciding: see the module docstring."""
    out = []

    def outside(label, get, worse_only=False):
        before, after = series(last, get), series(now, get)
        if not before or not after:
            return
        mean = sum(after) / len(after)
        if mean > max(before) or (not worse_only and mean < min(before)):
            out.append(f"{label}: {', '.join(map(str, after))} against {', '.join(map(str, before))}")

    for r in now["runs"]:
        m = r["mapping"]
        if m["outcomes"].get("right", 0) < m["labelled"]:
            out.append(f'{r["pr_id"]}: {m["labelled"] - m["outcomes"].get("right", 0)} labelled finding(s) '
                       f'not mapped right {m["outcomes"]}')
    if min(series(now, _share)) < min(series(last, _share)):
        out.append("fewer faithful citations than the last's worst run")
    invalid = lambda r: r["fixes"]["validity"].get("False", 0)
    if sum(series(now, invalid)) and not sum(series(last, invalid)):
        out.append(f"a fix fails terraform validate ({', '.join(map(str, series(now, invalid)))}), never in the last")
    for gate in ("suppression", "deleted a resource"):
        get = lambda r, g=gate: r["fixes"]["gate_counts"].get(g, 0)
        if sum(series(now, get)) and not sum(series(last, get)):
            out.append(f"gate {gate!r} fired ({', '.join(map(str, series(now, get)))}), never in the last")
    outside("fixes passed", lambda r: r["fixes"][fixes.PASSED])
    outside("holds for an introduced finding", lambda r: r["fixes"]["gate_counts"].get("introduced a finding", 0),
            worse_only=True)
    outside("not drafted", lambda r: r["fixes"][fixes.NOT_DRAFTED], worse_only=True)
    for key in sorted(set(last["findings"]) | set(now["findings"])):
        if key not in now["findings"]:
            out.append(f"{key}: in the last, not in these runs")
            continue
        if key not in last["findings"]:
            out.append(f"{key}: in these runs, not in the last")
            continue
        before, after = last["findings"][key], now["findings"][key]
        if all(o == fixes.PASSED for o in before) and fixes.PASSED not in after:
            out.append(f"{key}: passed in every last run, in none now {after}")
        elif fixes.PASSED not in before and after and all(o == fixes.PASSED for o in after):
            out.append(f"{key}: passed in no last run, in every one now (did a gate loosen?)")
    cost = lambda r: r["cost"]["dollars"]
    if sum(series(now, cost)) / len(now["runs"]) > 1.5 * sum(series(last, cost)) / len(last["runs"]):
        out.append(f"cost: {', '.join(f'${c:.2f}' for c in series(now, cost))} "
                   f"against {', '.join(f'${c:.2f}' for c in series(last, cost))}")
    return out


def show(snap, last=None, out=print):
    def made(s):
        m = s["made"]
        return (f'{m.get("date", "?")}, commit {m.get("commit", "?")}, remediation '
                f'{",".join(m["remediation_models"]) or "-"}, context {",".join(m["context_models"]) or "-"}')
    out(f'REGRESSION SUBSET  {len(snap["subset"])} cases, {len(snap["runs"])} run(s): '
        f'{", ".join(snap["made"]["pr_ids"])}')
    out(f"  now:  {made(snap)}")
    if last:
        out(f'  last: {made(last)} ({", ".join(last["made"]["pr_ids"])})')
        if last["subset"] != snap["subset"]:
            out("  the case list differs from the last's: the comparison below does not hold")
    width = max(len(label) for label, _ in ROWS)
    out(f'  {"":{width}}  {"last":24}  now' if last else "")
    for label, get in ROWS:
        now_s = ", ".join(map(str, series(snap, get)))
        last_s = ", ".join(map(str, series(last, get))) if last else ""
        out(f"  {label:{width}}  {last_s:24}  {now_s}" if last else f"  {label:{width}}  {now_s}")
    if not last:
        return []
    changed = [k for k in sorted(set(last["findings"]) & set(snap["findings"]))
               if last["findings"][k].count(fixes.PASSED) != snap["findings"][k].count(fixes.PASSED)]
    if changed:
        out("  passes per finding that changed (last -> now):")
        for k in changed:
            b, a = last["findings"][k], snap["findings"][k]
            out(f"    {k}: {b.count(fixes.PASSED)}/{len(b)} -> {a.count(fixes.PASSED)}/{len(a)}")
    found = flags(last, snap)
    out(f"  Look at ({len(found)}):" if found else "  Look at: nothing outside the last's range")
    for f in found:
        out(f"    - {f}")
    if any(not r["cost"]["context_exact"] for r in snap["runs"] + last["runs"]):
        out("  ~ the run scanned more than the subset: context-agent's cost includes the other cases")
    return found


# ---------------------------------------------------------------- running

def assemble(cases, dest):
    """The subset as one directory, the shape scripts/scan.py uploads."""
    for case in cases:
        shutil.copytree(CASES / case, dest / case)
    return dest


def run_pipeline(directory, pr_id, run=subprocess.run):
    cmd = [sys.executable, str(REPO / "scripts" / "scan.py"), str(directory), "--pr-id", pr_id, "--yes"]
    if run(cmd).returncode:
        raise SystemExit(f"scripts/scan.py failed for {pr_id}; runs already made can be scored with --score")


def commit():
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain", "--untracked-files=no"],
                           capture_output=True, text=True).stdout.strip()
    return head + ("+changes" if dirty else "")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0],
                                 epilog=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=3, help="pipeline runs to make (default 3)")
    ap.add_argument("--score", nargs="+", metavar="PR_ID", help="score these runs instead of making new ones")
    ap.add_argument("--last", type=pathlib.Path, default=LAST, help="the result to compare with")
    ap.add_argument("--save", action="store_true",
                    help="write this result as corpus/eval/regression_last.json, whatever --last says")
    ap.add_argument("--report", type=pathlib.Path, help="also write this result as JSON")
    ap.add_argument("--no-validate", action="store_true", help="skip terraform validate")
    ap.add_argument("--commit", help="with --score: the commit the stack ran (default: this checkout's)")
    ap.add_argument("--note", help="recorded with the result, such as what the runs were for")
    ap.add_argument("--yes", action="store_true", help="don't ask before spending")
    ap.add_argument("--table", default="iacposture-dev-findings")
    a = ap.parse_args(argv)

    cases = load_subset()
    pr_ids = a.score
    if not pr_ids:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M")
        pr_ids = [f"regress-{stamp}-{n}" for n in range(1, a.runs + 1)]
        if not a.yes and input(f"{a.runs} pipeline run(s) over {len(cases)} cases, about $0.60-0.80 and 3 min "
                               f"each, as {', '.join(pr_ids)}. Go? [y/N] ").strip().lower() != "y":
            return 1
        with tempfile.TemporaryDirectory() as tmp:
            directory = assemble(cases, pathlib.Path(tmp) / "regression-subset")
            for pr_id in pr_ids:
                run_pipeline(directory, pr_id)

    import boto3
    table, logs = boto3.resource("dynamodb").Table(a.table), boto3.client("logs")
    pairs, corpus = mapping.load_pairs(), mapping.load_corpus()
    runs = [score(pr_id, mapping.findings_of(pr_id, table), cases, pairs, corpus, logs,
                  validate=not a.no_validate) for pr_id in pr_ids]
    made = {"commit": a.commit or commit()}
    if a.note:
        made["note"] = a.note
    snap = snapshot(runs, cases, made)
    last = json.loads(a.last.read_text(encoding="utf-8")) if a.last.is_file() else None
    show(snap, last)
    text = json.dumps(snap, indent=1) + "\n"
    if a.report:
        a.report.write_text(text, encoding="utf-8")
    if a.save:
        LAST.write_text(text, encoding="utf-8")
        print(f"saved as {LAST.relative_to(REPO).as_posix()}; commit it with the change it measured")
    return 0


if __name__ == "__main__":
    sys.exit(main())
