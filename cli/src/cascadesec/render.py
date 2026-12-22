"""The table format of `findings` and `show`: text for a person at a
terminal. `--format json` bypasses all of this and prints what the API
returned, so a script never parses these lines.

Colour is used only on a terminal, and never when NO_COLOR is set
(no-color.org). It marks; it never carries meaning on its own -- every
coloured line says in words what it is.

The CLI's own words are ASCII. A Windows console on a legacy code page
cannot print a middle dot, and a table that crashes on the separator is
worse than one that uses a hyphen. Text from the records (titles,
rationales) can be anything, so main() also has stdout replace what it
cannot encode rather than raise.
"""

import shutil
import textwrap
from datetime import datetime

from cascadesec import review
from cascadesec import scan as scanning

_RESET = "\033[0m"
_STYLES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36"}


class Out:
    def __init__(self, stream, color=False):
        self.stream = stream
        self.color = color
        self.width = max(60, min(shutil.get_terminal_size((100, 24)).columns, 120))

    def line(self, text=""):
        self.stream.write(text + "\n")

    def style(self, text, *names):
        if not self.color or not names:
            return text
        return "".join(f"\033[{_STYLES[n]}m" for n in names) + text + _RESET

    def wrap(self, text, indent=2, hang=0, *styles):
        """Fill to the terminal's width. `hang` indents continuation lines
        further, so a wrapped `- item` lines up under its text."""
        prefix = " " * indent
        for paragraph in str(text).splitlines() or [""]:
            if not paragraph.strip():
                self.line()
                continue
            filled = textwrap.fill(paragraph, self.width, initial_indent=prefix,
                                   subsequent_indent=prefix + " " * hang)
            self.line("\n".join(self.style(l, *styles) for l in filled.split("\n")))

    def heading(self, text):
        self.line()
        self.line(self.style(text, "bold"))

    def table(self, headers, rows, indent=2):
        widths = [max(len(str(c)) for c in col) for col in zip(headers, *rows)]
        prefix = " " * indent
        self.line(prefix + self.style("  ".join(h.ljust(w) for h, w in zip(headers, widths)).rstrip(), "dim"))
        for row in rows:
            self.line(prefix + "  ".join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip())


# checkov rates none of its findings; the scanner rates the checkov rules
# corpus/checkov_severity.json lists and says so. Same words as the
# dashboard's SeverityBadge.
RATED_BY_CASCADESEC = ("CascadeSec's rating: checkov rates none of its findings, so this rule's "
                       "severity comes from corpus/checkov_severity.json")


def _rated(finding):
    return isinstance(finding, dict) and finding.get("severity_source") == "cascadesec"


def _severity(finding_or_severity):
    s = finding_or_severity.get("severity") if isinstance(finding_or_severity, dict) else finding_or_severity
    return (s or "-").upper() + ("*" if _rated(finding_or_severity) else "")


def _rated_footnote(findings, out, indent=2):
    if any(_rated(f) for f in findings):
        out.wrap(out.style("* " + RATED_BY_CASCADESEC, "dim"), indent=indent)


def _rule(finding):
    return f"{finding['source']} {finding['rule_id']}"


def _when(iso):
    if not iso:
        return "-"
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


# ---------- findings ----------

def findings(result, out):
    shown = result["findings"]
    total = result["count"]
    share = review.mapped_share(result["all_findings"])
    header = f"{result['pr_id']} - {total} finding{'' if total == 1 else 's'}"
    if share is not None:
        mapped = sum(1 for f in result["all_findings"] if not review.is_unmapped(f))
        header += f" - {mapped} mapped to a control ({round(share * 100)}%)"
    out.line(out.style(header, "bold"))
    if result["filtered"]:
        out.line(out.style(f"{len(shown)} match the filters", "dim"))
    if not shown:
        out.line()
        out.line("No findings match." if result["filtered"] else "No findings.")
        return

    reviewable = [f for f in shown if not review.is_unmapped(f)]
    for _, label, statuses in review.REVIEW_GROUPS:
        group = sorted((f for f in reviewable if f.get("status") in statuses), key=review.sort_key)
        if not group:
            continue
        out.heading(f"{label} ({len(group)})")
        rows = []
        for f in group:
            verdict, _ = review.self_check(f.get("proposed_fix"))
            notes = [verdict] if f.get("proposed_fix") else []
            if f.get("no_longer_detected"):
                notes.append("no longer detected")
            rows.append([f["finding_id"], review.status_label(f),
                         _severity(f), _rule(f), review.location(f), ", ".join(notes)])
        out.table(["ID", "STATUS", "SEVERITY", "RULE", "LOCATION", "NOTES"], rows)
        _rated_footnote(group, out)

    groups = review.group_unmapped(shown)
    if groups:
        raw_total = sum(g["finding_count"] for g in groups)
        out.heading(f"Reported by the scanner, no control mapped ({raw_total})")
        out.wrap("No fix to review yet. A fix is drafted for each, except on rules triaged as "
                 "hygiene or not fixable in the file, and a drafted one moves to the groups above. "
                 "One row per rule; --file or --format json for every location.")
        for g in groups:
            label = review.REASON_LABELS.get(g["reason"], g["reason"])
            colour = ("yellow",) if g["reason"] == "unreviewed" else ()
            out.line()
            out.line("  " + out.style(label, "bold", *colour) + out.style(
                f" - {g['finding_count']} finding{'' if g['finding_count'] == 1 else 's'}, "
                f"{len(g['rules'])} rule{'' if len(g['rules']) == 1 else 's'}", "dim"))
            if g["reason"] in review.REASON_DESCRIPTIONS:
                out.wrap(review.REASON_DESCRIPTIONS[g["reason"]], indent=4)
            rows = [[_severity(r["severity"]), f"{r['source']} {r['rule_id']}",
                     f"{len(r['findings'])} in {r['file_count']} file{'' if r['file_count'] == 1 else 's'}",
                     r["title"] or ""] for r in g["rules"]]
            out.table(["SEVERITY", "RULE", "FINDINGS", "TITLE"], rows, indent=4)


# ---------- show ----------

def show(result, out):
    f = result["finding"]
    fix = f.get("proposed_fix") or {}
    verdict, detail = review.self_check(fix) if fix else ("No fix", None)

    # Some scanners put a paragraph in the title (Trivy's AWS-0178 is three
    # sentences), so it is wrapped like prose rather than printed as one line.
    title = f"{f['rule_id']}" + (f" - {f['title']}" if f.get("title") else "")
    out.wrap(title, 0, 2, "bold")
    facts = [
        ("Finding", f["finding_id"]),
        ("PR", result["pr_id"]),
        ("Scanner", f["source"] + (f" ({f['target_type']})" if f.get("target_type") else "")),
        ("Location", review.location(f)),
    ]
    if review.cdk_source(f):
        facts.append(("Synthesized into", f["file"]))
    facts += [
        ("Severity", _severity(f).rstrip("*") + (" (CascadeSec's rating; checkov rates none)"
                                                  if _rated(f) else "")),
        ("Status", review.status_label(f)),
        ("Self-check", verdict + (f" ({detail})" if detail else "")),
    ]
    width = max(len(k) for k, _ in facts)
    for key, value in facts:
        out.line(f"  {key:<{width}}  {value}")

    if f.get("target_type") == "cdk":
        out.line()
        out.wrap(review.CDK_EXPLAINER)
    if f.get("no_longer_detected"):
        _alert(out, "No longer detected.",
               "The latest scan does not report this finding. Either the fix landed, the code "
               "went away, or the rule stopped matching; the "
               "scanner cannot tell which, so it is kept with its history. First absent "
               f"{_when(f['no_longer_detected'])}.")

    out.heading("Control mapping")
    mappings = f.get("control_mappings") or []
    if mappings:
        for m in mappings:
            title = f"  {m['title']}" if m.get("title") else ""
            out.line(f"  {out.style(m['framework'], 'cyan')} {m['control_id']}{title}")
            if m.get("citation_span"):
                out.wrap(f'"{m["citation_span"]}"', indent=4)
            if m.get("rationale"):
                out.wrap(m["rationale"], indent=4)
    elif review.is_unmapped(f) or f.get("unmapped_reason"):
        # A finding with a fix and no control (C11) keeps its reason.
        reason = review.unmapped_reason(f)
        out.line("  " + review.REASON_LABELS.get(reason, reason))
        if reason in review.REASON_DESCRIPTIONS:
            out.wrap(review.REASON_DESCRIPTIONS[reason], indent=4)
    else:
        out.line("  Not yet mapped to a framework control.")

    if f["status"] == "superseded":
        out.heading("Superseded")
        out.wrap("No fix was drafted for this finding: another fix on the same file already "
                 "cleared the rule it fires on, and the scanner confirmed it no longer reports.")
        if f.get("superseded_by"):
            out.wrap(f"Cleared by {f['superseded_by']}. That fix is still a proposal; if it is "
                     "rejected, this finding comes back and is remediated on its own.")
    if f["status"] == "not-drafted" and f.get("not_drafted_reason"):
        out.heading("Not drafted")
        out.wrap(f["not_drafted_reason"])

    if fix.get("rationale") or fix.get("diff"):
        _fix_sections(result, fix, out)
    elif f["status"] == "needs-human-only":
        out.heading("Proposed fix")
        out.wrap("No diff was drafted for this finding. Review the rationale and address it manually.")

    out.heading("Audit trail")
    events = sorted(result["events"], key=lambda e: e.get("created_at", ""))
    if not events:
        out.line("  No decisions recorded yet.")
    for e in events:
        out.line(f"  {_when(e.get('created_at'))}  {e.get('action', '?'):<9} {e.get('actor', '?')}")
        if e.get("notes"):
            out.wrap(e["notes"], indent=4)


def _fix_sections(result, fix, out):
    out.heading("Remediation rationale")
    if (fix.get("rationale") or "").strip():
        out.wrap(fix["rationale"])
    else:
        out.wrap(out.style("No rationale given: the model returned none with this fix. "
                           "Read the diff below for what it changes.", "dim"))

    if fix.get("suppression_attempt"):
        _alert(out, "This fix tried to silence the scanner, not fix the finding.",
               "It was rejected before being scanned. If the flagged configuration really is "
               "intentional, that is a human decision to record, not one the agent may assert.",
               fix["suppression_attempt"], colour="red")
    if fix.get("stale_reason"):
        _alert(out, "This fix was reopened by the system.", fix["stale_reason"])

    chain = [review.normalize_prerequisite(p) for p in fix.get("applies_after") or []]
    if chain:
        unmet = {u["finding_id"]: u["reason"] for u in result["unmet_prerequisites"]}
        items = [p["finding_id"] + (f" ({review.UNMET_EXPLANATION[unmet[p['finding_id']]]})"
                                    if p["finding_id"] in unmet else "")
                 for p in chain]
        _alert(out, f"This fix is drafted on top of {len(chain)} earlier fix"
               f"{'' if len(chain) == 1 else 'es'} to the same file.",
               "The diff assumes those are already applied; review them first"
               + (f" with `cascadesec show {result['pr_id']} <id>`." if unmet else "."), items)

    if fix.get("scan_errors"):
        _alert(out, "The scanner could not parse this fix, so nothing was verified.",
               "A file that does not parse produces no findings, which looks identical to a "
               "cleared finding. The diff below is unverified.", fix["scan_errors"], colour="red")
    if fix.get("dropped_resources"):
        _alert(out, "This fix deletes infrastructure rather than tightening it.",
               "Removing a resource always satisfies the scanner, but the running system may "
               "depend on it.", fix["dropped_resources"])

    if fix.get("required_elsewhere"):
        _alert(out, "This fix needs changes outside this file.",
               "It applies cleanly without them, and the rescan cannot see what is missing, but "
               "until they are made it breaks something or leaves the weakness in place:",
               fix["required_elsewhere"])

    if fix.get("required_inputs"):
        _alert(out, "This fix adds inputs with no default.",
               "The deploy stops until each is given a value, so nothing changes by accident, "
               "but the value decides what the fix allows. Check the rationale for what to set:",
               fix["required_inputs"], colour="cyan")

    assumptions = fix.get("assumptions") or []
    unanswered = [q for q in fix.get("questions") or [] if q.get("answer") == "unknown"]
    if assumptions or unanswered:
        items = assumptions + [f"Asked, and the repository does not say: {q['question']}"
                               + (f" ({q['explanation']})" if q.get("explanation") else "")
                               for q in unanswered]
        _alert(out, "This fix rests on facts the agent could not check.",
               "Verify each of these before approving:", items)

    if review.is_edited(fix):
        _alert(out, "Not re-checked.", review.NOT_RECHECKED_MEANS, colour="cyan")
    elif fix.get("self_check_passed") is True:
        _alert(out, "What this fix passed.", review.PASSED_MEANS, colour="cyan")

    # An edit is neither passed nor failed: it was never scanned, and says
    # so above.
    if (fix.get("self_check_passed") is False and not review.is_edited(fix)
            and not fix.get("suppression_attempt")
            and not fix.get("scan_errors") and not review.human_gates(fix)):
        if fix.get("cleared") is False:
            head = "The rescan still reports this finding: the fix did not clear it."
        elif fix.get("cleared") is True:
            head = "The rescan confirmed this finding cleared, but the fix introduced new findings."
        else:
            head = "The scanner did not confirm this fix."
        _alert(out, head, "Do not apply as-is.", fix.get("self_check_new_findings") or [], colour="red")

    answered = [q for q in fix.get("questions") or [] if q.get("answer") != "unknown"]
    if answered:
        out.heading("What the agent checked in the repository")
        for q in answered:
            out.wrap(f"{q['answer'].upper()}: {q['question']}")
            if q.get("explanation"):
                out.wrap(q["explanation"], indent=4)
            for c in q.get("citations") or []:
                lines = c.get("line_range") or []
                where = c["file"] + (f":{lines[0]}-{lines[1]}" if len(lines) == 2 else "")
                out.line("    " + out.style(where, "dim"))

    diff = fix.get("agent_diff") if result.get("agent_diff") else fix.get("diff")
    if diff:
        which = "agent's original" if result.get("agent_diff") else (
            "reviewer's edit" if fix.get("agent_diff") else "")
        out.heading("Proposed diff" + (f" ({which})" if which else ""))
        if fix.get("agent_diff") and not result.get("agent_diff"):
            out.line(out.style("  Edited by a reviewer; --agent-diff shows the agent's original.", "dim"))
        diff_lines(out, diff)


def diff_lines(out, text):
    """A unified diff, coloured on a terminal. The +/- markers carry the
    meaning; colour only makes them quicker to see."""
    for line in text.splitlines():
        if line.startswith(("+++", "---")):
            out.line(out.style(line, "bold"))
        elif line.startswith("+"):
            out.line(out.style(line, "green"))
        elif line.startswith("-"):
            out.line(out.style(line, "red"))
        elif line.startswith("@@"):
            out.line(out.style(line, "cyan"))
        else:
            out.line(line)



# ---------- approve, reject, edit ----------

DONE = {"approved": "Approved", "rejected": "Rejected", "edited": "Recorded your edit of"}


def decision(result, out):
    if not result.get("recorded"):
        out.line("Nothing recorded.")
        return
    action = result["action"]
    out.line(f"{DONE.get(action, action)} the fix for {result['rule']} at {result['location']}"
             f" ({result['finding_id']}).")
    if result.get("status"):
        label = ("Approved, edited, not re-checked" if action == "edited" and result["status"] == "resolved"
                 else review.STATUS_LABELS.get(result["status"], result["status"]))
        out.line(f"  Status  {label}")
    if action == "edited":
        out.wrap("The edit has not been through the scanner, so it reads as not re-checked; the "
                 "scan of the commit it lands in is its check.")
    reopened = result.get("reopened_dependents") or []
    if reopened:
        out.line()
        out.line(out.style(f"! This reopened {len(reopened)} finding{'' if len(reopened) == 1 else 's'}:",
                           "bold", "yellow"))
        out.wrap("They depended on the fix you just changed: fixes drafted on it go back to "
                 "be redrafted, and findings it superseded go back to mapped.", indent=4)
        for fid in reopened:
            out.line(f"    - {fid}    cascadesec show {result['pr_id']} {fid}")


# ---------- commit (wording from dashboard/src/components/CommitPanel.tsx) ----------

OUTCOME_LABELS = {"commit": "commit", "already": "already on the branch", "held": "held"}


def commit_plan(plan, out):
    """What a commit would do, per file -- printed before any question, so
    what the person confirms is what they read."""
    out.line(out.style(f"Commit plan for {plan['repository']}#{plan['pr_number']} ({plan['pr_id']})",
                       "bold"))
    out.wrap("A preview from the latest scan: each file is checked against the branch again "
             "before anything is written, and one that has changed is held.")
    files = plan.get("files") or []
    if not files:
        out.line()
        out.line("  No approved fixes to commit.")
    for f in files:
        out.line()
        colour = {"commit": "green", "held": "yellow"}.get(f["outcome"])
        out.line(out.style(f"{f['file']}: {OUTCOME_LABELS.get(f['outcome'], f['outcome'])}",
                           "bold", *([colour] if colour else [])))
        if f.get("tip"):
            out.line(f"  tip     {f['tip']}")
        if f.get("content_sha256"):
            out.line(f"  sha256  {f['content_sha256']}")
        chain = f.get("chain") or []
        if chain:
            links = [f"{c['rule_id']} ({c['finding_id']})" + (", edited" if c.get("edited") else "")
                     + ("" if c.get("verified") else ", UNVERIFIED") for c in chain]
            out.wrap("chain   " + " -> ".join(links), indent=2, hang=8)
        if f.get("reason"):
            out.wrap(f"Held: {f['reason']}", indent=2, hang=6)
        if f.get("left_out"):
            out.wrap(f"Approved but not included: {', '.join(f['left_out'])} -- drafted on a fix "
                     "that is not approved.", indent=2)
        if f.get("diff"):
            diff_lines(out, f["diff"])

    committing = [f for f in files if f["outcome"] == "commit"]
    unverified = [c["rule_id"] for f in committing for c in f.get("chain") or [] if not c.get("verified")]
    out.line()
    if unverified:
        n = len(unverified)
        out.wrap(out.style(
            f"! {n} fix{' was' if n == 1 else 'es were'} approved without passing the self-check "
            f"({', '.join(unverified)}): edited, or held for review. They are committed and labelled "
            "unverified in the commit message; the scan of the commit's push is their check.",
            "yellow"), indent=0)
    if committing:
        out.wrap(f"This commits {len(committing)} file{'' if len(committing) == 1 else 's'} to the "
                 f"branch of {plan['repository']}#{plan['pr_number']}, exactly as the diffs above "
                 "show, as the CascadeSec Fixes app. The request is recorded as yours; the commit "
                 "itself does not name you.", indent=0)
    latest = plan.get("latest_request")
    if latest:
        out.line(out.style(f"Latest request: {latest.get('request_id')} by "
                           f"{latest.get('requested_by')}: {latest.get('status')}", "dim"))


def commit_result(result, out):
    status = result.get("status")
    if status == "nothing-to-commit":
        out.line("Nothing to commit.")
        return
    if not result.get("recorded", True):
        out.line("Nothing committed.")
        return
    line = f"Commit request {result.get('request_id')}: {status}"
    if result.get("commit_sha"):
        line += f" in {result['commit_sha'][:7]}"
    out.line(out.style(line, "bold"))
    if result.get("commit_sha"):
        out.line(f"  https://github.com/{result['repository']}/commit/{result['commit_sha']}")
    if status in ("requested", "committing"):
        out.line(f"  Still running; `cascadesec commit {result['pr_id']}` shows it as the latest request.")
    if result.get("reason"):
        out.wrap(result["reason"])
    for f in result.get("files") or []:
        text = f"{f['file']}: {OUTCOME_LABELS.get(f['outcome'], f['outcome'])}"
        if f.get("outcome") == "committed":
            text = f"{f['file']}: committed"
        if f.get("reason"):
            text += f" ({f['reason']})"
        if f.get("unverified"):
            text += f"; unverified: {', '.join(f['unverified'])}"
        out.wrap(f"- {text}", indent=2, hang=2)


def _alert(out, headline, body, items=(), colour="yellow"):
    out.line()
    out.line("  " + out.style("! " + headline, "bold", colour))
    out.wrap(body, indent=4)
    for item in items:
        out.wrap(f"- {item}", indent=4, hang=2)


# ---------- scan (local mode, docs/cli-spec.md §3, §5) ----------

def _candidates_cell(f):
    candidates = f.get("candidates") or []
    if not candidates:
        return f"raw ({f.get('raw_reason') or 'unreviewed'})"
    first = f"{candidates[0]['framework']} {candidates[0]['control_id']}"
    return first + (f", +{len(candidates) - 1}" if len(candidates) > 1 else "")


def scan_result(result, out):
    findings = sorted(result.get("findings") or [],
                      key=lambda f: (review.severity_rank(f.get("severity")), f.get("file", ""),
                                     (f.get("line_range") or [0])[0] or 0, f.get("rule_id", "")))
    with_candidates = sum(1 for f in findings if f.get("candidates"))
    out.line(out.style(f"Scanned {result.get('scanned_files', 0)} file"
                       f"{'' if result.get('scanned_files') == 1 else 's'} in {result['path']} "
                       f"with {result['scanner_image']}", "bold"))
    if findings:
        out.line(f"{len(findings)} finding{'' if len(findings) == 1 else 's'}: "
                 f"{with_candidates} with candidate controls, {len(findings) - with_candidates} raw")
        out.line()
        rows = [[_severity(f), _rule(f), review.location(f), _candidates_cell(f)
                 + ("  (detection only)" if f.get("detection_only") else "")] for f in findings]
        out.table(["SEVERITY", "RULE", "LOCATION", "CANDIDATES"], rows, indent=0)
        _rated_footnote(findings, out, indent=0)
        out.line()
        out.wrap("Candidates are the controls a remote scan chooses among, not its choice: the "
                 "citation, and any fix, need the pipeline.", indent=0)
    else:
        out.line("No findings.")

    _held_back(result, out)

    errors = result.get("scan_errors") or []
    if errors:
        out.line()
        out.line(out.style(f"! {len(errors)} file{'' if len(errors) == 1 else 's'} could not be parsed, "
                           "so the scan is incomplete:", "bold", "yellow"))
        for e in errors:
            out.line(f"    {e}")
    apps = result.get("unscanned_apps") or []
    if apps:
        out.line()
        out.line(out.style(f"! Not scanned locally ({len(apps)}):", "bold", "yellow"))
        for a in apps:
            out.wrap(f"- {a['path']}: {a['reason']}", indent=4, hang=2)

    code = result["exit_code"]
    out.line()
    if code == 3:
        verdict = "incomplete (see above; --allow-scan-errors reports the findings' result instead)"
    elif code == 1:
        verdict = f"{result['failing_count']} finding{'' if result['failing_count'] == 1 else 's'} " \
                  f"at or above --fail-on {result['fail_on']}"
    else:
        verdict = f"nothing at or above --fail-on {result['fail_on']}"
    if result["fail_on"] in ("critical", "high", "medium", "low"):
        unrated = sum(1 for f in findings if scanning.is_unrated(f))
        if unrated and result.get("unrated", "ignore") == "count":
            verdict += f", counting {unrated} with no severity (--unrated count)"
        elif unrated:
            verdict += (f"; {unrated} with no severity (checkov rates none) left out: "
                        "--unrated count or --fail-on any includes them")
    out.wrap(out.style(f"Exit {code}: {verdict}.", "bold"), indent=0)


def _held_back(result, out):
    """Everything the verdict left out, counted (cli-spec §6: never silently)."""
    def findings(n, verb=None):
        text = f"{n} finding{'' if n == 1 else 's'}"
        return f"{text} {verb[0] if n == 1 else verb[1]}" if verb else text

    if result.get("hook_files"):
        n, outside = result.get("preexisting_count", 0), result.get("outside_changes_count", 0)
        out.line()
        if result.get("compared_with"):
            text = (f"Compared with {result['compared_label']}: {findings(n, ('was', 'were'))} already "
                    "there, left out.")
            if outside:
                text += (f" {findings(outside, ('is', 'are'))} in files this change does not hold "
                         "(untracked), left out.")
            out.wrap(text, indent=0)
        else:
            out.wrap(f"Nothing to compare with: {result.get('not_compared_reason')}. Judged the "
                     f"changed files themselves, so {findings(outside)} elsewhere in their directories "
                     "were left out, and a change that makes one of those newly vulnerable is not "
                     "caught here.", indent=0)
    elif result.get("changed_only"):
        n = result.get("preexisting_count", 0)
        out.line()
        out.wrap(f"Compared with {result['changed_only']} ({(result.get('compared_with') or '')[:12]}): "
                 f"{findings(n, ('was', 'were'))} already there, left out.", indent=0)
    if result.get("baseline"):
        n = result.get("baselined_count", 0)
        out.line()
        out.line(f"Baseline {result['baseline']}: {n} known finding{'' if n == 1 else 's'} left out.")
        fixed = result.get("baseline_fixed") or []
        if fixed:
            out.line(out.style(f"  {len(fixed)} baselined finding{'' if len(fixed) == 1 else 's'} no "
                               "longer fire; `cascadesec baseline --prune` removes them:", "green"))
            for e in fixed[:10]:
                out.line(f"    {e.get('source')} {e.get('rule_id')}  {e.get('file')}")
            if len(fixed) > 10:
                out.line(f"    ... and {len(fixed) - 10} more")
    skipped = result.get("skipped_apps") or []
    if skipped:
        out.line()
        out.line(f"Skipped by .cascadesec.toml ({len(skipped)}):")
        for a in skipped:
            out.wrap(f"- {a['path']} ({a['kind']}): {a['reason']}", indent=4, hang=2)


def baseline_result(result, out):
    verb = "Wrote"
    out.line(out.style(f"{verb} {result['baseline']}: {result['entries']} "
                       f"entr{'y' if result['entries'] == 1 else 'ies'} "
                       f"(+{result['added']} -{result['removed']})", "bold"))
    out.wrap("Commit it: `cascadesec scan` leaves these out of its verdict, and adding to it is a "
             "decision reviewed in the diff.", indent=0)


def hook_result(result, out):
    """The hook's output is read when pre-commit fails, so it leads with the
    files it judged and ends with what to do."""
    if result.get("_nothing"):
        return
    files = result.get("hook_files") or []
    judged = "new with this change" if result.get("compared_with") else "in the files themselves"
    out.line(out.style(f"CascadeSec checked {len(files)} changed file{'' if len(files) == 1 else 's'} "
                       f"({result.get('_scanned_findings', 0)} findings in their directories, "
                       f"{len(result.get('findings') or [])} {judged})", "bold"))
    scan_result({**result, "path": "the changed files' directories"}, out)
    if result["exit_code"]:
        out.line()
        out.wrap("Fix them, or accept them for now with `cascadesec baseline` and commit the "
                 "baseline. Skipping the hook once: `git push --no-verify`.", indent=0)
