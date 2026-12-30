"""What a drafted fix must get past, decided by code and never by the model
that drafted it: it may not silence the scanner, a deletion is held for a
person, and the rescan must show the finding gone and nothing new.

The caller runs the scanner and passes in what it found. Moved from
remediation-agent, unchanged (portable-runtime-spec §12 phase 3).
"""

import collections
import re

from cascadesec_core.resources import STRUCTURAL_READERS, TARGET_TYPE_ADDRESS_JOIN

# Directives that make a scanner stop reporting a finding without changing
# any infrastructure. tfsec and checkov are what this project runs; trivy is
# tfsec's successor and accepts the same comment under its own name.
#
# One set for every language rather than one per target_type, on purpose: a
# marker is a substring of an added line, so the union costs nothing but a
# held-for-review on the odd .tf file that gains a Kubernetes annotation,
# while a per-language set is exactly the shape that fails open when a
# language is added to the scanner and not here (multi-iac-spec §4). What
# each language needs, so the set can be audited when one is added:
#   Terraform/OpenTofu  -- HCL comments: tfsec:ignore, trivy:ignore,
#                          checkov:skip, nosec.
#   Kubernetes/Helm     -- trivy:ignore and checkov:skip work as YAML
#                          comments too, and checkov additionally reads the
#                          `checkov.io/skipN: CKV_K8S_..=reason` annotation
#                          under metadata.annotations. The annotation is the
#                          one that is not a comment, so it is the one an
#                          HCL-shaped set misses.
#   ARM                 -- strict JSON has no comment syntax at all, so every
#                          marker above is unreachable by construction.
#                          checkov reads a resource-level
#                            "metadata": {"checkov": {"skip": [
#                                {"id": "CKV_AZURE_3", "comment": "..."}]}}
#                          -- measured 2026-09-22 against the pinned checkov
#                          3.3.16: CKV_AZURE_3 moved from failed_checks to
#                          skipped_checks. Its added lines carry the quoted
#                          token "checkov" and NOT the substring
#                          checkov:skip, so `"checkov"` is the entry that an
#                          HCL- and YAML-shaped set misses. Trivy's only ARM
#                          suppression is .trivyignore, a separate file the
#                          agent cannot write: it returns one file's
#                          corrected content and nothing else.
#   ARM/Bicep (KICS)    -- KICS reads `kics-scan ignore-line`,
#                          `ignore-block` and `disable=<query-id>` comments.
#                          Measured 2026-09-23 against the pinned v2.1.20:
#                          none of them are honoured on Bicep or ARM, so the
#                          marker is decorative there today. It is in the set
#                          anyway, for the reason the set is a union at all --
#                          a marker that costs a held-for-review when it is
#                          early is the right side to be wrong on, and this
#                          one stops being decorative the moment KICS wires
#                          comment handling into its Bicep parser.
#   Bicep               -- // comments, so checkov:skip is reached as it is
#                          in HCL and no entry is needed. Measured the same
#                          day: the comment must sit INSIDE the resource
#                          body to be honoured (above the declaration it is
#                          ignored, as are `# checkov:skip` and a `//` with a
#                          space). Either way the added line contains
#                          checkov:skip, which is what this set matches on.
#                          checkov-only language -- Trivy has no Bicep
#                          scanner -- so there is no trivy:ignore to cover.
#   CloudFormation      -- two suppression systems, and the YAML form of the
#                          first is what an HCL-, YAML- and JSON-shaped set
#                          still misses. checkov reads a resource-level
#                            Metadata:
#                              checkov:
#                                skip:
#                                  - id: CKV_AWS_18
#                          whose added lines are `checkov:` and `skip:` on
#                          separate lines. A marker is a substring of ONE
#                          added line, so `checkov:skip` matches neither --
#                          the token is `checkov:` with nothing after it, and
#                          ARM's quoted `"checkov"` does not reach it either
#                          because YAML does not quote its keys. So
#                          `checkov:` is the entry, and it subsumes
#                          `checkov:skip`, which is why that one is no longer
#                          in the tuple: every line matching it matches this.
#                          The JSON syntax of the same template is ARM's case
#                          exactly and `"checkov"` already covers it.
#                          Measured 2026-09-23 against the pinned checkov
#                          3.3.16, the same confirmation shape ARM got on
#                          2026-09-22: CKV_AWS_21 moved from failed_checks
#                          to skipped_checks on a bucket carrying the block
#                          above, while the other five checks on the same
#                          file still failed.
#                          cfn_nag is the second system --
#                            Metadata:
#                              cfn_nag:
#                                rules_to_suppress:
#                                  - id: W41
#                          -- and is not a scanner this project runs. It is
#                          in the set anyway, for the reason the KICS entry
#                          is: an agent that writes a cfn_nag suppression
#                          into a template has silenced *something* for a
#                          reader downstream, and holding that for review is
#                          the right side to be wrong on. Both keys are
#                          listed because a template that already has the
#                          block gets only the inner line added.
#                          Trivy and KICS read their usual comments in the
#                          YAML form (covered above) and cannot be
#                          suppressed in the JSON form at all, which is ARM's
#                          finding again: JSON has no comment syntax.
#   CDK                 -- TypeScript, so the comment markers above reach
#                          its comments; but a CDK app suppresses through the
#                          template. `node.addMetadata('checkov', {skip: ...})`
#                          and its cfn_nag twin write the CloudFormation block
#                          above from code, with the token single-quoted (the
#                          `'checkov'` entry) or as a key (`checkov:`, already
#                          in). And cdk-nag, the CDK-native rule pack, has
#                          `NagSuppressions.add*Suppressions` -- it does not
#                          silence these scanners, but a fix that adds one has
#                          silenced something for a reader, the reason the
#                          cfn_nag entry is here.
SUPPRESSION_MARKERS = ("tfsec:ignore", "trivy:ignore", "checkov:", "checkov.io/skip",
                       '"checkov"', "'checkov'", "cfn_nag", "rules_to_suppress", "kics-scan",
                       "nagsuppressions", "nosec")


def find_added_suppressions(diff_text):
    """Suppression directives the fix would ADD, if any.

    This is the one edit that defeats the integrity guarantee outright. The
    self-check asks "does the scanner still report this finding" -- so a diff
    that merely silences the rule clears the finding, introduces no new ones,
    and comes back self_check_passed=true. The agent would earn a
    scanner-verified badge for changing nothing.

    Observed on real code: asked to fix a CRITICAL 0.0.0.0/0 ingress rule, the
    agent left the CIDR untouched and added `#tfsec:ignore:` plus a confident
    justification. It was caught only because that file happened to hold three
    instances of the rule, so the rescan still reported it -- an accident, not
    a defence, and one that evaluate_self_check's occurrence counting now
    (correctly) removes.

    Enforced here rather than only forbidden in the prompt: the whole premise
    of the project is that the model's output is checked by code, not trusted.

    Only added lines are examined -- a suppression already in the file is the
    author's decision and none of this function's business.
    """
    added = [
        line[1:]
        for line in diff_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    ]
    return [
        line.strip()
        for line in added
        if any(marker in line.lower() for marker in SUPPRESSION_MARKERS)
    ]


def find_dropped_resources(original_content, corrected_content, target_type):
    """Resources the fix deletes outright, rather than tightening in place.

    Deleting a resource always satisfies the self-check -- the finding is gone
    because the thing that raised it is gone -- so the scanner cannot tell
    "narrowed the CIDR" from "removed the rule". Those are different risk
    classes, and only one of them can take a service down.

    Observed on real code: asked to fix an open port 80 ingress rule, the
    agent deleted it and asserted that certificate issuance used DNS-01. The
    repo's cert-manager ClusterIssuer uses HTTP-01, which needs port 80
    reachable, so applying it would have broken TLS renewal ~60 days later.
    The self-check passed it cleanly.

    Compared per resource *type*, not per address, so renaming a resource
    (a delete plus an add, as in a legitimate
    nodeport_from_internet -> nodeport_from_admin rescope) isn't mistaken for
    a deletion. Returns the addresses that vanished ("<type>.<name>" for
    Terraform, "<Kind>/<name>" for Kubernetes, "<type>/<name>" for ARM and
    Bicep -- see TARGET_TYPE_ADDRESS_JOIN), so a reviewer sees which ones,
    but only reports when the type's count actually falls.

    Dispatches on target_type, and refuses one it has no reader for. The
    HCL regex matches nothing in YAML, so without the dispatch an agent could
    delete a whole Deployment and this would return [] -- the gate failing
    open, which multi-iac-spec §4 names as worse than not scanning the
    language at all. Raising keeps the admission list honest: a language
    reaches here only once its reader exists.
    """
    reader = STRUCTURAL_READERS.get(target_type)
    if reader is None:
        raise ValueError(
            f"no structural guard for target_type {target_type!r}; "
            "a language is not admitted to remediation until one exists"
        )
    before, after = reader(original_content), reader(corrected_content)

    before_types = collections.Counter(t for t, _ in before)
    after_types = collections.Counter(t for t, _ in after)
    if not any(after_types[t] < n for t, n in before_types.items()):
        return []

    vanished = set(before) - set(after)
    shrunk = {t for t, n in before_types.items() if after_types[t] < n}
    join = TARGET_TYPE_ADDRESS_JOIN.get(target_type, ".")
    return sorted(f"{t}{join}{n}" for t, n in vanished if t in shrunk)


def count_pairs(findings):
    """Occurrence counts by (source, rule_id), one per finding id.

    The scanner's raw list and the table disagree about how many findings a
    file has: _write_findings keeps one record per id, and an id hashes the
    location but not the resource, so a rule that fires several times at one
    line range -- Trivy's AWS-0038 once per missing EKS log type, five at the
    same cluster -- is five in a scan response and one in the table. A
    baseline read from the table compared against a rescan counted raw saw
    "four new findings" on every fix to terragoat's eks.tf (2026-09-18), and
    no fix to that file could pass. Counting both sides the way the table
    does is the comparison that means something; ids are the unit everywhere
    else in this project. Findings without an id (the tests' stubs) are
    counted as they come.
    """
    seen = set()
    counts = collections.Counter()
    for f in findings:
        finding_id = f.get("finding_id")
        if finding_id is not None:
            if finding_id in seen:
                continue
            seen.add(finding_id)
        counts[(f["source"], f["rule_id"])] += 1
    return counts


def count_triples(findings):
    """(source, rule_id, resource) occurrence counts, one per finding id --
    count_pairs's rule, with the resource: a CDK finding's resource is its
    construct path, which survives a re-synth where template lines do not."""
    seen, counts = set(), collections.Counter()
    for f in findings:
        if f.get("finding_id") is not None:
            if f["finding_id"] in seen:
                continue
            seen.add(f["finding_id"])
        counts[(f["source"], f["rule_id"], f.get("resource") or "")] += 1
    return counts


def count_resource_triples(findings):
    """(source, rule_id, resource) occurrence counts, one per finding id, for
    every finding that names its resource.

    Counts by (source, rule_id) cannot say *which* instance of a rule a fix
    removed, only that there is one fewer. That was enough while the rule
    reaching zero was the question. It is not enough to tell that a rule is
    already settled for the resource this finding is about: terragoat's
    s3.tf (2026-09-21) holds five buckets, CKV2_AWS_6's fix for each added a
    fully configured public-access block, and that also satisfies Trivy's
    four block-public-access rules on that bucket -- but takes AWS-0086
    from 5 to 4, never to 0, so each of the thirteen findings a chained
    fix had already resolved was drafted anyway, the model returned the file
    unchanged, and `rescan < baseline` scored it as a fix that failed. The
    resource address is what tells those thirteen apart from the ones still
    firing on a bucket nothing has touched.

    Nor can it tell that a fix cleared the right instance, which is why
    evaluate_self_check asks this too, and why these are counts: a
    resource can carry one rule more than once (two open ingress rules in
    one security group), and fixing one of them is progress on it.

    A finding without a resource (a secret, or a record from before the
    scanner carried the field) is not counted, and neither is one whose
    resource is a position (is_position). The count by rule still covers
    both, in the supersede and in the self-check.
    """
    named = [f for f in findings if not is_position(f)]
    return collections.Counter({
        triple: n for triple, n in count_triples(named).items() if triple[2]
    })


def is_position(finding):
    """Whether this finding's `resource` is "<file>:5-8": where Trivy found a
    resource it did not name. The scanner replaces these with the logical id
    (_name_cfn_resources), but records written before it did, and a template
    it could not read, still carry them. Must stay identical to iac-scanner's
    copy (corpus/test_corpus.py)."""
    resource = finding.get("resource") or ""
    prefix = f"{finding.get('file')}:"
    return resource.startswith(prefix) and bool(re.fullmatch(r"\d+(-\d+)?", resource[len(prefix):]))


def evaluate_self_check(finding, rescan_findings, baseline_counts, baseline_triples=None):
    target_pair = (finding["source"], finding["rule_id"])
    rescan_counts = count_pairs(rescan_findings)

    # Occurrence counts, not mere presence. A file can hold several instances
    # of one rule, and fixing the flagged instance leaves the others firing --
    # presence alone would report a real fix as uncleared. The inverse matters
    # more: a rule appearing fewer times than before means an instance
    # genuinely went away, which presence can't see at all.
    cleared = rescan_counts[target_pair] < baseline_counts[target_pair]

    # And fewer on the flagged resource, not merely somewhere in the file.
    # The count by rule cannot say which instance went away: with two open
    # security groups in one file and the finding on the first, a fix that
    # narrows the second takes the rule from 2 to 1 and passed. Both counts
    # have to fall, because the resource's alone would pass a fix that
    # renames the flagged resource and leaves it open -- the old address
    # stops firing, the new one fires in its place, and only the count by
    # rule sees that nothing went away.
    # Asked only when the baseline holds this finding on its resource. A
    # finding without one, or a baseline from a scanner that did not carry
    # the field, is judged by the count by rule alone, as it always was.
    target_triple = target_pair + (finding.get("resource"),)
    if baseline_triples and baseline_triples[target_triple]:
        rescan_triples = count_resource_triples(rescan_findings)
        cleared = cleared and rescan_triples[target_triple] < baseline_triples[target_triple]

    # "New" covers a rule absent from the baseline *and* extra instances of one
    # already there -- a fix that doubles an existing problem isn't clean.
    new_pairs = {
        pair for pair, n in rescan_counts.items() if n > baseline_counts.get(pair, 0)
    }
    # And a rule now firing on a resource it did not fire on before, though
    # its count did not rise. A fix that adds a resource can move a rule onto
    # it: a logging fix adds a log bucket with no logging of its own, and the
    # logging rules leave the bucket that was fixed for the one it added
    # (cfn-names-1, 2026-12-20). The count stays put, so without this the
    # same edit passed for one scanner's logging rule and was held for
    # another's. Only for a rule whose every baseline instance names its
    # resource: one stored with a position, or with none, cannot be matched
    # to the rescan's, and would look moved when it was only named
    # (count_resource_triples, is_position).
    moved = set()
    if baseline_triples:
        named = collections.Counter()
        for (source, rule_id, _), n in baseline_triples.items():
            named[(source, rule_id)] += n
        moved = {
            triple for triple in count_resource_triples(rescan_findings)
            if not baseline_triples[triple] and triple[:2] not in new_pairs
            and triple[:2] != target_pair
            and named[triple[:2]] == baseline_counts.get(triple[:2], 0)
        }
    no_new_findings = not new_pairs and not moved

    self_check_passed = cleared and no_new_findings
    self_check_new_findings = sorted(
        [f"{source}:{rule_id}" for source, rule_id in new_pairs]
        + [f"{source}:{rule_id} on {resource}" for source, rule_id, resource in moved])
    # cleared is returned separately from self_check_passed because a failed
    # self-check has two different meanings a reviewer needs told apart: the
    # fix missed the original finding entirely (cleared=False), or it cleared
    # the original but brought new findings with it (cleared=True) -- the
    # latter is often one edit away from passing, the former is not. Losing
    # this distinction and collapsing both into "self-check failed" is
    # actively misleading, not just less informative.
    return self_check_passed, self_check_new_findings, cleared
