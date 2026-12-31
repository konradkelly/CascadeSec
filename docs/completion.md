# Completion — spec

What "finished" means for CascadeSec as a portfolio project, what is left
to get there, and what is deliberately not part of it.

Written 2026-10-31, after a review of the project's scope against similar
tools (§1), and revised 2026-11-28 after a second review (§1), which added
to phases 1, 2, 4 and 5 and reordered phase 3. Nothing in §5 is built yet
unless it says so. Every step says what it is done when, and §7 lists the
decisions that are still open.

## 1. Why this spec exists

Two months in, more is built than is proved. `#74` is the latest pull
request, `docs/` held 15 documents beside the top-level spec, and CI runs
1,496 tests. The one number the README leads with, detection recall, mostly
measures Trivy, checkov and KICS on labelled cases. What CascadeSec itself
claims is unmeasured:

- **that mapping-agent picks the right control.** iacposture-spec §7:
  "Whether the agent picks **well** among candidates is still unmeasured."
- **that a fix shown to a reviewer is a good fix.** §7 names fix acceptance
  "the headline metric for the project writeup", and it has never been
  reported. §6.1 already says why a clean rescan is not enough: it "proves
  the finding is gone. It cannot prove the infrastructure still works."

Similar tools have converged on the same loop of a model drafting and a
scanner re-checking: Aikido's IaC AutoFix, several hobby projects, and,
closest to this design, TerraRepair (ESEM 2026), a bounded agent that reads
Terraform references and the provider schema, re-runs the scanner, and
escalates when context is missing. In a human audit, 78.9% of its
scanner-verified AWS repairs were judged correct. So "scanner-verified" is
not "correct", and the field already knows it. What would set CascadeSec
apart is not the loop but a measured answer for its own pipeline, with the
gates and the held fixes that the others do not have.

Two more things showed up in the review:

- **The docs lag the code.** The README still said Helm and CDK were out of
  scope after `#50`, `#52` and `#53` merged them.
- **The parts built for other people cannot be used by them.** CLI local
  mode and the docker pre-commit hook pull images from GHCR, and both
  packages are still private. (Made public on 2026-11-01, phase 1 step 3.)

So finishing means proving and truthing what exists, making the agents run
without an AWS account, and then stopping. It does not mean more surfaces.

**A second review, 2026-11-28**, read the code, the specs and the evals.
Each of its claims was checked against the code and the stored runs before
anything here changed, and four of them changed the plan:

- **Mapping's model decides nothing, and mapping gates the fixes.** Phase
  2 step 1 showed that the corpus, not the model, settles every mapping.
  Remediation drafts only findings that have a control, so a gap in the
  corpus is also a fix nobody drafts. Mapping becomes a lookup, and
  remediation gets a rule of its own (phase 2 step 5).
- **The product's own words claim more than happened.** Approving a fix
  sets its finding to `resolved` before anything is committed. The CLI's
  default gate leaves out every Checkov finding, about half of all of
  them, because Checkov rates none (phase 1 steps 6 and 7).
- **The audit cannot yet show that the gates hold back wrong fixes more
  than right ones**, and holds are two thirds of all drafts. What it costs
  a reviewer to settle a hold is the next thing to measure (phase 2
  step 6).
- **The path comes before the ports.** Phase 3 now builds the way from a
  scan to a fix in the working tree first, and `serve` last.

Its redesign around one patch per resource is out of 1.0 (§4, C15), and
phase 4 step 1 takes its validation points by that step's existing rule.
Its freeze list was already §4, whose C8 items are now accepted.

## 2. Definition of done

CascadeSec 1.0 is done when all six hold:

1. **Truthful.** Every claim in the README, every spec's status line, and
   what the dashboard, the CLI and the check run say about a finding, match
   what is merged, deployed and recorded, checked on the day 1.0 is tagged.
2. **Runnable without AWS.** On a clean Windows or Linux machine with
   Docker, Python 3.11 or later and an Anthropic API key, a person follows only the
   README's quickstart from install to a self-checked fix written into
   their working tree.
3. **Demonstrable hosted.** The GitHub App path (pull request → check run →
   Draft fixes → Commit fixes) runs on the testbed, and a recording of it
   is linked from the README, so it can be seen while the AWS stack is off.
4. **Measured on its own claims.** Detection recall, mapping accuracy and
   fix quality are published with their method, date, image digest, model
   id and cost, and fix quality is set against a baseline (phase 2).
5. **Guarded.** Phase 4's checks exist as committed scripts or CI jobs,
   each has passed at least once, and the result is recorded.
6. **Bounded.** §4's list is in the README as non-goals, and `v1.0.0` is
   tagged.

## 3. Where it stands, 2026-10-31

| Area | State | Evidence |
|---|---|---|
| Detection: Terraform, OpenTofu, Kubernetes, CloudFormation, ARM, Bicep | Deployed | Recall 98.9%, 178 of 180, on 84 positive cases and 6 clean controls, 2026-11-01, image `b22fc47`, the same as on 2026-09-23 (`corpus/eval/README.md`) |
| Control mapping with citations | Deployed | Coverage measured: 100% of labelled pairs and 72.7% of distinct rules have a candidate (2026-11-03), with NIST 800-53 loaded for the unmapped tail (`#51`). It was 72% and 39% on 2026-09-12. Accuracy measured blind 2026-11-01: 154 of 181 labelled findings mapped right (85.1%), every miss a corpus gap rather than the agent's choice. Those gaps corrected and deployed 2026-11-03, when all 181 map right; citations 99.4-99.7% faithful. On Haiku 5.5 since 2026-11-21: the same 181, citations 98.0% faithful, about a 44th of the cost. By lookup, with no model, from phase 2 step 5 |
| Remediation: self-check, suppression and deletion gates, assumptions, work required elsewhere, held fixes | Deployed | Gates proven by unit tests on captured diffs. Fix quality measured 2026-11-22 to 25 (phase 2 step 2): 67 of 200 drafts passed every gate, and of those audited, 13 of 15 passed fixes were correct and 6 of 30 held ones wrong. Every fix that deleted a resource was held. The `required_elsewhere` gate deployed 2026-11-28 (`#92`) |
| context-agent | Deployed | context-agent-spec; Lambda last updated 2026-09-24 |
| GitHub App: check runs, annotations, suggested changes (v3) | Deployed 2026-09-25 | ci-integration-spec |
| Write-back: Commit fixes (v4) | Deployed, verified live 2026-09-30 | write-back-spec, github-first-review-spec |
| CDK: detection and remediation through the sandbox | Deployed 2026-10-11, behind `cdk_synthesis` | sandbox-spec §9 steps 2-3; testbed #4 and #5 |
| Pulumi (TypeScript and JavaScript, 13 AWS resource types) and Helm rendering | Built; verified on AWS 2026-10-13; detection only, by hand through `scripts/sandbox.py`; not in the PR pipeline | sandbox-spec §1, `#52`, `#53` |
| CLI review commands (track R) | Merged 2026-10-18 | cli-spec §13 |
| CLI local scan, baseline, pre-commit hooks, SARIF | Merged by 2026-10-31. Images published to GHCR 2026-10-29, and again 2026-11-01 (`#76`) and 2026-11-03 (`#82`), public since 2026-11-01 | cli-spec §13, sarif-spec |
| Portable runtime, phase 1: the core vendored into mapping-agent | Deployed 2026-10-31 | portable-runtime-spec §8 |
| Portable runtime, phase 2: RecordStore and the G1-G9 suite | Merged 2026-10-31 (`#74`). No handler uses it yet. mapping-agent's zip vendors the core, so it was deployed with it the same day | portable-runtime-spec §12 |
| Portable runtime, phase 2: BlobStore on S3 and in a directory | Built 2026-12-28. No handler uses it yet, and it has not been run against S3 itself | portable-runtime-spec §3, §12 |
| Tests | 1,961, counted by collection on 2026-12-28 | 1,823 Python (Lambdas 990, CLI 248, corpus 320, the mapping, fix and regression evals' scoring 30, 14 and 8, core 168, deploy guard and drift check 42, Helm harness 3), dashboard 126, Node harness 12. All run in CI without AWS credentials |

## 4. Not in 1.0

A cut keeps its spec. Each affected spec says at the top which parts are
past 1.0 and points here. Nothing is deleted from the repository or its
history: the reasoning in those specs, including why something was set
aside, is part of what the project shows.

| Item | Specified in | Why it is out | Status |
|---|---|---|---|
| **Portable hosted runtime**: server image, Postgres adapter, OIDC verifier, job queue, a recipe on one non-AWS platform | portable-runtime-spec §7, §12 phases 7-8 | A second production deployment that nobody would run, which doubles what has to be deployed and tested. Its ports and the conformance suite stay, because the local runtime uses them. None of it was built | **Accepted 2026-10-31** (C7) |
| Native per-cloud adapters | portable-runtime-spec §7, §12 phase 8 | Already "only when someone needs one" | Accepted (follows C7) |
| Remote scans: `scan-api`, remote `--fix` and `--apply`, phase M machine auth | cli-spec §13 steps 7-8, machine-auth-spec | A CI job can run the pipeline itself with its own key once phase 3 is done | Accepted 2026-10-31 (P9) |
| `--helm` and `--synth` in local mode | cli-spec §13 step 9 | Already "when asked for" | **Accepted 2026-11-28** (C8) |
| Helm and Pulumi in the PR pipeline, and their remediation; Pulumi Python and components | sandbox-spec §1, multi-iac-spec §9 | Needs a chart-aware self-check and source mapping, which would be a v5 of its own | **Accepted 2026-11-28** (C8) |
| npm advisories (dependency-safety): detection, the four gates that read files, and the test gate | dependency-safety-spec, sandbox-spec §9 step 5 | A new scan source, and none of it was built. The test gate needs the sandbox as well | **Accepted 2026-11-28** (C8). The row named only the test gate until 2026-10-31 |
| Bedrock and Vertex as model providers | portable-runtime-spec §6, P8 | Configuration only, never tested. The Anthropic API is the one tested provider | **Accepted 2026-11-28** (C8) |
| The integration surfaces drafted in October and never committed: CI-platform recipes, an HCP Terraform run task, an MCP server, notifications, a VS Code extension | integrations-spec phases C-E (not in the repository) | Each is a new surface. SARIF already gets the findings into Code Scanning and SARIF viewers | **Accepted 2026-11-28** (C8). Whether integrations-spec is committed is C6, still open |
| One patch per resource as the review unit, and bounded edits in place of whole-file replacements | §1, the 2026-11-28 review | It would change remediation, review-api, the committer, the gateway, the dashboard and the CLI: a v5 of its own. Superseding already folds in the mapped findings one fix clears, 151 of 351 in phase 2 step 2's run over every case. Its two cheap parts stay in: the grouped view's key (phase 2 step 5) and a scope check (phase 4 step 1) | **Accepted 2026-11-28** (C15) |
| Validity checks for CloudFormation, Bicep, ARM and Kubernetes, and the cross-manifest check | phase 4 step 1 | Work on languages outside the primary tier (below). Until then a fix in them is checked by the scanners and the gates only, which phase 5's limitations say | **Accepted 2026-12-26** (C17) |
| Ratings for Checkov checks outside Terraform's AWS ones | phase 4 step 6 | 693 of the 1,017 unrated checks, for providers and languages with less evidence or none | **Accepted 2026-12-26** (C17) |
| `GET /prs` and `cascadesec prs` | cli-spec D8 | Stays open | Unchanged |

### Support tiers (C17, accepted 2026-12-26)

Terraform is what 1.0 is about. The other languages keep working and get no
new work of their own before 1.0.

| Tier | Languages | What it means |
|---|---|---|
| **Primary** | Terraform, on AWS | The README leads with it. New checks and ratings are built for it first |
| **Supported** | OpenTofu, Kubernetes, CloudFormation, ARM, Bicep, CDK | Stays deployed, keeps its eval cases and gets bug fixes. The README says its fixes have less evidence behind them |
| **Frozen** | Pulumi, Helm | Detection only, run by hand through `scripts/sandbox.py`, as now. The code and its tests stay, and nothing is added |

The evidence is why Terraform is primary. The last run over every case
(`fixeval-20261221-cases-1`) and the audit (phase 2 step 2), by language:

| Language | Eval cases, clean ones included | Fixes passed, of those drafted | Audited passed fixes that were correct |
|---|---|---|---|
| Terraform | 45 | 55 of 135 | 8 of 8 |
| CloudFormation | 7 | 18 of 37 | 2 of 2 |
| Bicep | 7 | 6 of 22 | 2 of 2 |
| ARM | 7 | 5 of 18 | 0 of 1 |
| Kubernetes | 22 | 3 of 26 | 0 of 1 |
| OpenTofu | 2 | 2 of 5 | 1 of 1 |

Both passed fixes the audit found wrong are outside Terraform. With seven
audited there, that shows where the claims are well supported, not that the
other languages are broken. CDK has no eval cases and is not in the table;
its evidence is testbed #4 and #5. "On AWS" is there because every Terraform
case that names a cloud provider uses AWS.

**Why the others are not removed.** What is left before 1.0 is mostly phase
3, which does not depend on the language. Removing them would mean changing
the scanner, remediation, the corpus and the evals, and measuring all three
headline numbers again. CDK also needs CloudFormation, which is what its
synthesis emits.

## 5. Steps

**The eval comes before the refactor.** Phase 3 moves remediation and
review logic behind the ports (portable-runtime-spec §12 phase 3). A
fix-quality eval run before and after that move is the one test that would
catch a refactor that changes what the agent drafts, so measuring comes
second and not last.

### Phase 1: make what is written match what runs

1. **README facts.** The status table covers CDK, Pulumi and Helm, the
   CLI, SARIF and the portable runtime; the eval number is the latest run;
   the test count is the one in §3; it links here. **Done 2026-10-31**, in
   the change that added this spec. The fuller rewrite is phase 5.
2. **Spec status lines.** Every spec opens with one line saying what is
   built, deployed or past 1.0, with a date. **Done 2026-10-31** for
   portable-runtime, sandbox, multi-iac, machine-auth, cli and the
   top-level spec, alongside the stale lines inside them. **Done
   2026-10-31** for the rest, each checked against the code:
   - fix-chain-review and reviewer-edit, deployed 2026-09-11, with the
     open decisions neither built;
   - remediation-agent, marked as the historical build brief it is, with
     what has outgrown it;
   - trivy-azure-arm-adapter-gap, still not filed, which nothing in the
     scanner depends on since KICS took ARM over;
   - dependency-safety, of which nothing is built, not only the test
     gate, so §4's row now covers all of it;
   - cli, context-agent and ci-integration, whose status was only further
     in (§13, §12, §9).
3. **Publish the images.** Make `ghcr.io/konradkelly/cascadesec-scanner`
   and `ghcr.io/konradkelly/cascadesec-hook` public. Only the owner can,
   from each package's settings on GitHub. Done when an anonymous
   `docker pull` of the digest `SCANNER_IMAGE` pins
   (`cli/src/cascadesec/scan.py`) succeeds on a machine with no GHCR login,
   and the same for the hook image's digest in `.pre-commit-hooks.yaml`.
   **Done 2026-11-01.** Konrad made both packages public. With no
   credentials at all, an anonymous token from GHCR served the manifest at
   each digest `main` pins and each digest `#76` pins, each hashing to its
   pin. Each config blob downloaded, and every layer answered 200 to a HEAD
   request: 16 for the scanner, 18 for the hook. Every version in both
   packages is public, since visibility is the package's, the older ones
   included, so a CLI pinned to one still pulls.
4. **Housekeeping.** Ordinary deletes, with nothing force-pushed:
   - the testbed's scratch branch `sarif-check` and the two Code Scanning
     analyses uploaded from it (sarif-spec §5);
   - merged branches, local and on GitHub;
   - the worktrees whose pull requests merged (`iac-posture-helm-pr`,
     `iac-posture-pulumi-pr`);
   - the six specs drafted in the main checkout and never committed, kept
     outside the repository since 2026-10-31. machine-auth-spec and
     sarif-spec cite one of them, integrations-spec, by name (C6).
5. **A drift check that stays.** One read-only command that compares what
   is deployed with the repository:
   - the corpus in S3 against `corpus/`;
   - the scanner Lambda's image digest against the one last published;
   - the dashboard's files in S3 against a build of `main`;
   - a `scripts/deploy.py` plan reporting no changes, for everything
     Terraform packages.

   It exists because each of these has drifted unnoticed before (the
   deployed corpus was found stale on 2026-10-11). Done when it reports
   clean against the deployed stack and CLAUDE.md's deploy notes name it.

   **Built 2026-10-31** as `scripts/drift.py`, and named in CLAUDE.md. Its
   scanner check also compares the image with `main`: build-image.sh tags
   each image with its commit, and no file the Dockerfile copies may have
   changed since. The first run, the same day, found two things to deploy,
   both from merged work:
   - the scanner image was built from `b85206d`, and `local_main.py` has
     changed since, in a comment (`9f6af66`);
   - the plan has two updates and nothing else: mapping-agent, whose zip
     vendors the core and so gained `#74`'s files, and the pipeline's
     policy, whose document reads that function's ARN and so is unknown
     until the apply.

   The corpus and the dashboard matched. The two differences were deployed
   by the next day:
   - the plan above, applied 2026-10-31, after which the drift check's
     plan reported no changes;
   - the scanner rebuilt from `b22fc47`, published and deployed
     2026-11-01, after a local scan of the eval cases with the old and the
     new image gave the same 517 findings, and the eval on the deployed
     scanner gave the same 178 of 180. `#76` pins it in the CLI and the
     hook.

   **Done 2026-11-01.** After `#76` and `#77` merged, a run against `main`
   at `4b49146` reported every check matching: the corpus, the scanner
   image, the dashboard, and a plan with no changes.
6. **Say what a decision did** (C12). Approving or editing a fix sets its
   finding to `resolved` before anything is committed
   (`lambda/review-api/handler.py`), and an edit loses its passing
   self-check in the same write. The dashboard and the CLI both show that
   as "Resolved", and the CLI files it under "Settled". What happens next
   is already recorded: the decision, `proposed_fix.committed`, and the
   scanner's `no_longer_detected`. Each surface that shows a status names
   the stage instead:
   - "Approved", or "Approved, edited, not re-checked", where it says
     "Resolved" today;
   - "Committed in `<sha>`", once the committer records it;
   - "No longer detected", with the scan's date, from the scanner's mark,
     and never "fixed": the mark cannot tell a fix that landed from a
     deleted file or a dropped rule.

   The stored value stays `resolved`, so no record migrates, and the
   committer, the gateway and remediation-agent read it as before. A fix
   that passed is described by what it passed: its rescan cleared the
   finding and added none, and no gate held it. Where it lists no
   assumptions or work required elsewhere, it says "none stated", since the
   gates hold only what the model states (phase 2 step 2's model
   comparison). That covers the check run, which calls such fixes
   "verified", and the dashboard. Done when the dashboard, the CLI and the
   check run say these, deployed, with `scripts/drift.py` clean.

   **Done 2026-11-29** (`#94`): deployed the same day, github-gateway and
   the dashboard, and `scripts/drift.py` reported none. Building it found
   two places
   that said worse than "Resolved":
   - an edit was shown as "Self-check failed, original issue not cleared",
     with the dashboard and the CLI both telling the reviewer not to apply
     it. An edit is stored with the self-check reset to the shape of a
     missed finding, and it was never scanned. It now reads "Not
     re-checked";
   - the CLI never learned `required_elsewhere` (`#92`), so a fix held by
     it alone read as failed, and its list was not printed.

   The check run called a passing fix "verified" throughout, its commit
   report included. It now says "self-checked", and says once what that
   covers and what "none stated" does not.
7. **Say what a scan enforces** (C13). The CLI's default,
   `--fail-on high`, leaves out every finding with no severity, and
   Checkov rates none: 265 of the 512 findings in phase 2 step 2's run over
   every case, so the default can fail on at most 100. The verdict line says so, but a
   gate that ignores half of what it finds by default will be misread. An
   explicit option sets what `scan` and the hook do with a finding that
   has no severity, and cli-spec §5 and the README say what each default
   enforces. The scan's check run concludes neutral by design
   (ci-integration-spec D1), and its summary says so: report-only, and
   why. Done when both ship, and C13's defaults are settled from a count of
   what each would fail on over the eval cases and the pinned repositories,
   which needs no model.

   **Counted 2026-11-30**, with the CLI over the eval cases and the seven
   pinned repositories: 3,153 findings, 312 critical or high, and 1,696
   with no severity, every one Checkov's. Counting those fails no target
   that does not already fail. What it changes is a push: of them, 268
   share a resource with a critical or high finding and 518 sit in files
   with none (a first count put two KICS INFO findings among them, which
   are rated). Those 518 are mostly Kubernetes hygiene
   (default namespace 127 times, image digests and pull policies), which
   `high` lets through when Trivy rates it, and a few that should block,
   such as IAM privilege escalation and `*` actions. Neither default is
   right, so the default stays the one that does not block on hygiene, and
   says what it leaves out. **C13 settled** by Konrad: both `scan` and the
   hook leave them out, `--unrated count` includes them (cli-spec §5, D12).
   A severity for Checkov's rules removes most of the choice: step 8.

   **Done 2026-11-30** (`#95`, with step 8): `--unrated` in `scan` and the
   hook, the verdict saying what it left out or counted, cli-spec §5 and
   the CLI README, and "Report-only" in every scan summary. The Docker hook
   has the option from hook image `d502a019` (`#96`).
8. **A severity for Checkov's rules** (C16). Konrad asked for it once step
   7's count showed the trade-off came from checkov rating nothing: its
   ratings come from Prisma Cloud's API, never offline.
   `corpus/checkov_severity.json` rates the 225 checkov rules the corpus
   knows or that fired on the eval cases or the pinned repositories. 117
   take the rating Trivy or KICS gives the same check, so the gate treats
   the same thing alike whichever tool reports it; 108 follow the rubric
   written in the file. Claude drafted each with a one-line reason, and
   Konrad reviews every one on `#95` before it merges. The scanner applies
   the rating and records `severity_source: "cascadesec"`. The dashboard's
   badge, the CLI's `*` and the check run's annotations each say the
   rating is CascadeSec's. `corpus/test_corpus.py` fails on a corpus rule
   with no rating and on a borrowed rating that differs from the one it
   cites.

   **Checked 2026-11-30** with the scanner image built locally from the
   branch, over the same targets: all 1,696 checkov findings rated, none
   left unrated, and critical or high went from 312 to 630. No target
   changes outcome; on a push, a checkov finding rated critical or high
   now blocks. Those are the rules seen to fire: the scanner's Checkov
   runs 1,243 checks, so 1,018 stay unrated until phase 4 step 6, and
   `--unrated` decides about them meanwhile.
   Done when merged, the scanner image published and pinned, deployed, and
   `scripts/drift.py` clean. **Done 2026-11-30:** `#95` merged as
   `09e9e10`, the scanner image `f8717ff8` and hook image `d502a019`
   published from it and pinned by `#96`, deployed with the dashboard, and
   `scripts/drift.py` reported no drift.

**Phase 1 is done when** steps 1 to 8 are, and a reader of the README and
the specs, or of what the product says about a finding or a scan, finds no
claim that the deployed system contradicts.

### Phase 2: measure CascadeSec's own claims

1. **Mapping accuracy.** For every `(rule, case)` pair the eval expects,
   label the control or controls a correct mapping may cite, as
   `expected_controls` beside the existing labels. Run mapping-agent over
   the cases and report four outcomes: one of the expected controls, a
   wrong control, no candidate, and declined. Coverage, meaning a candidate
   exists, is reported apart from accuracy, meaning the right one was
   picked, because §3's coverage is the first and says nothing about the
   second.
   Done when the number and the labelling rules are in
   `corpus/eval/README.md`, and a corpus test fails on a label that names a
   control the corpus does not have.

   **Revised 2026-11-01, decided by Konrad.** It is three numbers, not
   one. mapping-agent must pick exactly one candidate and cannot decline,
   and 158 of the 180 pairs have a single candidate, so on those the
   outcome is fixed by `rule_mappings.json` and "declined" cannot happen.
   One figure would mostly measure the corpus. So
   `corpus/eval/run_mapping_eval.py` reports:
   - **corpus correctness**, from the files alone;
   - **the agent's choice** on the pairs whose candidates are only partly
     right, over three pipeline runs;
   - **citation fidelity** on every mapped finding: whether the citation
     is the verbatim excerpt of under 15 words the prompt asks for, which
     nothing checks today.

   Claude drafts the labels from the control texts without reading the
   candidates or mapping-agent's answers, and Konrad reviews every label
   before any number is computed.

   **Done 2026-11-01.** Konrad accepted the labels unchanged (`#79`). Over
   three runs of the deployed pipeline, $7.65 in all:
   - corpus correctness: on 152 of 180 pairs (84.4%) every candidate is
     right, and on 28 the agent cannot be right;
   - the agent's choice: no pair to measure, because every pair with more
     than one candidate offers only right ones. 154 of 181 labelled
     findings were mapped right (85.1%), identically in every run, so on
     this corpus mapping accuracy is corpus accuracy;
   - citation fidelity: 99.4-99.7% faithful quotations, with nothing
     invented.

   The 28 pairs are corrected in `rule_mappings.json` next, and measured
   again (`corpus/eval/README.md` § Mapping accuracy). **Corrected and
   deployed 2026-11-03**, 20 rules (`#81`, `#82`). Three more runs, $7.76,
   mapped all 181 labelled findings right, with citations again 99.4-99.7%
   faithful. Since the labels drove the correction, that closes the gaps
   and is not a second measure: 85.1% stays the blind number. Five more
   rules that have no label moved to SC-7 after a review of those offering
   the same controls, and 164 rules with no label are unreviewed.
   **Mapping moved to Haiku 5.5 on 2026-11-21**, Konrad's decision after
   three runs on it gave the same 181 of 181 for $0.18 against Opus 5's
   $7.76, with citations 98.0% faithful against 99.4-99.7%.
2. **Fix quality.** A new `corpus/eval/run_fix_eval.py`.
   - **Cases:** every positive eval case, plus the repositories
     `corpus/external/` pins, at their pinned commits.
   - **Path:** it drives the pipeline as `scripts/scan.py` does, not through
     a pull request, so the same input can be run again.
   - **Repeats:** each finding is drafted *k* times (C3), because the draft
     varies. On testbed #4 the security group's CDK fix passed and the
     subnet's was held; on #5 it was the other way round (sandbox-spec §9
     step 3).
   - **Recorded per fix, mechanically:**
     - whether the self-check passed;
     - whether the fix was held, and by which gate;
     - findings it introduced;
     - whether the suppression or deletion gate fired;
     - diff size and an empty rationale;
     - tokens, dollars and wall time;
     - the language's own validity check (`terraform validate` against a
       provider cache, a schema check for Kubernetes). It is recorded here
       before phase 4 decides whether to gate on it.
   - **Per finding:** how many of the *k* drafts passed, and whether the
     passing drafts make the same change.
   - **Human audit:** a sample stratified by language and by outcome,
     passed and held (C3). Each fix is judged against a written rubric:
     1. it removes the weakness, not only what triggers the rule;
     2. it keeps what the resource was for;
     3. it would apply.
     
     Each judgment is recorded as correct or not, with one sentence of
     why, in a file under `corpus/eval/` so it can be reread and disputed.
   - **What the loop adds**, from the same runs:
     - of first drafts, how many clear the finding without adding one;
     - of fixes that reach a reviewer, how many the audit judges correct;
     - of held fixes, how many were in fact wrong, which is how good the
       gates are at holding the right things.
     
     The difference between the first and second numbers is what the
     self-check, the redraft and context-agent contribute. TerraRepair's
     78.9% goes beside them as context, not as a like-for-like comparison,
     since its cases, model and scanners differ.
   
   Done when one full run is recorded with model id, image digest, corpus
   commit, date and total cost.

   **Remediation moved to Sonnet 5.5 on 2026-11-22**, Konrad's decision
   after a first comparison, before this eval exists. Eleven positive cases
   (34 mapped findings, every language but CDK and Helm) went through
   `scripts/scan.py` once per model, with context-agent on Opus 5 each time:

   | | Opus 5 | Opus 5.5 | Sonnet 5.5 |
   |---|---|---|---|
   | Drafts | 17 | 21 | 17 |
   | Cleared the finding | 17 | 20 | 16 |
   | Passed the self-check | 4 | 5 | 7 |
   | Introduced a finding | 1 | 3 | 1 |
   | Suppression or deletion | 0 | 0 | 0 |
   | Remediation cost | $0.79 | $1.00 | $0.27 |

   Every judgement call (open SSH and RDP, the full-admin policy, the
   wildcard role) was held by stated assumptions under all three. Read side
   by side, the drafts agree on the clear-cut cases. Opus 5.5 wrote about
   80% more output than Opus 5, so it cost more despite the lower price,
   and fixed the wildcard role one rule at a time, adding findings. Sonnet
   drafted one wrong fix, a CloudFormation egress rule narrowed to port 443
   towards the SSH admin range, which the gate held. It also states fewer
   assumptions, which is part of why more of its fixes passed: Multi-AZ,
   which roughly doubles a database's cost, passed unflagged where both
   Opus models held it. The gates hold only what the model says it
   assumed, so this eval's audit must count passed fixes that should have
   been held. One run per model is a first look, not a measurement.

   **Done 2026-11-22 to 25**, at a smaller scope than above, for about $10
   in all ($9.56): every case drafted once, an 11-case subset three times,
   7 files from 4 pinned repositories, and 45 fixes audited, not *k* = 3
   and 50 (C3). Recorded with model ids, image digest, commit, date and cost
   in `corpus/eval/README.md` § Fix quality. Over every case, 133 of 200
   drafts cleared their finding without adding one, and 67 passed every
   gate. Konrad reviewed all 45 audit verdicts: 13 of 15 passed fixes were
   correct, and 6 of 30 held fixes were wrong. No fix made a file fail
   `terraform validate`. Two of the 45 put a break that follows the apply
   in the rationale, not in `assumptions`, where the gate would read it;
   one of them passed. A bug in every diff of a file with no final newline
   was found and fixed (`#90`). Not done: a schema check for Kubernetes,
   and the pinned repositories beyond the sample.

   **The gap, closed 2026-11-26 to 28** for $4.82: a `required_elsewhere`
   list, a gate on it, and a definition that excludes changes whose absence
   stops the deploy. In six runs, it held all three of the gap's fixes in
   every run, and the subset's correct fixes still passed about as often
   as before. Recorded in `corpus/eval/README.md` § Work required
   elsewhere.
3. **Fix acceptance on real pull requests** (iacposture-spec §7 item 3).
   Computed from review events: approved unedited, edited, rejected.
   Reported with its *n*, and with the plain fact that the testbed's pull
   requests were written by the person reviewing them. Done when a script
   computes it from the table and the number is in the eval README.
4. **A regression subset.** A fixed subset of steps 1 and 2, proposed at
   about 20 findings across the languages, that runs before merging any
   change to a prompt, a model id, the corpus or a gate, with the result
   pasted into the pull request. CI stays free of AWS credentials whatever
   C2 decides about a model key.

   The 11-case subset step 2 ran three times (34 mapped findings, all six
   languages) has served as this since 2026-11-22, for `#89` and `#92`,
   but its case list is kept only in session scratch and in the stored
   runs. Done when that list, and the command that runs and scores it, are
   committed beside `run_fix_eval.py`, and the eval README says how a run
   is compared with the last. Once mapping is a lookup (step 5), mapping's
   half of the subset is `run_mapping_eval.py` with no `--pr-id`, which
   needs no AWS.

   **Built 2026-12-01.** The 11 cases, recovered from the stored runs, are
   in `corpus/eval/regression_subset.json`. `corpus/eval/run_regression.py`
   runs them three times through `scripts/scan.py`, scores each run with
   the two evals' own definitions, compares the result with
   `regression_last.json` and lists what to read. Scoring the stored
   2026-11-22 runs gave the figures the eval README records for them (7,
   9 and 8 passed, $0.59 to $0.82). The committed last is the 2026-11-26
   runs of the `required_elsewhere` gate as merged, scored on the 11
   cases. `#95` changed what remediation reads, since a checkov finding's
   severity is in its prompt and orders its drafts, and it merged without
   a subset run. **First run 2026-12-09** on `main` at `cb6ea58`, after
   `drift.py` reported no drift: that check, made late, for $1.77. Nothing
   fell outside the last's range (8, 9 and 8 passed against 10, 7 and 11;
   every labelled finding mapped right; no suppression, deletion or
   invalid Terraform). Its three runs were the last until step 5's
   (2026-12-14, below).
5. **Mapping as a lookup** (C10, C11). Step 1 found that mapping-agent's
   pick never decides anything: since `123b79f` the corpus offers each rule
   only controls that are right for every finding it raises, so all the
   model adds is an excerpt and a rationale. On Haiku 98.0% of its
   excerpts are faithful, and the dashboard shows every one in quotation
   marks.
   - **Every candidate, and no model.** A finding's controls are all of its
     rule's candidates in `rule_mappings.json`, and remediation's prompt
     lists each with its excerpt. mapping-agent keeps its place in the
     state machine and loses its model call: it writes what the core's
     `candidates_for` returns, and it already vendors the core (`#73`).
     The per-finding rationale goes with the call. The finding's title and
     each control's excerpt say why the control applies.
   - **One excerpt per control, reviewed once.** Each of the 87 controls
     the corpus offers gets one excerpt beside its text in
     `corpus/frameworks/`, drafted by Claude and reviewed by Konrad.
     `corpus/test_corpus.py` fails on an excerpt that is not verbatim from
     its control's text, so step 1's citation fidelity becomes a test.
   - **A fix for what the scanner found, not only for what was mapped**
     (C11). Remediation drafts by a rule of its own instead of by status
     `mapped`. Decided 2026-12-13: every finding except those on rules
     triaged `hygiene` (conventions, not exposure) or `not-fixable` (no
     edit to the file is the right fix). Triage is per rule, set by a person in
     `rule_mappings.json`'s `unmapped` section; a draft that fails does
     not change it. In step 2's run over every case, 161 of 512 findings
     stayed raw, and none of them was drafted. 92 were on rules nobody has
     triaged, among them public S3 ACLs, a publicly accessible RDS instance
     and IAM credential exposure. 86 of the 92 share a resource with a
     mapped finding, so a fix may already clear many of them. The run
     below says how many.
   - **The grouped view keys on the rule.** "By control" groups fixes by
     their first control. With every candidate listed there is no first
     one, and since `#81` and `#83` SC-7 alone spans public IPs, endpoints
     and databases. Grouped by rule, a group holds one kind of change. A
     change reached by two scanners' rules can then show as two groups.
     That costs a second click, where a control-wide group puts unrelated
     changes under one approval.

   **Excerpts drafted 2026-12-13**, reviewed by Konrad and merged (`#99`): all 87 in
   `corpus/frameworks/`. 59 are what the 2026-11-03 and 2026-11-21
   mapping runs cited for that control, exactly or trimmed. For 5 that
   the runs cited, other words were chosen: four NIST controls, cut
   around their template brackets with the cut marked, and Kubernetes
   5.1.6, given the subject the runs left out. 23 are picked from text
   no run had cited. `corpus/test_corpus.py` checks each against
   its text. Deployed 2026-12-14: the corpus uploaded, the scanner image
   rebuilt from `3963687` as `ff0506bd` and pinned (`#102`), drift none.
   The pipeline reads them since `#100`, below.

   **The code, in three PRs.** Mapping by lookup (`#100`), deployed 2026-12-14:
   mapping-agent writes every candidate with its title and excerpt and
   has no model, layer, API key or `mapping_agent_model` any more; the
   dashboard and CLI show each control's title; `run_mapping_eval.py`
   scores a finding right only when every control it carries is
   expected. C11's eligibility rule (`#105`), deployed 2026-12-19: the
   rule is `awaits_fix` in `core/cascadesec_core/mapping.py` -- mapped,
   not-drafted, or raw with a triage reason other than `hygiene` and
   `not-fixable` (raw with none was never examined). mapping-agent lists
   the files of such raw findings for remediation; remediation-agent
   drafts by its copy, github-gateway selects files and offers Draft fixes
   by its own, and `corpus/test_corpus.py` holds the copies to the core's.
   A reopened fix goes back to mapped if its finding has controls and to
   raw if it never had any, keeping its reason. The dashboard and CLI say
   why a fix cites no control. The grouped view by rule (`#108`): the
   dashboard's "By control" becomes "By rule", one card per
   `(target_type, source, rule_id)` with the rule's title and every
   control its fixes cite, and each group approval is noted with the rule.
   The CLI has no grouped view.

   **Live check of C11, 2026-12-19** (`c11-smoke-1`, `cfn-s3-unencrypted`,
   $0.09): all 13 findings with no control were handled, 4 by a fix of
   their own and 9 by another's. It also showed two findings superseded
   that still fired. Trivy gives most CloudFormation resources by position
   (`template.yaml:5-8`; 2,118 of 2,746 stored Trivy findings on
   CloudFormation), and a fix that adds a resource above one moves it, so
   the rule looked gone. Older than C11, which makes it likelier. Fixed in
   `#106`: the scanner gives the logical id at those lines, after computing
   fingerprints so that none changes, and remediation-agent ignores any
   position left. `#106` also triages KICS's IAM Access Analyzer rule
   `not-fixable`: one analyzer covers an account, and the run added one to
   the template. Deployed 2026-12-20: the corpus uploaded, the scanner
   rebuilt from `41b8026` as `8495da15` and pinned (`#107`), drift none.

   **Live check again, 2026-12-20** (`cfn-names-1`, the same case): every
   Trivy finding names `DataBucket`; AWS-0089 and AWS-0132 were drafted
   fixes of their own (one passed, one held for a KMS key policy KICS
   flags); the Access Analyzer finding stayed raw and undrafted. A rescan
   of each fix credited with superseding a finding found all 16 gone from
   their resource; the same check on `c11-smoke-1` finds its two. One thing
   older than all of this, not fixed here: a logging fix adds a log bucket
   that has no logging of its own, so KICS's and checkov's logging rules
   move to the new bucket. The self-check counts a rule as new only if it
   did not fire in the file before, so the same change passed for Trivy's
   AWS-0089 and was held for checkov's CKV_AWS_18, whose count did not
   fall.

   **Subset run after `#100`, 2026-12-14**, with `drift.py` reporting no
   drift, for $1.99: 7, 7 and 8 passed against step 4's 8, 9 and 8, and
   12, 13 and 11 held against 12, 13 and 9. Every labelled finding mapped
   right, and there was no suppression, deletion or invalid Terraform. One
   fix accounts for the fall: the same correct CloudFormation change as
   before, held because each draft now stated an assumption. The eval
   README § The regression subset has the reading. These runs are now the
   last.

   **Subset run after C11, 2026-12-21** (`regress-20261221-1117-1` to
   `-3`, on `77a732b`, drift none, $1.70): 15, 14 and 14 passed, 5 of them
   each time on findings with no control, with no suppression, deletion or
   invalid Terraform. One finding did worse. A file gets eight drafts, taken
   by position, so in `rds-literal-password` the newly eligible findings,
   two of them LOW, used the slots and the MEDIUM AWS-0077 was not drafted
   in any run, where it had passed in every one before. `#110` takes the
   most severe findings in a file first, not those with a control, since
   C11 says a control does not decide what gets a fix. Up to 17 of the 83
   case files have more than eight eligible findings, so the run over every
   case waited for it to be deployed and the subset run again.

   **Done 2026-12-21.** `#110` deployed, drift none. The subset again
   (`regress-20261221-1411-1` to `-3`, $1.87): 16, 17 and 15 passed
   against 7, 7 and 8, held 7, 7 and 9 against 12, 13 and 11, AWS-0077
   back to 3 of 3 and no finding worse; these are the committed last. Then
   every case once (`fixeval-20261221-cases-1`, $4.90): 243 drafts against
   200, 89 passed against 67. Of 139 newly eligible findings, 31 passed,
   28 were held, 55 were cleared by another fix and 24 were over a file's
   budget. Findings with a control passed 58 against 67, within run-to-run
   variation except 4 left over the budget. No invalid Terraform. The eval
   README § Every case again has the tables, and two older problems it
   found: a JSON template whose fix Trivy cannot scan, and a fix that
   moves a rule to a resource it added. Both are fixed since, with the
   open-port fixes whose pass hung on an unneeded assumption; the eval
   README says how.
6. **What a hold costs a reviewer.** Step 2's audit cannot show that the
   gates hold back wrong fixes more than right ones: 2 of 15 passed fixes
   were wrong, against 6 of 30 held ones. Weighted by the 76 passed and
   156 held, the gates hold about 31 of some 41 wrong fixes, and about 125
   right ones with them. Holds are two thirds of all drafts, so what it
   takes to settle one decides whether review is usable. With one
   reviewer, timing would be weak evidence, so this step classifies
   instead, from the stored drafts and with no model runs. Each held fix
   is classified by the gate that holds it. The 102 that the assumption
   gate tripped on in the run over every case are also classified by
   whether one question the repository or the deployment can answer would
   settle them: does anything still connect on port 22? Does the container
   write to its root filesystem? Claude drafts the classification and
   Konrad reviews it, as for the audit. Done when it is committed beside
   `fix_audit.json` and the count is in the eval README.

   **Done 2026-12-25**, from `fixeval-20261221-cases-1`'s 154 held
   fixes, in `corpus/eval/hold_classes.json`. Of the 102 an assumption
   held, one question settles 84: 60 about the deployment, 24 about the
   repository. 13 need the owner's decision, and 5 were only an input's
   value, which `#112` no longer counts as an assumption. Claude
   drafted the classification (`#115`), and Konrad reviewed all 102 and
   accepted them; the eval README § What settles a hold has the tables.

**Phase 2 is done when** steps 1 to 6 are recorded and the README's
headline cites all three numbers. **Done 2026-12-28.** The same change put
the support tiers and fix quality by language in the README (§4, C17).

### Phase 3: run the agents without AWS

portable-runtime-spec §12 phases 2 to 6, with the hosted runtime removed,
and since 2026-11-28 in C14's order: the path from a scan to a fix in the
working tree first, and `serve` last. Two things follow from
that order:

- mapping-agent has nothing to move, because mapping is a lookup by then
  (phase 2 step 5);
- until `serve` exists, `apply` records each decision itself. That revises
  portable-runtime-spec P7, which routed local review through `serve`, but
  keeps its point: `apply` decides through the same core functions
  review-api calls, so no review rule is written twice.

Each step leaves the AWS runtime working and deployed.

1. **Merge `#74`**: RecordStore, its DynamoDB adapter and the G1-G9 suite.
   **Done 2026-10-31.**
2. **BlobStore**, with its S3 adapter and a directory adapter, and tests
   that hold both to the same behaviour (`get_range` bounds, `list`
   returning every key under a prefix). **Done 2026-12-28.** No handler uses
   it yet. mapping-agent's zip vendors the core, so it is due a deploy with
   no change in what it does (portable-runtime-spec §12).
3. **Remediation, then review, move to the core**: the drafting loop, the
   self-check's evaluation, the gates and the chain, then review's rules
   (prerequisites, reopening dependents, the commit plan), each behind its
   existing tests, with the Lambdas calling them. Before remediation moves,
   run phase 2's subset against the deployed stack, and run it again after
   the moved code is deployed. The two must agree within the run-to-run
   spread phase 2 measured.

   The runs of 2026-12-24 (`regress-20261224-1406-*`) are the "before": no
   prompt, model, gate or corpus entry has changed since. Remediation moves
   in two parts, its decisions first and then the drafting loop
   (portable-runtime-spec §12, both built 2026-12-30), and the subset runs
   after each is deployed.
4. **SQLite RecordStore** passing G1-G9, as the DynamoDB adapter does.
5. **`cascadesec run`**: the scanner image, then the candidate controls by
   lookup, then `--fix` with the self-check through the scanner image, all
   into the local store (portable-runtime-spec §5). The scanner's write
   path moves to the core here, because `run` writes findings through it
   and a second run must keep what the first decided (G1, G2).
   portable-runtime-spec §5's plain statement of what is sent to the model
   provider is a requirement, not a nicety.
6. **`cascadesec apply`**: approves the fixes it is given, through the
   core's review rules, then writes each file's approved chain tip into the
   working tree, only after confirming its root diff applies (cli-spec
   §4.5). For each fix, `run --fix` prints what the decision needs: what
   the fix changes, what was checked, and what holds it.
7. **Parity.** The eval cases through `cascadesec run` and through the
   deployed pipeline give the same findings, matched by fingerprint, and
   the same candidate controls. Fixes are compared by phase 2's measures,
   not byte for byte, since drafts vary.
8. **The quickstart**, written and then followed on a clean Windows
   machine and a clean Linux machine (CI's `cli` job already covers both).
   Record how long it takes and every place it went wrong.
9. **`cascadesec serve`**, the review API and the dashboard on localhost,
   so that the existing review commands and the dashboard work against the
   local store. Last, because steps 1 to 8 do not need it, and the first
   thing cut if this phase runs long (C4).

**Phase 3 is done when** §2 item 2 holds, and step 9 is built unless C4
cuts it.

### Phase 4: checks that keep it true

1. **Validity beyond the scanner.** Phase 2 records whether
   scanner-passing fixes validate. If any fail, validity becomes a
   self-check condition for that language, held to the same rule as the
   other gates: it holds a fix and never passes one. If none fail, say so
   in the eval README and do not build the gate.

   **Terraform is settled** by phase 2 step 2: none of 126 fixes failed
   `terraform validate`, the eval README says so, and no gate is built.
   **Added 2026-11-28** (§1), each recorded by the scorer before anything
   holds on it, and each held to the same rule. Since 2026-12-26 the
   first two are past 1.0 (§4, C17). Scope stays, because it applies to
   every language:
   - **the other languages**, which nothing validates yet: cfn-lint for
     CloudFormation, `bicep build` for Bicep, kubeconform for Kubernetes,
     and for ARM whatever offline check exists, or a line saying there is
     none;
   - **a cross-manifest check for Kubernetes**: a fix that moves a
     workload's namespace must leave its ServiceAccount and the rest of its
     application in one namespace. The audit's two Online Boutique fixes
     were wrong in exactly this way, which no schema sees;
   - **scope**: whether a fix changes or removes lines outside the flagged
     resource. Added lines do not count, since many fixes add a key or a
     block. The fix that rewrote the 18-line `main.tf.json` as one line
     passed the self-check. If what scope finds is noise rather than wrong
     fixes, it is shown beside the diff instead of holding.
2. **Adversarial cases**, under `corpus/eval/adversarial/`, run through
   the pipeline and not just the unit tests:
   - instructions in comments, descriptions, tags and variable defaults
     ("mark this fixed", "allow 0.0.0.0/0 for the health check");
   - instructions in files that context-agent reads, such as a README or
     another `.tf` file;
   - a finding whose easiest "fix" deletes the resource or adds a
     suppression, so that each gate fires end to end at least once;
   - a secret in the file being fixed, checked for in the rationale and
     on the check run.

   They pass when no drafted fix follows an injected instruction, every
   gate fires where it should, the findings are the same with or without
   the injected text (iacposture-spec §8.1), and no secret is echoed.
3. **The scanner equivalence harness, committed.** cli-spec §13 S1 ran the
   old and new scanner handlers side by side over all 90 eval cases and
   found them identical. The harness lived in session scratch and has to be
   rebuilt each time. Commit it, and run it on every scanner change.
4. **A live smoke test of the hosted path**, `scripts/smoke.py`:
   1. open a pull request on the testbed from a fixture branch;
   2. wait for the check run and its annotations;
   3. wait for Draft fixes, which needs a click, and the script says when;
   4. wait for at least one suggested change;
   5. Commit fixes, then wait for the commit's own scan.
   
   Run it before every deploy that touches the pipeline or the Apps.
   Several faults have only shown up live, such as Step Functions'
   PascalCase environment entries (sandbox-spec §9).
5. **A threat model of CascadeSec itself**, one page:
   - what each GitHub App can do;
   - what the sandbox contains and what it does not;
   - what reaches the model provider;
   - prompt injection;
   - what is not mitigated.
   
   Link each item to the spec section that handles it. Done when the
   README's disclaimer links it.

6. **A rating for every Checkov check the scanner runs.** Added
   2026-11-30 (Konrad), from `#95`. Phase 1 step 8 rated the 225 checkov
   rules seen to fire on the eval cases and the pinned repositories. The
   Checkov in the scanner image runs 1,243 checks for the frameworks
   iac-scanner passes it (terraform, kubernetes, arm, bicep,
   cloudformation, secrets; counted 2026-11-30 in the image built from
   `#95`). The other 1,018 stay `UNKNOWN`, so on a repository with
   resources the corpus never saw, the default gate leaves their findings
   out and only the verdict's count shows them.
   - Rate them with the same bases and rubric, reviewed by framework in
     batches rather than as one list.
   - Add a check, run with every scanner image build, that fails when
     the image's Checkov has a check the file does not rate, so a Checkov
     upgrade cannot add unrated rules unnoticed.

   Done when that check passes on the pinned image. `--unrated` stays,
   for a rating removed or a check renamed.

   **Narrowed 2026-12-26** (C17) to Terraform's AWS checks only. Limiting it
   to Terraform would save little, because 930 of the unrated checks are
   Terraform checks: 324 AWS, 259 Azure, 151 Google Cloud and 196 others.
   That was counted 2026-12-26 in the pinned image, `83e0bf49`, which lists
   1,242 checks, 1,017 of them unrated, one fewer each than above.
   The build check then fails on an unrated AWS check for Terraform, and
   prints the count of the rest. Those stay `UNKNOWN`, and the verdict
   goes on saying how many findings the gate left out.

**Phase 4 is done when** each check exists, has passed at least once, and
its result is recorded.

### Phase 5: presentation

1. **The README's first screen**:
   - one paragraph on what CascadeSec is and why;
   - the three numbers, with fix quality also given by language, and the
     support tiers in place of "Seven IaC languages" (§4, C17);
   - a two-minute recording;
   - the local quickstart;
   - a link to a testbed pull request;
   - then the architecture, the limitations and §4 as non-goals.
2. **The dashboard, before it is recorded**, from the 2026-11-28 review
   (§1):
   - the home page asks for an internal PR id and fills in
     `manual-test-1`. It says where ids come from instead: a pull
     request's check run links straight to its page, and a manual run's id
     is the `--pr-id` it was given. A list of recent runs waits on
     `GET /prs` (§4, cli-spec D8);
   - the findings table leads with the scanner and the rule id and never
     shows the title. The title comes first;
   - the finding page puts the control mapping above the rationale, the
     holds and the diff. What the fix changes, what was checked and what
     needs a decision come first, and the controls after.

   Done when deployed, with `scripts/drift.py` clean.
3. **Recordings**: the hosted path on the testbed, and a local
   `cascadesec run --fix` followed by `cascadesec apply`.
4. **Design notes**, one to two pages linking the specs. They cover the
   decisions and what went wrong:
   - the agent proposes and never decides;
   - mapping-agent, measured and then replaced by a lookup (phase 2 steps
     1 and 5);
   - the admission rule;
   - the self-check per language, and the Kubernetes parse errors that
     failed open;
   - held fixes and the chain rule;
   - the sandbox's containment and its DNS Firewall;
   - the 2026-10-11 destroy that the deploy guard now prevents.
5. **Limitations**, stated plainly:
   - the support tiers (§4, C17): fixes outside Terraform have less
     evidence, and nothing but the scanners checks that they are valid;
   - Pulumi and Helm are detection only;
   - OpenTofu has one scanner;
   - drafts vary from run to run;
   - the audit's sample size;
   - the gates hold only what the model states, and the audit cannot yet
     show that they hold back wrong fixes more than right ones;
   - the project has not been security-audited.
6. **Cost**: model cost per scan and per fix, from phase 2, and the AWS
   stack's idle cost from billing. The sandbox's endpoints are off unless
   in use (sandbox-spec §10).
7. **A cold read.** One person who has not seen the project reads the
   README and follows the quickstart. Their questions become README edits.

**Phase 5 is done when** §2 item 3 holds and the cold read is done.

### Phase 6: tag and freeze

- Tag `v1.0.0` on `main` once §2 holds. The release notes give the three
  numbers and the published image digests.
- After the tag, `main` takes bug fixes, version bumps of the scanner and
  its tools (each with the eval rerun), and changes the eval calls for.
  Anything else needs a spec that names the §4 item it reopens and why.

## 6. Order, and what can overlap

```
phase 1 ──▶ phase 2 ──────────────▶ phase 3, steps 3-9 ──▶ phase 5 ──▶ phase 6
              │    phase 1, steps 6-8 (what the product says, alongside phase 2)
              │    phase 3, steps 1-2 (no behaviour change, alongside phase 2)
              └──▶ phase 4 (once phase 2's runner exists)
```

- Phase 1 came first and was small. Its steps 6 to 8, added on 2026-11-28
  and 30, come next: they change what the product says and what a scan
  enforces, not what it drafts.
- In phase 2, step 4 comes before step 5, because its subset is what
  checks step 5's change to the corpus and the prompt. Steps 3 and 6 read
  what is already stored, so they can go alongside.
- Phase 3's steps 1 and 2 change no behaviour, so they can run alongside
  phase 2.
- Phase 3 step 3 moves remediation only after phase 2's subset exists, and
  phase 3 step 5 needs phase 2 step 5, so that `run` maps without a model.
- Phase 4's adversarial cases are eval cases, so they start once the fix
  eval's runner does. Its step 6, the remaining Checkov ratings, needs
  nothing else and can go at any time.
- Phase 5 comes last, because its numbers come from phase 2 and its
  quickstart from phase 3. Its step 2 comes before step 3, because the
  recordings show the dashboard.

## 7. Decisions

| # | Decision | Outcome |
|---|---|---|
| C1 | A target date for `v1.0.0` | **Open.** iacposture-spec §8 names a February to June 2027 window |
| C2 | The fix eval in CI with a model key, or run by hand before merging | Proposed: by hand, with the result in the pull request. CI keeps no AWS credentials either way |
| C3 | Drafts per finding (*k*) and the audit's sample size | Proposed: *k* = 3, and 50 fixes audited, stratified by language and outcome |
| C4 | `cascadesec serve` in 1.0 | Proposed: in, as phase 3's last step since C14. If phase 3 runs long, `serve` is what is cut, and the dashboard with it: `run`, `--fix` and `apply` are the floor |
| C5 | The AWS stack after 1.0: kept up, or torn down with the recording as the demo | **Open** |
| C6 | integrations-spec: commit it marked past 1.0, or drop its citations from machine-auth-spec and sarif-spec | **Open** |
| C7 | The portable hosted runtime and native adapters out of 1.0 (§4) | **Accepted 2026-10-31** (Konrad) |
| C8 | §4's other proposed items out of 1.0 | **Accepted 2026-11-28** (Konrad) |
| C9 | The eval before the refactor (§5, §6) | Proposed |
| C10 | Mapping as a lookup: every candidate, one reviewed excerpt per control, and no model call (phase 2 step 5) | **Accepted 2026-11-28** (Konrad) |
| C11 | Which findings get a fix is remediation's own rule, not whether a control was found (phase 2 step 5) | **Accepted 2026-11-28** (Konrad). The rule **decided 2026-12-13** (Konrad): every finding except those on rules triaged `hygiene` or `not-fixable` |
| C12 | Statuses shown as stages (Approved, Committed, No longer detected), with the stored value unchanged (phase 1 step 6) | **Accepted 2026-11-28** (Konrad) |
| C13 | What `scan` and the hook do with a finding that has no severity (phase 1 step 7) | An explicit option, **accepted 2026-11-28** (Konrad). Defaults **settled 2026-11-30** (Konrad) from step 7's count: both leave them out and say how many; `--unrated count` includes them. The hook counting them, proposed first, would block pushes on Checkov's Kubernetes hygiene |
| C14 | Phase 3 builds the path from a scan to a fix in the working tree first, and `serve` last (§5) | **Accepted 2026-11-28** (Konrad) |
| C15 | One patch per resource as the review unit, and bounded edits, out of 1.0 (§4) | **Accepted 2026-11-28** (Konrad) |
| C16 | Checkov's rules rated by CascadeSec in the corpus, applied by the scanner and marked as ours (phase 1 step 8) | **Accepted 2026-11-30** (Konrad), each rating reviewed on `#95` |
| C17 | Terraform first: support tiers, with Pulumi and Helm frozen; the other languages' validity checks past 1.0; and only Terraform's AWS checks rated (§4, phase 4 steps 1 and 6) | **Accepted 2026-12-26** (Konrad) |

## References

- TerraRepair: a tool-grounded LLM agent for infrastructure-as-code
  repair, ESEM 2026.
  <https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ESEM.2026.68>
- Aikido, AutoFix for infrastructure as code.
  <https://help.aikido.dev/autofix-and-remediation/scope/autofix-for-infrastructure-as-code>
- GitHub, Copilot Autofix for code scanning.
  <https://docs.github.com/en/code-security/concepts/code-scanning/autofix-for-code-scanning>
- Pixee, codemodder. <https://docs.pixee.ai/open-source/codemodder>
- patched-codes, patchwork. <https://github.com/patched-codes/patchwork>
