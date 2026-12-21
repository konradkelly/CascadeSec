# Beyond Terraform — spec

Covering more IaC languages: OpenTofu, Kubernetes/Helm, CloudFormation,
Bicep/ARM, and what to do about Pulumi.

**Status, 2026-10-31.** OpenTofu, Kubernetes, CloudFormation, ARM and Bicep
are deployed (§6). CDK detection and remediation are deployed through the
sandbox since 2026-10-11 (§9, sandbox-spec §9). Pulumi and Helm rendering
are detection only, run by hand through `scripts/sandbox.py`. Their
remediation is past 1.0 (`docs/completion.md` §4).

Written before building. Every claim about tool support below was tested
against the pinned Trivy 0.74.0 and checkov 3.3.16 in the deployed scanner
image on 2026-09-16; the commands are in §2 so they can be re-run when either
is bumped.

## 1. Why this is not one feature

"Support more IaC tools" reads as one item and is at least three, separated
by how the tools see the input:

- **Same parser, different file extension.** OpenTofu is Terraform's HCL. The
  scanner already handles it; nothing is missing but the suffix.
- **Different parser, same scanner.** Kubernetes, Helm, CloudFormation,
  ARM and Bicep are declarative files that Trivy or checkov already parse.
  The scanner needs a flag; the *project* needs a corpus and an eval.
- **No parser exists, because there is no file to parse.** Pulumi and CDK
  are programs. Getting a resource graph out of them means running the user's
  code, which is a different trust model — see §7. This sorts CDK correctly
  by its *source* and misleadingly as a whole: `cdk synth` emits a
  CloudFormation template, which puts CDK's detection in the middle bucket
  the day step 4 lands. §7.1 separates the two cases, and records that CDK
  was left out of scope anyway.

Sorting the work this way is the whole point of the document. The scanner is
the cheap part everywhere; what costs is §5.

## 2. What the pinned tools actually do

`trivy config --help` reports its misconfiguration scanners as
`azure-arm, cloudformation, dockerfile, helm, kubernetes, terraform,
terraformplan-json, terraformplan-snapshot, ansible`. checkov's runners
include `terraform, terraform_plan, terraform_json, cloudformation,
kubernetes, helm, kustomize, arm, bicep, dockerfile, serverless, ansible,
github_actions, secrets` and several SAST engines.

Measured, not inferred:

| Target | Trivy | checkov | Evidence |
|---|---|---|---|
| **OpenTofu** (`.tofu`) | ✅ scanned as `terraform` | ✅ same HCL | 8 rules fired on a bare S3 bucket in `main.tofu`, the same 8 as `.tf` |
| **Kubernetes** | ✅ `KSV-*` ids | ✅ `CKV_K8S_*` | PugetScope's `k8s/`: **239 findings, 19 distinct rules, 14 files** |
| **Helm** | ✅ renders charts natively | ✅ | not yet measured |
| **CloudFormation** | ✅ 8 rules on a bare bucket | ✅ 6 failed checks | same template, both tools |
| **ARM** | ✅ `azure-arm`, ids `AZU-nnnn` | ✅ `arm` | Measured 2026-09-22 on `azure-quickstart-templates` (175 templates): Trivy **264 findings, 30 rules**; checkov **640**. Four Trivy rules cannot pass on ARM at all and are dropped for that target -- see `docs/trivy-azure-arm-adapter-gap.md` |
| **Bicep** | ❌ not a Trivy scanner; **KICS parses it natively** | ✅ `bicep` | 4 Azure findings (`CKV_AZURE_3/35/44/206`) on a storage account with `supportsHttpsTrafficOnly: false`. At scale (107 files): **366 findings**. The runner loads in the stripped image -- `pycep-parser` survives the numpy strip, verified 2026-09-22 |
| **Pulumi** | ❌ | ❌ | no runner in either; see §7. As a synthetic `terraformplan-json`, both fire their Terraform rules with findings identical to hand-written Terraform (§7.2, 2026-10-03) |
| **CDK** | ❌ | ~ `cdk` runner, but SAST over TypeScript/Python, not a resource graph | **out of scope** (2026-09-23). `cdk synth` emits CloudFormation, which step 4 scans, but a fix to a generated template does not survive the next synth; `cdk.out` is skipped. See §7.1. Reopened 2026-10-03: findings map back to source lines (§7.2) |

Two results worth pulling out.

**OpenTofu is free, including its divergent syntax.** A `.tofu` file
containing OpenTofu's `terraform { encryption { ... } }` state-encryption
block — which Terraform itself rejects — parsed without error and still
raised all 8 bucket findings. Trivy's HCL parser tolerates unknown blocks
rather than failing the file, which is the behaviour this depends on. Worth
re-testing on each Trivy bump, because it is incidental rather than promised.

**Bicep is checkov-only.** That is the first time the two scanners will not
be interchangeable for a language, and §4 has to say what a self-check means
when only one tool covers the file.

*Superseded 2026-09-23.* It stopped being true when a third scanner arrived:
KICS parses `.bicep` natively, so Bicep has two sources and the single-source
caveat is retired. The paragraph is kept because the reasoning it forced --
what a self-check means with one tool -- is still what OpenTofu needs, and
because "this language has one source" turned out to be a fact about the
tools we had chosen rather than about the language. §6.2 has the swap.

## 3. The architecture: one scanner, many `iac_type`s

Spec §4.3 split the scan stage into `terraform-scanner` and a future
`k8s-scanner`, and §4.4 has `webhook-receiver` fanning out between them. That
design existed for one reason, stated there: Checkov's dependency tree is
heavy, and each function had to fit under Lambda's 250MB layer ceiling.

**That reason is gone.** §4.3 was revised on 2026-09-13 to a container image,
and the one image already contains every parser in §2's table. A second
scanner Lambda would now be a second copy of the same image with a different
name.

So: **one scanner, `iac_type` selected per file rather than per function.**

- The scanner classifies each file in the snapshot by extension and, where
  extension is ambiguous (`.yaml` is Kubernetes, Helm, CloudFormation or
  none of them), by content — Trivy and checkov both already do this
  internally, so the honest implementation is to hand them the directory and
  read `Type` back off each Result rather than pre-classify.
- A finding's `iac_type` comes from what the tool reported, not from the
  invocation. `FindingRecord.iac_type` already exists (spec §5) and is
  hard-coded `"terraform"` today.
- `_run_trivy` passes `--misconfig-scanners` with the enabled set;
  `_run_checkov` passes `--framework`. Both are already single call sites.

**This obsoletes §4.4's v2 fan-out.** `webhook-receiver` does not route by
type; it uploads a snapshot. Pipeline, mapping-agent, remediation-agent,
review-api and the dashboard need no structural change.

*Naming.* **Decided 2026-09-16: `terraform-scanner` becomes `iac-scanner`.**
It is a misnomer the moment a second language lands, and the alternative is a
function called `terraform-scanner` scanning Bicep, which is the kind of
thing nobody fixes later. The cost is a destroy-and-create: the function, its
log group, its ECR repository name, the error and near-timeout alarms, and
every `terraform_scanner_function_name` reference in Terraform, `scan.py`,
`run_eval.py`, remediation-agent's env and the Step Functions definition. No
data is at risk -- findings live in DynamoDB and snapshots in S3, neither
keyed by function name -- so the blast radius is one deploy window and a lost
log history. Do it as step 2 (§6), with the multi-type refactor, so there is
one rename rather than two.

### 3.1 `iac_type` becomes two fields

**Decided 2026-09-16, with the function rename and for the same reason:** a
name that is already a misnomer becomes permanent once a third value lands.
npm is what forces it — `docs/dependency-safety-spec.md` §6 raised the same
question from the other side.

The field's job today is routing the self-check: *what do I re-run to verify
a fix to this?* (spec §4.4 step 5). npm needs two independent answers, and
Trivy's own output already carries both axes — we parse them already:

```
Class=config      Type=terraform     main.tf
Class=lang-pkgs   Type=npm           package-lock.json
```

| Question | Field | Values |
|---|---|---|
| What do I re-run? | `target_type` | `terraform`, `opentofu`, `kubernetes`, `cloudformation`, `arm`, `bicep`, `npm`, `dockerfile` |
| What kind of problem, and so which remediation path? | `finding_class` | `misconfiguration`, `vulnerability`, `secret` |

**They are not derivable from each other, and the live table already proves
it.** A checkov secrets finding on a `.tfvars` file is `target_type:
terraform` but is not a misconfiguration; today it rides as `iac_type:
terraform` and nothing records what it is.

`finding_class` is what branches the pipeline. A misconfiguration is drafted
and rescanned; an npm vulnerability is a version bump *judged* by gates and
never drafted at all (dependency-safety §1). Two paths through
remediation-agent, with nothing in the record to switch on until this exists.

*Rejected:* `source_type` (collides with `source`, which is `trivy`/
`checkov`); `ecosystem` (right for npm, meaningless for Terraform);
`language` (neither is one); `scan_type` (ambiguous between the two axes,
which is the bug); one field plus a lookup table (`npm` ⇒ vulnerability) —
workable, but that table *is* the missing field and it cannot express the
secrets case.

*Populated from what the tools already report:* Trivy's `Class` and `Type`
directly, checkov's `check_type` for the rest. Done in the same deploy
window as the function rename — one breaking change rather than two, and the
dev table is disposable demo data, so this is the cheapest it will ever be.

*A consequence in the corpus, found 2026-09-20.* `rule_mappings.json` keys
candidates by `(source, rule_id)`, which is enough while a rule only ever
fires on one language — `CKV_AWS_145` is Terraform's by construction. It
stops being enough for the rules that cross languages. `CKV_SECRET_6`, a
plaintext secret, fires on a `.tf` file and on a Kubernetes manifest, and
the control that fits the manifest (CIS Kubernetes 5.4.2, external secret
storage) must not be offered as a candidate for the Terraform one. So a
candidate may now carry an optional `target_type` that scopes it, and
`mapping-agent` filters the candidate list per finding. The key did not
change and no existing entry moved — an unscoped candidate is universal,
which is nearly all of them. This is `target_type` earning its keep on the
corpus side, having been introduced for the self-check.

## 4. What the self-check means per language

This is the part that cannot be copied from Terraform, and it is where a
careless port would quietly break the project's central guarantee.

`remediation-agent` proves a fix by re-scanning the patched file and
comparing `(source, rule_id)` counts (spec §6.1). Three of its guards are
Terraform-shaped:

| Guard | Today | Per language |
|---|---|---|
| `SUPPRESSION_MARKERS` | `tfsec:ignore`, `trivy:ignore`, `checkov:skip`, `nosec` — HCL comment syntax | Kubernetes suppresses by **annotation**, not comment; CloudFormation by `Metadata: cfn_nag`/`checkov`. A marker set that does not cover the language means the suppression gate **silently passes** — the failure §8.1 calls out by name |
| `_find_dropped_resources` | `RESOURCE_BLOCK_RE`, an HCL `resource "type" "name" {` regex | Matches nothing in YAML or JSON, so the deletion gate silently passes too: an agent could delete a whole Deployment and the rescan would call it clean |
| `scan_errors` | the scanner reports unparseable files | ~~Unchanged, and the one guard that ports as-is~~ **Wrong, measured 2026-09-22.** It ports only where a tool reports the failure. Trivy's parse-error logging is Terraform-only, and checkov reports `parsing_errors` for `arm` and `bicep` but **not** for `kubernetes` — so a broken manifest was invisible to both and the guard had been failing open since Kubernetes was admitted. See below |

**Rule: a language is not enabled until its suppression markers and its
structural guard are implemented and tested.** Two of the three gates failing
open is worse than not scanning the language at all, because the output
*looks* verified. This is the single most important sentence in this
document.

**Built for Kubernetes/Helm 2026-09-19**, ahead of the language, per the rule
above. Three things the build settled that the table did not predict:

- *The markers are one set, not one per language.* A marker is a substring
  of an added line, so the union costs nothing but a held-for-review on the
  odd `.tf` that gains a Kubernetes annotation -- and a per-language set is
  exactly the shape that fails open when a language is added to the scanner
  and not to it. `checkov.io/skip` is the only addition: Trivy's YAML
  suppression is the same `trivy:ignore` comment as HCL, and checkov reads
  `checkov:skip` comments in YAML too, so the annotation was the one form an
  HCL-shaped set missed.
- *The structural guard dispatches on `target_type` and refuses one it has
  no reader for.* `_find_dropped_resources` raises on an unknown type rather
  than returning `[]`, so the scanner's admission list is the only place a
  language can be enabled. A record from before the §3.1 split carries no
  `target_type` and defaults to `terraform`, which is what every such record
  was by construction.
- *The Kubernetes reader is line-based, not a YAML parser*, for two reasons
  that turned out to be the same one: PyYAML is in neither the runtime nor
  the layer, and a Helm template is not valid YAML until rendered -- the
  guard has to hold on the file the agent edited. It reads each `---`
  document's column-0 `kind:` and the `name:` at the first child indent of
  its column-0 `metadata:`, which is enough to tell a deleted Service from a
  tightened `securityContext`, and ignores the indented `kind:` under a
  RoleBinding's `subjects`/`roleRef` and a pod template's nested `metadata`.
  Anchors tolerate `\r`, because a snapshot from a Windows-committed repo
  folds every document into the first without it (tested). Reports
  `Kind/name` where Terraform reports `type.name`.

**Built for ARM and Bicep 2026-09-22**, ahead of the language, per the rule
above. Everything below was measured against the pinned tools in a locally
built scanner image, not inferred:

- *ARM needs one suppression marker; Bicep needs none.* Strict JSON has no
  comment syntax, so every marker in the set was unreachable in an ARM
  template by construction. checkov reads a resource-level `"metadata":
  {"checkov": {"skip": [{"id": ..., "comment": ...}]}}` — confirmed: the
  check moved from `failed_checks` to `skipped_checks`. Its added lines carry
  the quoted token `"checkov"` and *not* the substring `checkov:skip`, so
  that token is the entry an HCL- and YAML-shaped set misses. Bicep has `//`
  comments and reaches `checkov:skip` as HCL does; the one surprise is that
  checkov honours it only *inside* the resource body — above the declaration
  it is ignored, as are `# checkov:skip` and `// checkov:skip` with a space.
  That changes nothing here, because the marker is a substring of an added
  line either way. Trivy's only ARM suppression is `.trivyignore`, a separate
  file the agent cannot write: it returns one file's corrected content.
- *ARM's reader is a real parser, unlike Kubernetes'.* Both of that reader's
  reasons are absent — `json` is stdlib where PyYAML is in neither the
  runtime nor the layer, and there is no ARM analogue of an unrendered chart.
  It reads `resources` recursively so a child resource counts, and both the
  list form and languageVersion 2.0's symbolic-name object form, since a
  reader that knew only the list would see no resources at all in a 2.0
  template — and no resources means no deletions, which is the gate failing
  open. It *raises* rather than returning `[]` when the file does not parse,
  for the same reason.
- *Bicep's is a regex*, because `pycep-parser` lives in the scanner image and
  not in remediation-agent. It stops at the type's closing quote, so `= if
  (...)`, `= [for x in y: {` and a leading `existing` are all covered without
  being enumerated, and it counts `module` declarations under a synthetic
  type: a module deploys a whole sub-template, so dropping one is more of
  this gate's business than dropping a resource, not less.
- *Addresses join on `/` for both.* An ARM type already contains dots
  (`Microsoft.Storage/storageAccounts`), so a dot would read as part of the
  type rather than as the separator before the name.

**The third guard was not fine, and had not been since 2026-09-20.** The
table above said `scan_errors` was the one guard that ports as-is. Measured:
a Kubernetes manifest that is not valid YAML is invisible to *both* tools.
Trivy reports `Detected config files num=0` and logs nothing at all — its
parse-error line is Terraform-only, so no widening of the stderr regex
reaches it. checkov's `kubernetes` runner emits no report whatsoever, not
even a `parsing_errors` entry, where its `arm` and `bicep` runners both do
(a valid manifest in the same place gives 20 failed checks, so the runner
does run). Zero findings with an empty `scan_errors` is exactly what the
self-check reads as *the fix worked*, so a remediation that broke a
manifest's YAML earned a scanner-verified badge.

So the scanner now parses what it admitted, itself, and reports what it
cannot read — PyYAML read off `/opt/python`, where checkov already ships it,
imported only when the snapshot holds YAML and refusing the scan outright if
it is missing, because a parse check that quietly does not run is the same
fail-open again. A Go-template file is skipped rather than reported: a chart
template is not a file this scanner failed to read, it is one this scanner
does not handle, and §6 step 3 measured the cost of leaving Helm out as zero
noise. Reporting them would put a scan error on every repository carrying a
chart, and two of the external baselines carry one.

ARM and Bicep do not need this — checkov reports `parsing_errors` for both —
but ARM gets it anyway when it is admitted, since the `$schema` sniff has to
parse the file to classify it at all.

**Found in the wild on the first deployed run, 2026-09-23.** The external
corpus scan of `argocd-example-apps` reported one scan error:
`kustomize-guestbook/guestbook-ui-svc.yaml`, a perfectly ordinary Kubernetes
Service whose lines carry trailing tab characters. YAML forbids tabs, so
PyYAML rejects it — and Trivy returns zero findings on it while checkov emits
no report at all, neither of them saying anything. Before this check that file
scanned as clean, and a remediation touching it could have earned a
scanner-verified badge for free. It is the exact failure this was written for,
and it turned up in a real repository rather than a fixture on the first run
that could have found it.

**Built for CloudFormation 2026-09-23**, ahead of the language as always.
The gates landed in their own commit, before the admission that followed the
same day once the scanner image could be built and the measurements §6 step 4
needed were taken. What the build settled:

- *CloudFormation is the first language whose guard reads two syntaxes for
  one `target_type`.* A template is YAML or JSON and all three scanners call
  both `cloudformation`, so unlike every reader before it this one has to
  decide which it is holding. It sniffs the content — a template whose first
  non-space character is `{` is the JSON form. The suffix could not settle it
  anyway, and a structural reader's signature carries no `file_path`.
- *The YAML form cannot use a parser, and for a sharper reason than
  Kubernetes had.* PyYAML is absent from this runtime and its layer, which is
  the reason already on the record — but a CloudFormation template using the
  short-form intrinsics (`!Ref`, `!GetAtt`, `!Sub`) is not loadable by a
  stock PyYAML *at all*: those are unregistered tags and `safe_load` raises
  on them. They are idiomatic in hand-written templates, so a parser-based
  reader would raise on the ordinary case and the gate would be an error
  rather than an answer. The JSON form is stdlib `json`, as ARM's is, and
  raises on unparseable input for ARM's reason exactly. The one shape a line
  reader cannot see into — `Resources:` written in YAML flow style — raises
  too, and for the reason that decides all of these: "no resources found" is
  indistinguishable from "this fix deletes nothing", so a template the reader
  never read must not come back as a clean verdict.
- *Depth is what separates a resource from a property here.* Only the
  top-level `Resources:` mapping counts, and a resource's `Type:` is read at
  the logical id's own first child indent. Matching `Type:` at any depth
  would count an ELBv2 listener's `DefaultActions: - Type: forward`, a
  CodePipeline stage's and an SSM association's as resources — and an
  inflated before-count makes an unrelated fix look like a deletion.
  `Parameters:` is the same trap one section over: `VpcId: {Type:
  AWS::EC2::VPC::Id}` has a resource's exact shape and is not one.
- *SAM needs nothing added, and must not be expanded.* A `Transform:
  AWS::Serverless-2016-10-31` template declares `AWS::Serverless::Function`
  under the same `Resources:` key, so the reader already handles it. What it
  does not do is expand the transform — one SAM function becomes a function,
  a role and often an API in the deployed stack, and counting what
  CloudFormation *would create* rather than what the file *says* would make
  every SAM fix look like a deletion. Bicep's `copy`-loop decision again.
- *And the build found a live bug in the third guard, in the opposite
  direction to the one found on 2026-09-23.* CloudFormation's short-form
  intrinsics are YAML **tags**, not YAML syntax, and a stock PyYAML has no
  constructor for them: `!Sub` raises `ConstructorError`, which is a
  `YAMLError` and so was caught by `_unparseable_admitted_files` as an
  unreadable file. A `.yaml` is downloaded whatever it turns out to be, so
  this has misreported every idiomatic CloudFormation template since `.yaml`
  was admitted on 2026-09-20 — before CloudFormation was a target at all.
  The direction is the safe one, unlike the tab-indented Service: a scan
  error *holds* a fix rather than passing it. But it is a file the scanner
  can read being reported as one it cannot, and it would have blocked
  remediation across the whole language the day step 4 admitted it. The
  loader now knows the intrinsics, enumerated rather than matched as a `!`
  prefix — a prefix rule accepts any tag at all, so a genuinely broken file
  carrying `!Whatever` would parse and the check would under-report, which
  is the failure it exists to prevent. Fixed and tested here rather than
  with the admission, because it is wrong today.
- *Two suppression systems, and the YAML form of the first defeats a set
  that already covers HCL, YAML annotations and JSON.* checkov's
  CloudFormation skip is a `Metadata:` block whose `checkov:` key sits alone
  on its line, so `checkov:skip` matches nothing — the marker is `checkov:`
  with nothing after it — and ARM's quoted `"checkov"` does not reach an
  unquoted YAML key either. `checkov:` subsumes `checkov:skip`, which leaves
  the tuple as a result. `cfn_nag` is the second system and is not a scanner
  this project runs; it is in the set for the reason the KICS entry is, since
  an agent writing one has silenced something for a reader downstream. Both
  its keys are listed because a template that already carries the block gets
  only the inner line added. Measured 2026-09-23 before the language was
  admitted, and by the same test ARM's was: `CKV_AWS_21` moved from
  `failed_checks` to `skipped_checks` on a bucket carrying the block, while
  the other five checks on that file still failed.

**And where only one tool covers the language** (OpenTofu; Bicep until
2026-09-23, see §6.2), the self-check has
one source rather than two. That is weaker but not broken — the comparison is
per `(source, rule_id)`, so it degrades to checkov alone. It should be said
in the UI, not discovered.

## 5. The real cost: corpus and eval

The scanner flag is a day. These are not.

**The corpus is 100% AWS.** All 51 entries in `rule_mappings.json` are AWS
rules; `cis-aws-1.4.json` (16 controls) is the only framework with real
coverage. Nothing maps `CKV_AZURE_*`, `KSV-*`, or `CKV_K8S_*`. mapping-agent
leaves an unmapped finding at status `raw`, so **enabling Kubernetes today
would produce 239 findings on PugetScope alone, every one of them unmapped
and unremediated.** Breadth without corpus is a longer list, not more value.

*Kubernetes corpus built 2026-09-19:* `cis-kubernetes-2.0.json`, section 5
of CIS Kubernetes v2.0.0 (18 controls), and 23 mappings for the rules the
pinned scanners raised on PugetScope's `k8s/` -- 296 of the 489 findings
(Trivy's 239 plus checkov's 250) now have a candidate; the 16 unmapped
rules and why are in `corpus/README.md`. Grounded the same way as the AWS
corpus, by re-running both tools from the deployed image against the
repository. So the paragraph above is no longer true, and the accidental
filter it describes is gone the moment Kubernetes is admitted: the volume
decision in this section is now the blocker for step 3, not a nice-to-have.

Each language needs framework content before it is worth enabling:
Kubernetes → CIS Kubernetes Benchmark; Bicep/ARM → CIS Azure. That is
research and writing, not code, and it is the critical path.

**The eval corpus is 45 AWS Terraform cases.** §8 gates v2 on "eval numbers
are solid", and the number that makes this project credible is 71/73 *with
every gap labelled*. A language with no labelled cases has no recall number,
and shipping it asserts coverage nobody measured. Each language needs its own
cases, and its own honest gaps.

**Volume changes the cost model, and not in the obvious way.** The 239
Kubernetes findings on PugetScope are **19 distinct rules across 14 files** —
each rule hits 11.8 files on average, and the top eight hit all fourteen.
It is one workload's problems, repeated: every Deployment and CronJob is
missing the same `securityContext`. Severity skews low — 136 LOW, 61 MEDIUM,
42 HIGH — and ~18 findings land on each file.

That shape interacts with the existing design in two opposite ways.

**Within a file, the pipeline already collapses it.** Findings on one file
are chained, and `cleared_by` marks every finding a previous fix took to zero
as `superseded` without spending a model call (§8.3). One `securityContext`
block plausibly clears eight of the nineteen rules at once, so a file's 18
findings may cost four or five drafts rather than eighteen. *Unmeasured* —
worth measuring on one file before assuming it, because the estimate below
swings by 4x on it.

**Across files, nothing collapses.** The chain is per file by construction
(§8.2 item 5), so the same `securityContext` fix is drafted independently
fourteen times, at full price, producing fourteen near-identical diffs and
fourteen review decisions. That is the genuinely new problem: Terraform's
findings cluster in a few files, Kubernetes' repeat across many. Estimating
5 drafts a file, 14 files is ~70 model calls and ~$8 a run — tolerable — but
it is *fourteen times the reviewer attention for one decision*, and reviewer
attention is the scarce resource this project is built around.

**The filter that exists today is accidental.** mapping-agent leaves an
unmapped finding at `raw`, and remediation only touches `mapped`, so with no
CIS Kubernetes content all 239 are filtered — by an absence. Grow the corpus
as §5 requires and the filter silently disappears. **So the decision is not
"how do we reduce volume" but "what is the deliberate filter, before the
accidental one goes away".** Candidates, none chosen:

- *A severity floor on remediation.* Scan and map everything — both cheap and
  deterministic — but draft fixes only above a threshold. §8.1 is untouched:
  the findings are still admitted and still shown, they just do not all cost
  a model call. On this data a HIGH-only floor is 42 findings, not 239.
- *Fix once, apply to many.* Draft one fix for a (rule, file-shape) class and
  offer it across the files it fits. This is the right answer for the
  cross-file repetition and the wrong shape for everything built so far: the
  self-check is per file, and `applies_after` chains per file. It would need
  its own spec.
- *A per-PR cap.* Crude, predictable, and it makes the thing it drops
  invisible, which is the failure mode §8.1 exists to prevent. Only with a
  clear "N not drafted" surfaced to the reviewer.

### 5.1 Measured, and decided (2026-09-19)

**The measurement the decision was blocked on.** PugetScope's
`api-deployment.yaml`, hardened one edit unit at a time and rescanned by the
pinned tools after each -- no model in the loop, so this is the ceiling the
supersede can reach, not what a draft will reach:

| edit | findings left | mapped left | cleared |
|---|---|---|---|
| (none) | 36 | 22 | -- |
| `securityContext`, pod and container | 15 | 6 | **21** -- every 5.2.6/5.2.7/5.2.8/5.2.9/5.6.2/5.6.3 finding from both tools |
| `resources` | 7 | 6 | 8, all unmapped |
| image by digest | 4 | 3 | 3 |
| `automountServiceAccountToken: false` | 3 | 2 | 1 |
| liveness probe | 2 | 2 | 1, unmapped |
| NetworkPolicy document | 2 | 2 | 0 (see below) |
| secrets as files | 1 | 1 | 1 |

22 mapped findings, **5 distinct edits**, one of which clears 16. So the
per-file supersede is real -- if the first `securityContext` draft is
complete. The prompt's "configure an added block completely" exception
exists for exactly that and is unmeasured on YAML; the worst case, one field
per draft, is ~16 calls for that family alone. Cross-file: 14 Deployments ×
5-6 = **70-84 drafts for ~6 distinct decisions**, which is the estimate above
confirmed. Two side findings: `CKV2_K8S_6` is a graph check across the whole
scan directory, so the self-check -- which scans one file in isolation --
only sees a NetworkPolicy added to the *same* file; and `KSV-0125` (trusted
registry) has no fix that does not need to know the registry, so it will be
held on an assumption every time.

**Three facts that settled it:**

1. **checkov reports no severity.** All 250 Kubernetes findings carry
   `severity: None` (Prisma Cloud assigns them), which the scanner records as
   `UNKNOWN`. A severity floor is Trivy-only in practice, and checkov is the
   sole source for `CKV_K8S_35/38/43` and `CKV2_K8S_6`. The floor is dead --
   and severity was the wrong axis anyway: the cost is repetition.
2. **Files are remediated in parallel** (`Map`, `remediation_concurrency`
   4). A cross-file "draft once" cannot live in remediation-agent without
   racing; it belongs in mapping-agent (sequential over the PR) or in the
   review layer.
3. The spec's own line: ~$8-11 a run is tolerable; **the scarce resource is
   reviewer attention**, and that is spent in the dashboard, not the
   pipeline.

**Decided: draft everything, collapse the repetition where it is reviewed,
and cap the pipeline per file as a backstop.**

- *The pipeline is unchanged.* Every mapped finding is drafted, every draft
  is self-checked on its own file. §8.1 is untouched: nothing is filtered
  from view.
- *`MAX_DRAFTS_PER_FILE`* (remediation-agent, Terraform
  `max_drafts_per_file`, default 8): the backstop between the measured 5-6
  and the one-field-at-a-time 16. Superseded findings are free and do not
  count. Past the budget a finding is written **`not-drafted`** with the
  reason -- its own status, not `mapped`, so "N not drafted" is a count on
  the PR page rather than an inference -- and the next run queries it back
  up: once the drafted fixes are accepted, most come back superseded at
  baseline 0 without a call, and the rest get a fresh budget. Per file
  because of fact 2. The budget spans a file's continuations, since the
  counters a continuation carries in are that file's. It goes to the most
  severe findings first (since 2026-12-21; by position in the file before,
  which let LOW findings crowd out a MEDIUM one).
- *The dashboard groups drafted fixes by `(target_type, source,
  rule_id)`* -- "By rule" on the PR page -- one card per group, the
  files inside it, and a group approve for the fixes that are
  scanner-verified `fix-proposed` with no unmet prerequisite. It keyed on
  `(target_type, framework, control_id)` until completion phase 2 step 5,
  because the same `securityContext` fix is reached by a Trivy rule and a
  checkov rule. Once a finding carried every candidate control there was
  no first one to key on, and one control such as NIST SC-7 spans public
  IPs, endpoints and databases, so a group could put unrelated changes
  under one approval. Keyed on the rule, one edit can show as two groups,
  but only when both rules were drafted: a fix that passes and clears both
  supersedes the second finding, which then has no card. That leaves files
  where the first draft failed its self-check, and files fixed through
  different scanners' rules. A `needs-human-only` fix is
  listed in the group and never bulk-approved: it is held because it deletes
  something or rests on a claim, and that is a per-fix judgement by
  construction. Each approval is its own audit event, noted as one of the
  group, so the trail explains itself without the page.

*Rejected:* the severity floor (fact 1); a per-PR cap as the primary filter
(the first N drafts are still fourteen copies, so it bounds cost without
reducing decisions). *Deferred, not rejected:* fix-once-apply-many in the
pipeline -- the right shape for the drafting cost, and fact 2 says how:
mapping-agent defers later occurrences of a pattern behind the first, and
approval triggers drafting the rest with the approved diff as template. Its
own spec, if the drafting cost ever matters more than it does now.

## 6. Order, and why

By cost, and each step earns the next:

1. **OpenTofu.** ✅ **Built 2026-09-16.** `.tofu`/`.tofu.json` in
   `SNAPSHOT_SUFFIXES` and `CONTEXT_SUFFIXES`, two eval cases including one
   using OpenTofu-only syntax. The corpus covered it already — same rules.
   No new gates: it is HCL, so the suppression markers and the resource
   regex apply as they are. **One thing the run taught us that the plan did
   not predict: checkov does not open `.tofu`**, so OpenTofu is Trivy-only
   coverage and its self-check has one source. Labelled in both cases.
2. **The multi-type scanner** (§3). ✅ **Built 2026-09-16**, with Terraform
   and OpenTofu as the only enabled types, and the rename and field split
   in the same deploy. Eval held at 97.3% across the refactor (73/75, up
   from 71/73 only because the two OpenTofu cases were added).
3. **Kubernetes.** ✅ **Built 2026-09-20**, every gate first: the CIS
   Kubernetes corpus and the two remediation gates (2026-09-19, §4 and §5),
   the volume decision (§5.1), then 19 eval cases and a clean control, then
   the admission — `.yaml`/`.yml` in `SNAPSHOT_SUFFIXES`, `kubernetes` in
   `--misconfig-scanners` and `--framework`. 50 of 50 labelled pairs fire
   locally against the pinned tools; the deployed number needs a rebuild and
   a `run_eval.py` run.

   **Helm is not in it.** Chart files are already in the snapshot — they are
   `.yaml` — and Trivy renders charts natively, so enabling it is one word.
   The word stays out because of the self-check, not because of the
   rendering: remediation scans *one corrected file in isolation*, and a
   template without its `Chart.yaml` and `values.yaml` renders nothing, so
   the rescan returns no findings and this pipeline reads no findings as
   "the fix worked". That is precisely the fail-open §4 exists to prevent.
   Enabling Helm means teaching the self-check to rescan a chart, not adding
   a scanner name. Measured alongside: with `helm` off, Trivy skips a chart
   template silently rather than reporting a parse error, so the cost of
   leaving it out is zero noise.

   **What admission actually cost, measured 2026-09-20.** A `.yaml` is the
   first suffix that does not say what the file is — manifest, Helm template,
   CloudFormation stack, CI workflow, or none. Nothing pre-classifies it:
   both tools were run over a directory holding all five, and each reported
   only the Kubernetes manifest, skipping the rest silently with no parse
   error and nothing on stderr. So the admission lists are the classifier,
   and a repository full of unrelated YAML costs a download.
4. **CloudFormation.** ✅ **Built 2026-09-23**, gates first as always
   (§4), then the admission. AWS, so much of the corpus carried over exactly
   as predicted: **11 of the 21 rules the eval cases label were already
   mapped**, through the Terraform work, because Trivy and checkov report the
   same `AWS-*` and `CKV_AWS_*` ids on a template as on HCL. Only one
   candidate in the whole table is `target_type`-scoped, and it is
   Kubernetes', so the AWS mappings applied without being touched.

   **Admission was the hard part, and it was a collision rather than a
   parser.** A template is `.yaml`, `.yml`, `.json` or `.template`:

   - `.yaml`/`.yml` were already admitted **for Kubernetes**, so the files
     were downloaded before this change and only classification moved.
     Measured on a directory holding a manifest, both template syntaxes, an
     ARM template, a `tsconfig.json` and a CI workflow: with
     `cloudformation` enabled the manifest reported **the same 18 KSV rules
     as with it off**, both templates reported the same 10 `AWS-*` rules,
     checkov attributed each file to exactly one `check_type`, KICS parsed 3
     and failed 0, and nothing claimed the tsconfig or the workflow. So §6
     step 3's "the admission lists are the classifier" survives a second
     language sharing the suffix. That was a measurement and not a
     deduction; the Kubernetes result said nothing about it.
   - `.json` **was** the blocking conflict. `SUFFIX_TARGET_TYPES` mapped a
     bare `.json` to `arm` unconditionally, sound only while ARM was the
     single content-admitted language — the comment there justified it "by
     construction of the download filter". A second such language ends that,
     so the suffix entry is gone and `_json_template_verdict` decides
     between the two, threaded to `_target_type_for` as `classifications`.
     Worse than it first looked: `_normalize_kics` passes no `reported` at
     all, so the stale mapping would have mislabelled **every** KICS finding
     on a CloudFormation template, not merely the secrets path.
   - `.template` is checkov's own extension and is sniffed rather than
     trusted, so a file merely named like one is not admitted.

   **The two sniffs are exclusive, measured rather than argued.** Over the
   whole `azure-quickstart-templates` tree — 4849 `.json`, a strictly larger
   set than the 519 of `quickstarts/microsoft.storage` that grounded the ARM
   work — 1887 sniff as ARM, **0 as CloudFormation, 0 as both**. The
   exclusivity is structural: ARM declares a `$schema`, CloudFormation an
   `AWSTemplateFormatVersion` or resource types in `AWS::`/`Alexa::`/
   `Custom::`, and neither vocabulary appears in the other.

   **One thing the plan got wrong, caught by its own test.**
   `AWSTemplateFormatVersion` is *optional* — `cdk synth` omits it — so
   `_is_cfn_document` has a parsed fallback over the `Resources` mapping.
   The first implementation gated that fallback behind the cheap marker
   regex, which made it unreachable for exactly the templates it existed
   for. `CFN_RESOURCE_TYPE_RE` is the second cheap gate that fixes it, and
   the property that mattered is preserved: `json.loads` is still never
   called on a 4MB lockfile.

   **Three-source, so no badge.** All three scanners read CloudFormation, so
   unlike OpenTofu and pre-2026-09-23 Bicep it needs no single-source
   caveat and `dashboard/src/review/coverage.ts` is untouched.

   Seven eval cases, all labelled against the pinned tools: five positive,
   a clean control, and `cfn-json-syntax` — the syntax-equivalence control,
   which is the first case in the corpus whose point is the file format
   rather than the vulnerability. Two per-tool gaps are labelled rather than
   papered over: checkov raises **no** S3 encryption check on a template
   where both other tools do, and Trivy reports nothing at all on a
   full-admin IAM policy — the latter *not* a CloudFormation gap, since
   `AWS-0057` is deprecated and off by default and the Terraform case is
   checkov-only for the same reason.

   **What the clean control had to do to be clean is worth knowing.** Two
   KICS queries fire on essentially any template: `0104165b` wants an
   ingress CIDR of fewer than 256 hosts, so a `/24` is one host too many;
   and `8d29754a` fires on any template that does not declare an
   `AWS::AccessAnalyzer::Analyzer` — an account-level control expressed as a
   per-template check. Both are satisfiable, unlike the four Trivy ARM rules
   in `docs/trivy-azure-arm-adapter-gap.md`, so they are satisfied rather
   than dropped from the corpus. They will fire on real user templates.

5. **Bicep/ARM.** ✅ **Built 2026-09-22**, gates first as always: the ARM
   and Bicep structural guards and the ARM suppression marker, the CIS Azure
   3.0 corpus, the volume measurement and the single-source badge, 14 eval
   cases, then the admission -- `.bicep` in `SNAPSHOT_SUFFIXES`, `azure-arm`
   in `--misconfig-scanners`, `arm,bicep` in `--framework`. 26 of 26 labelled
   pairs fire locally against the pinned tools.

   **Three things the run taught us that the plan did not predict.**

   *ARM is the first language admitted by content rather than by name.* A
   `.json` is a deployment template, a lockfile, a tsconfig or none of them,
   and unlike `.yaml` the non-matches vastly outnumber the matches, so the
   Kubernetes precedent -- let the admission lists classify -- does not carry
   over: checkov's secrets runner is given `--enable-secret-scan-all-files`
   and reads the directory, so an unwanted `.json` has to be *removed*, not
   merely unlisted. Admission is a top-level `$schema` naming a
   `deploymentTemplate`. The measurement that settles the alternative: on
   `azure-quickstart-templates` the tree holds 519 `.json` files of which 175
   are templates, and 159 of the remainder are `azuredeploy.parameters.json`
   -- files a filename convention admits and this does not.

   *Trivy's `azure-arm` adapter is weaker than its scanner list suggests.*
   Four of its rules -- `AZU-0056`, `AZU-0057`, `AZU-0058`, `AZU-0013` --
   cannot be cleared by configuring what they name. Trivy's own pass/fail
   census over the 175 templates gives `AZU-0057` 0 PASS / 25 FAIL,
   `AZU-0058` 0 PASS / 25 FAIL and `AZU-0013` 0 PASS / 13 FAIL. Dumping the
   adapted state a check receives says why: `accountreplicationtype` is
   empty on a template declaring `Standard_GRS`, because the adapter reads
   `properties` and not its sibling `sku`. The same intent in Terraform
   clears all four, so it is the adapter and not the checks. Three were unmapped in the corpus as a result: a finding no
   edit can clear would be drafted, failed and redrafted forever.

   *The CIS edition is part of the citation here*, unlike CIS Kubernetes
   section 5. v4.0 renumbers every storage control and drops SQL auditing
   entirely, so v3.0 is vendored deliberately rather than by default. See
   `corpus/README.md`.
6. **Pulumi/CDK.** §7. CDK is out of scope, decided 2026-09-23 (§7.1);
   both reopened 2026-10-03 behind a sandbox that does not exist yet (§7.2).

### 6.2 Trivy gives up ARM to KICS, 2026-09-23

Step 5 shipped with Trivy and checkov on ARM and checkov alone on Bicep. A
day later four of Trivy's own Azure rules turned out to be unsatisfiable on
an ARM template -- its adapter reads `properties` and not its sibling `sku`,
nor the child resources -- and they were a third of its ARM output
(`docs/trivy-azure-arm-adapter-gap.md`). Dropping them was a filter over a
tool that was the wrong tool for the input.

So a third scanner, scoped to the two languages that need it. Measured on the
same 175 ARM templates and 107 Bicep files:

| | Trivy `azure-arm` | checkov | KICS |
|---|---|---|---|
| findings | 264, of which 87 unusable | 1006 | 329 |
| hardened template | 3 false positives | clean | clean |
| NSG open to the internet | silent | catches | catches |
| Bicep | none | yes | **yes, natively** |
| severity | yes | **none** | yes, all five levels |
| names the files it could not parse | no | yes | **no** |

Three consequences, and the first two are the reason this was worth doing
rather than living with the filter.

**Bicep is no longer single-source.** KICS parses it natively, so §4's caveat
and the badge built for it in `dashboard/src/review/coverage.ts` apply to
OpenTofu alone now. The §9 decision that enabled Bicep on a weaker check
stands, but the weakness it accepted is gone.

**§5.1's fact 1 is narrower than it looked.** "A severity floor is Trivy-only
in practice, because checkov reports no severity" was true of the two tools
we had. KICS reports a severity on every finding -- 1 CRITICAL, 106 HIGH, 165
MEDIUM, 55 LOW, 2 INFO on the corpus -- so on ARM and Bicep a floor is
available. The decision not to have one was made on other grounds (the cost
is repetition, not severity) and does not change; the stated reason for it
does.

**Trivy keeps its Azure rules, because it keeps Terraform.** `AZU-0056`,
`AZU-0057` and `AZU-0013` were unmapped on 2026-09-22 for being unsatisfiable
on ARM. Trivy no longer sees ARM, and on Terraform's azurerm resources those
rules are correct -- measured -- so their mappings are restored. The
scanner-side filter is deleted rather than kept: with `azure-arm` off the
list there is nothing left for it to filter, and a filter that no longer
fires is one nobody will remember to remove.

*What KICS does not do:* it will not name a file it could not parse. It
reports `files_failed_to_scan: 0` while silently dropping one, and the only
signal is the gap between `files_scanned` and `files_parsed` -- a count
without names, which cannot join `scan_errors`. That is the fail-open shape
§4 exists to prevent, so KICS is deliberately not the sole source for either
language: the scanner's own `_arm_verdict` and checkov's `parsing_errors`
both name the file, and between them ARM and Bicep are covered.

### 6.1 Azure volume, measured 2026-09-22

§5 asks what a new language does to remediation volume before it is enabled.
Measured on `Azure/azure-quickstart-templates` (175 ARM templates, 107 Bicep
files): **1270 findings, 98 distinct rules, 219 files with at least one
finding.** Findings per file: mean 5.8, median 5, max 26. Files per rule:
mean 11.3, **median 3**, max 57.

The mean is Kubernetes' number (11.8) and the median is not, which is the
whole story. Kubernetes' repetition came from one workload copied per
service, so the typical rule really did hit twelve near-identical
Deployments. Here the mean is dragged up by a handful of VM rules across 175
*unrelated sample projects* that happen to share a tree; the typical rule
hits three files. A repository of independent quickstarts is not the shape of
a pull request, and reading this as the Kubernetes problem would be reading
an artefact of the corpus target.

So: **nothing new is needed.** `MAX_DRAFTS_PER_FILE` (default 8) is already
the backstop, the per-file chain and the `cleared_by`/`resolved_by` supersede
already collapse the within-file case, and the dashboard's grouped view
forms `arm` and `bicep` groups with no change, since it keys on
`target_type` and those values simply appear (with the control then, the
rule since completion phase 2 step 5). If a
real Azure pull request ever shows files-per-rule above ~5, reopen §5 then,
with that measurement rather than this one.

One finding that does carry over unchanged: **checkov reports no severity on
Azure either.** All 1006 of its findings here are `severity: None`, as all
250 Kubernetes ones were. §5.1's fact 1 -- that a severity floor would be
Trivy-only in practice -- now holds across three target types, which is
enough to stop treating it as a per-language question.

## 7. Pulumi, honestly

Neither scanner has a Pulumi runner, and that is not an oversight. A Pulumi
program is TypeScript, Python, Go or C#; there is no declarative file to
parse, because the resource graph does not exist until the program runs.

The only way to a graph is `pulumi preview --json`, which **executes the
user's program** — with their language runtime, their package tree (which it
may install), and frequently their cloud credentials, since providers read
live state.

That is a different project, for a reason that has nothing to do with
difficulty:

- Today the scanner **reads** files. It never executes input. Running
  `pulumi preview` is arbitrary code execution on untrusted input, inside a
  security tool, and dependency installation is itself a supply-chain
  surface.
- It is where Lambda stops being the right compute — not for duration
  (§4.3's Fargate discussion) but for isolation and egress control.
- §8.1's admission rule survives it, but only if the rules that match the
  preview output are deterministic, and none exist.

**The path that does not require executing anything: ingest the plan the
user already produces.** Trivy supports `terraformplan-json` for exactly this
shape. The analogue is asking the user to run `pulumi preview --json` in
their own CI and upload the artifact; code execution stays on their side of
the boundary, where it already happens and is already trusted.

What would then be missing is rules: nothing matches Pulumi's plan schema. It
would need an adapter mapping Pulumi resource types onto the cloud schema
Trivy's checks already consume (`input.aws.s3.buckets` and friends) — which,
if it worked, would light up the entire existing rule set at once. That is
the interesting version of this problem and it is a research project, not a
sprint. **Recommendation: do not commit to Pulumi support. Spec the
plan-artifact ingestion path, and prototype the adapter against one provider
to find out whether the schema mapping holds.**

*Answered 2026-10-03* (§7.2): it holds, for nine AWS resource types, through
the Terraform provider `pulumi-aws` is generated from. What remains in the
way is the program's execution, not the rules.

### 7.1 CDK is not Pulumi, and CloudFormation is why — out of scope, 2026-09-23

§2's table files CDK next to Pulumi — "out of scope with Pulumi" — and §1
sorts both into "no parser exists, because there is no file to parse". That
is right about the *source* and wrong about CDK as a whole, and step 4 is
what exposes the difference. Worth stating plainly, because "is CDK an IaC
language?" is a reasonable question with a two-part answer.

**Is it IaC? Yes. Is it a language this scanner adds? No — and not for
Pulumi's reason.** The taxonomy that matters here is §1's, which sorts by how
the *tool* sees the input, not by what the ecosystem calls itself. By that
sort CDK is a program: a TypeScript, Python, Java, Go or C# codebase whose
resource graph does not exist until it runs. checkov's `cdk` runner does not
change this — it is SAST over the source text, not a resource graph, so it
cannot answer "is this bucket encrypted" the way a check on a template can.

**But CDK has something Pulumi does not: a declarative artifact that is
already a first-class target here.** `cdk synth` writes
`cdk.out/<StackName>.template.json` — a CloudFormation template. Once step 4
lands, that file is not a new language at all. It is the language the scanner
just learned, and the JSON syntax of it specifically. Detection on a CDK
project is a solved problem the day CloudFormation is admitted, with no new
parser, no new rules and no new corpus.

Synthesis is still executing the user's program, so §7's trust boundary
applies unchanged — and the answer is the same one: **ingest the artifact the
user already produces.** `cdk synth` is milder than `pulumi preview`, which
is worth saying precisely rather than treating the two as equivalent: it
needs no cloud credentials and reaches no provider state in the ordinary
case, because it renders a template rather than diffing against reality. It
is not free of that, though — a stack using context lookups (`Vpc.fromLookup`
and friends) *does* call AWS during synth, and that is exactly the case a
user cannot run credential-free either. Either way the execution stays in
their CI, where it already happens and is already trusted. `cdk.out/` is
commonly gitignored, so this is an upload the user opts into rather than a
directory the scanner finds.

**What does not come for free is the half this project exists for.** A
synthesized template is a build artifact, and a fix written into it is
overwritten by the next `cdk synth`. The source of truth is the TypeScript
that produced it, and nothing in the pipeline maps a template resource back
to the constructor call that emitted it — CDK's logical ids are
path-derived and hashed, which is a thread to pull but not one the scanner
has hold of today. So CDK would be the first target where **detection and
remediation come apart**: the scanner could find and map a finding with full
confidence, and the remediation agent could not draft against it without
either editing a generated file or reasoning about source it never sees.

That is not a reason to refuse the detection half; it is a reason not to let
the UI imply the other half exists. The single-source badge (§4, §6.2) is the
precedent — a language whose guarantee is weaker than Terraform's says so in
the UI rather than leaving it to be discovered.

**Recommendation, and it differs from Pulumi's.** Do not add CDK as a
`target_type`. After step 4, support it as *CloudFormation from a synth
artifact*: document the `cdk synth` + upload path, and have the scanner
recognise a `cdk.out/` template so a finding on one can be badged
detection-only and held out of remediation rather than drafted against a file
that regenerates. That is a small, honest feature sitting on top of work step
4 does anyway — where Pulumi still needs an adapter nobody has written.

**Decided 2026-09-23: CDK is out of scope, and excluded explicitly rather
than by omission.** The recommendation above was sound and is not what was
chosen. CascadeSec scans the files people write and proposes fixes to them;
the detection half of CDK support is CloudFormation support, already built,
and the half CDK would add is the remediation this project cannot honestly
give it. A detection-only mode would be a second product shape for one
input.

*Reopened 2026-10-03* (§7.2). The remediation this decision says the
project cannot give CDK can be given once the program runs on this side of
the boundary, and a probe showed every finding leads back to the source line
that caused it. Still out of scope until the sandbox exists.

A probe settled the facts the decision rests on. A small CDK app — a bucket
on defaults, SSH open to `0.0.0.0/0`, a `*:*` policy — synthesized in a
throwaway `node:22-slim` container with no AWS credentials, because the stack
named no account. Its template carried no `AWSTemplateFormatVersion` and was
admitted by `_is_cfn_document`'s fallback alone; `manifest.json`, `tree.json`
and the assets manifest were all rejected; and all three scanners raised the
injected defects (Trivy `AWS-0107`/`0132`, checkov `CKV_AWS_24` and
`109`–`111`, KICS on all three). Every resource carried an `aws:cdk:path`
naming its construct, behind a hashed logical id. So the path would have
been cheap to build. It was declined on scope, not on cost.

**Why leaving it out needed a change.** "Out of scope" did not happen by
default. `scripts/scan.py` walks the filesystem, which ignores `.gitignore`,
and did not skip `cdk.out` — so a repository synthesized locally had its
templates uploaded, admitted as CloudFormation, and remediated as if someone
had written them, plus whatever `.yaml` or `.json` sat in the `asset.*`
folders of bundled Lambda code. `cdk.out` is now in `SKIP_DIRS` in both
uploaders, and `corpus/test_corpus.py` asserts both copies agree and both
carry it. A CDK user who wants detection can still synth and scan the
template as CloudFormation by hand; CascadeSec will treat it as a hand-written
template, which is the caveat that comes with doing so.

Not done, and the first thing to revisit if templates start arriving by
another route: remediation-agent could refuse any template whose resources
carry `aws:cdk:path`, which would hold a generated file out of remediation
however it got in. `SKIP_DIRS` covers `scan.py` only.

### 7.2 Reopened 2026-10-03: what running the program buys, measured

§7 and §7.1 both end at the same boundary: run nothing, ingest what the
user's own CI produces. That is the right answer for detection and the wrong
one for the half this project exists for. A fix to a CDK or Pulumi project is
a change to TypeScript, and the only way to verify one is to run the program
again and rescan what it emits -- which the user's CI cannot do inside a
remediation loop. §7.1 declined CDK because remediation could not be given
honestly; with execution on this side of the boundary it can, and the
self-check keeps its meaning: edit the source, synthesize, rescan.

That turns "should we" into three questions that could be measured before
any infrastructure exists, and one that cannot. The three were probed in
throwaway `node:22-slim` containers with no AWS variables in the environment,
and the scans ran on the deployed scanner image (`84e3955`: Trivy 0.74.0,
checkov 3.3.16).

**(a) Does a CDK finding lead back to a source line?** Yes, for every
resource, and without opting in. `aws-cdk-lib` 2.272.0 under CLI 2.1144.0
synthesized credential-free (it logs the failed credential lookup and goes
on), and the metadata now lives in `<Stack>.metadata.json` rather than
`manifest.json`. Its `aws:cdk:creationStack` entries name the constructor
call for every construct a user wrote -- `lib/storage.ts:6`,
`lib/network.ts:8`, `lib/stack.ts:12` -- keyed by the same construct path as
the hashed logical id in the template, so a finding on `NetSsh9740AB70`
resolves to the line that made the security group. Resources a library
construct creates for itself (a `Vpc`'s subnets) carry no stack of their own
and resolve by walking up the path to the nearest ancestor that does.
`CDK_DEBUG=true` adds `aws:cdk:propertyAssignment`, which went one better:
`SecurityGroupIngress` was traced to `lib/network.ts:9`, the
`addIngressRule` call, which is the line a fix should edit rather than the
one that created the group. One practical catch: the CLI rejects `aws:`
context keys on the command line, so turning bundling off
(`aws:cdk:bundling-stacks`) has to go in `cdk.json`.

**(b) Can a Pulumi program be run without the engine, state or
credentials?** Yes. Under the SDK's unit-test mocks (`setMocks`, inside
`runInPulumiStack` so a root stack exists), with no Pulumi CLI installed,
`@pulumi/pulumi` 3.267.0 ran a TypeScript program and recorded every
resource with its inputs. Stack config came from `PULUMI_CONFIG`, and a
`getVpc` lookup went to the mock's `call` instead of AWS, with its fake id
flowing into the dependent resource. A stack transformation took a stack
trace at construction and named the right line for each resource
(`infra/storage.ts:5`, `infra/network.ts:6`, `index.ts:12`). Two caveats.
That transformation is the older, synchronous API, and the newer resource
transforms run asynchronously, where the user's frames are gone. And the
mocks record inputs only, not the provider's defaults -- which turned out to
be what a plan carries too (c).

**(c) Do the existing rules fire on Pulumi's resources?** This was §7's
"research project", and it reduced to an adapter of about a hundred lines.
`pulumi-aws` is generated from the Terraform provider, and its
`bridge-metadata.json` (v7.48.0) maps every Pulumi token to its Terraform
type and marks which nested fields are blocks and which of those Pulumi
flattens to a single object. With that, the mocked resources become a
synthetic `terraformplan-json`, and Trivy and checkov scan it with their
Terraform rules unchanged. The test is a twin: each program written again as
hand-written Terraform, both scanned, findings compared as
`(rule, resource address)` pairs.

| Twin | Trivy | checkov |
|---|---|---|
| Vulnerable (9 resources) | 33 = 33 | 51 = 51 |
| Hardened (7 resources) | 8 = 8 | 10 = 10 |

No finding on one side only, in any cell. Covered: one-item blocks
(`metadata_options`, `root_block_device`), a list Pulumi pluralizes (`rules`
↔ `rule`), and cross-resource links (S3 encryption and versioning
configurations and a trail pointing at a bucket).

**The vulnerable twin alone proves nothing, and that is the useful finding
here.** It matched exactly with the adapter deliberately broken -- no
block wrapping, no singular fallback -- because every rule it exercises
fires on *absence*: a mangled `metadata_options` reads as IMDSv1, a dropped
encryption rule as unencrypted. Only the hardened twin discriminates, because
a block has to be read correctly for its finding to clear. That is exactly
the property the remediation self-check depends on, so the hardened twin is
the test, and any Pulumi corpus case needs one. It found three requirements,
each of which fails the self-check of a correct fix if missed:

1. **One-item blocks are wrapped in a list**, as a plan holds them. Without
   it Trivy cannot see a hardened IMDS, root volume or versioning block.
2. **Cross-resource links become `references`** in the plan's
   `configuration`. Under mocks `bucket: logs.bucket` arrives resolved to a
   string, and a constant does not tie an S3 configuration to its bucket in
   either tool.
3. **Blocks in `configuration` are nested expressions**, not one
   `constant_value`. Trivy reads a constant list of objects as an attribute
   and loses the block. Found by diffing against a real
   `terraform show -json` of the hardened twin (Terraform 1.9.8, fake
   credentials, nothing to look up), which was clean -- so the residual
   finding was the adapter's, not Trivy's.

**Not measured, and each is a question before it is a feature:**

- The probe found references by matching values. Production should take them
  from Pulumi's own `Output` dependency tracking, which is exact; untested.
- KICS and the `IACP-*` checks did not run on the plan. KICS is scoped to ARM
  and Bicep (§6.2), so only the latter matters.
- **`azure-native` is out of reach of this approach.** It is not generated
  from Terraform, so there is no mapping. `aws`, `gcp` and the classic
  `azure` provider are bridged.
- Python programs (both tools), Pulumi component resources (`awsx`), and
  more than nine AWS resource types.
- The legacy-transformation dependency in (b).

**The question that cannot be probed is the sandbox.** Running a user's
program, and the package tree it installs, is the execution §7 refused, and
it is the same sandbox `docs/dependency-safety-spec.md` §5 needs for its test
gate. That spec asks for it to be specified once, on its own; it will be
`docs/sandbox-spec.md`. The direction it starts from: one-shot Fargate tasks
with **no task role**, so no credentials exist inside the container at all
(CodeBuild hands its service role to the build, and Lambda its execution
role, both readable by the code being run); an install phase with
`--ignore-scripts` whose only egress is CodeArtifact through a VPC endpoint;
and a run phase with no egress beyond an S3 gateway endpoint whose policy
admits one bucket. It also needs `github-gateway` to keep the whole project
from the tarball for these targets, not just what the scanner opens.

**Status.** §7.1's decision describes what is deployed and stays true until
something ships; it is reopened, not reversed. The probes remove the reasons
CDK and Pulumi were set aside -- remediation that could not be verified, and
rules that did not exist -- and leave the one §7 named first: executing
untrusted input inside a security tool. Nothing here is built until the
sandbox spec is.

**Since shipped.** The sandbox was built, and CDK detection and remediation
have been deployed through it since 2026-10-11, so §7.1 no longer describes
what is deployed. Pulumi followed on 2026-10-13 as detection only, run by
hand (sandbox-spec §9 step 4).

## 8. What this does not change

- **§8.1's admission rule.** A deterministic scanner rule still originates
  every finding. More languages means more rules, not a softer bar.
- **The self-check decides `self_check_passed`**, computed from a rescan, per
  language. §4 is about keeping that true, not relaxing it.
- **context-agent** is language-agnostic already: it greps and reads text,
  and `CONTEXT_SUFFIXES` is a list. It gets better with a wider snapshot, not
  different.
- **The pipeline** — one execution per PR, `Map` over files — is unchanged.
  A file is a file.

## 9. Open decisions

- [x] Rename `terraform-scanner` → `iac-scanner` (§3). Decided 2026-09-16;
      done with the multi-type refactor so the destroy-and-create happens
      once.
- [x] The deliberate filter on remediation volume (§5). Measured and
      decided 2026-09-19 (§5.1): draft everything, group by control at
      review (by rule since completion phase 2 step 5),
      `MAX_DRAFTS_PER_FILE` as the backstop. The severity floor it
      was leaning toward is dead -- checkov reports no severity.
- [x] `iac_type` splits into `target_type` and `finding_class` (§3.1).
      Decided 2026-09-16, done with the function rename. Both are per
      finding, from the tool's reported `Type`/`Class`, which both tools
      emit on every Result.
- [x] Whether Helm is scanned as charts (Trivy renders them) or only as
      rendered output the user supplies. **Decided 2026-09-20: neither, for
      now.** The question turned out not to be about rendering safety at all
      — the blocker is that the self-check rescans a single file, where a
      chart template renders to nothing and an empty rescan reads as a
      verified fix. Reopen it with a design for a chart-aware self-check
      (rescan the chart directory, not the file), which is also what
      `applies_after` would need to chain across a chart. See §6 step 3.
- [x] Whether a language with single-tool coverage (Bicep) is enabled at all,
      given the weaker self-check, or held until Trivy adds a Bicep scanner.
      **Decided 2026-09-22: enabled, and said in the UI.** The question
      answered itself the moment §6 step 1 shipped -- OpenTofu is Trivy-only
      because checkov will not open a `.tofu`, so a single-source self-check
      has been in production since 2026-09-16 and nobody proposed holding
      that. Bicep is the same situation with the tools reversed, and it is
      where most new Azure IaC is written, so holding it would forgo the bulk
      of the coverage this step exists for. What was actually wrong was not
      the weaker check but that it was invisible: OpenTofu's caveat lived
      only in `corpus/eval/README.md`, which no reviewer reads. Both now
      carry a "<tool> only" badge beside the verdict -- on the finding, in
      the findings table, and on the fix group, which is where a bulk
      approval is decided (`dashboard/src/review/coverage.ts`). The badge
      adds to the verdict and never softens it.
      **Moot for Bicep since 2026-09-23** (§6.2): KICS parses `.bicep`,
      so it has two sources and the badge is OpenTofu's alone. The
      decision was still the right one -- it shipped the language a week
      earlier than waiting for a second tool would have.
- [x] Which CIS benchmark editions to vendor, and their licensing. Decided
      2026-09-19 for Kubernetes: v2.0.0, the current edition (Kubernetes
      1.34-1.35), section 5 only. Ids and titles are verified against
      kube-bench's public config rather than the benchmark PDF, and the
      control text is our own summary, as it is for CIS AWS. Section 5's
      numbering has been stable since v1.10, so the choice of edition
      within 1.10-2.0 does not change a citation; v1.9 and earlier differ.
      Azure is still open.
- [x] Whether CDK and Pulumi are built (§7.2). **Answered by building:**
      CDK detection and remediation deployed 2026-10-11 (sandbox-spec §9
      steps 2-3), Pulumi detection only on 2026-10-13 (step 4), and Pulumi
      remediation past 1.0 (`docs/completion.md` §4). Reopened 2026-10-03 on
      three probes: CDK findings map to source lines, Pulumi runs under
      mocks with no engine or credentials, and Pulumi's resources get the
      Terraform rules with findings identical to a hand-written twin. Gated
      on `docs/sandbox-spec.md`, shared with the dependency-safety test
      gate. If built, CDK first: its output is already a target type, and
      what it needs is the source mapping and a re-synth self-check.
      **CDK detection built 2026-10-10** (sandbox-spec §9 step 2). A
      synthesized template's findings are `target_type: cdk`, mapped to
      the line that made each resource, and held out of remediation until
      the re-synth self-check (step 3) exists. That hold is the
      "remediation-agent could refuse a generated template" that §7.1 left
      undone, keyed on where the template came from rather than on
      `aws:cdk:path`. A template a user commits is still skipped by
      `SKIP_DIRS`, and one that arrives some other way is still read as
      hand-written CloudFormation.
