# Detection-recall eval for `iac-scanner`

Spec §7.1, §8.2 item 1. Labelled cases with known injected
vulnerabilities -- Terraform, OpenTofu and (since 2026-09-20) Kubernetes --
one command that scans them against the **deployed** scanner and reports what
fraction of the expected findings fired.

```
python run_eval.py                          # bucket from `terraform output`
python run_eval.py --report results.json    # keep the full per-case result
python run_eval.py --keep                   # leave the S3 prefix for inspection
```

Needs `boto3`, AWS credentials for the dev account, and the `terraform` CLI on
`PATH` (only to read the bucket name; pass `--bucket` to skip it).

## Result

**98.9% — 178 of 180 expected findings, across 84 positive cases and 6 clean
controls.** Run last on 2026-11-01 against the **deployed** scanner (image
`b22fc47`, `sha256:a60b6aaa`), with the same recall by source, the same two
misses, nothing on the clean controls and 517 findings, as the run of
2026-09-23 had (image `3b74055`): checkov 3.3.16, Trivy 0.74.0 and KICS
2.1.20 plus the project's own check `IACP-0001`, as packaged in the
`iac-scanner` image.

By source: **Trivy 63/63, KICS 22/22, checkov 93/95.** All six clean
controls raised nothing. Both misses are the long-standing labelled tool
gaps below (`CKV_AWS_60` on a bare `"*"` principal, `CKV_SECRET_6` on a
password containing `!`), so this is the ceiling for these tools on these
cases. The CloudFormation cases fold in here: all 23 of their labelled
pairs fired on the deployed scanner, matching the local labelling exactly.
The run before this one was 98.7% (155/157), the same day, before them.

**And every one of the 517 findings the run produced carries the target_type
its file declares** -- checked since 2026-09-23, because recall alone did not.
It compares `(source, rule_id)`, so a finding filed under the wrong language
counted as a hit. The first deployed CloudFormation run scored every
labelled pair while all ten KICS findings on a YAML template came back
`unknown`, which remediation-agent refuses outright: detected, and
unremediable. `run_eval.py` now checks each finding's `target_type` against
the language its file's name declares (`CASE_FILE_TARGET_TYPES`), and its
first run found three more, all on YAML -- checkov's `CKV_SECRET_6` on a
Kubernetes manifest and on a CloudFormation template, live on manifests
since `.yaml` was admitted on 2026-09-20, and a KICS secrets query filed
under its platform name `Common`. The scanner now classifies a `.yaml` by
its content, as it already did a `.json`. The 2026-09-23 run is the one
after that fix was deployed (image `3b74055`).

This is now one number over the whole corpus rather than the AWS-and-OpenTofu
subset. The previous headline was 97.3% (73/75) on 2026-09-16, before the
Kubernetes cases (2026-09-20) and the Azure ones (2026-09-22); each reported
its own locally measured figure in its section until this run folded them in.
Both misses are labelled tool gaps (`CKV_AWS_60` on a bare `"*"` principal;
`CKV_SECRET_6` on a password with a `!` in it), so this is the ceiling for
these tools on these cases.

| category | recall |
|---|---|
| network-exposure | 22/22 |
| missing-encryption | 24/24 |
| logging-monitoring | 10/10 |
| unpinned-modules | 2/2 |
| iam-over-permissioning | 8/9 |
| hardcoded-secrets | 7/8 |
| **by source** | checkov 43/45 · trivy 30/30 |

Both clean controls raised nothing.

Previous: 97.0% (65/67) on 2026-09-10 with tfsec v1.28.14, before the
`.tfvars`/secrets surface (§8.2 item 4) and the Trivy swap (item 6).

## The Kubernetes cases (added 2026-09-20)

21 positive cases and one clean control, covering the CIS Kubernetes 5.1 and
5.2 families, seccomp, image provenance, secrets-as-env and the service
account token. **51 of 51 labelled pairs fire, and the clean control raises
nothing** -- measured locally against the same pinned Trivy 0.74.0 and
checkov 3.3.16 the scanner image carries, because the deployed scanner had
not yet been rebuilt when they were written. *Re-run `run_eval.py` after the
next deploy and replace this paragraph with the deployed number*, the way
every other number in this file was produced.

| | |
|---|---|
| labelled pairs | 52, all firing |
| by source | checkov 25/25 · trivy 27/27 |
| labelled pairs with a candidate control | **41/43 (95%)** |
| all distinct rules these cases raise | **46/53 (87%)** mapped |

The labelled-pair coverage is far above Terraform's 72% for one reason worth
naming: these cases were written *after* the CIS Kubernetes corpus, against
the controls it holds, where the Terraform cases predate their corpus by
months. The second number is the honest one for a real repository, and the
gap between them is smaller here for the same reason.

**Every case isolates its own rule.** The base manifest is hardened in every
other respect -- pod and container `securityContext`, dropped capabilities,
`RuntimeDefault` seccomp, read-only root, non-root high UID and GID, resource
requests and limits, both probes, no service account token, a digest-pinned
image, and a NetworkPolicy -- so a case's label is the one thing it breaks.
That took four measured iterations to reach; the first pass had five rules
firing on all twenty cases and a clean control that raised five findings.

Three things the iterations taught, all of them recorded in the case notes:

- **`KSV-0125` (trusted registries) trusts only a bare image name.**
  `docker.io/...`, `registry.k8s.io/...` and `ghcr.io/...` all fire it. On a
  real repository it therefore fires on essentially every image, which is
  why `k8s-untrusted-registry` owns it and every other case uses a bare name.
- **Either seccomp profile satisfies both tools.** The pod-level and the
  container-level `seccompProfile` are interchangeable for detection, so
  `k8s-no-seccomp-profile` has to drop both -- and a fix may legitimately add
  either.
- **Trivy splits "runs as root" in two.** `KSV-0105` is an explicit
  `runAsUser: 0`; `KSV-0012` is the *absent* securityContext. The two cases
  are labelled accordingly.

`k8s-no-security-context` is the exception to the one-rule-per-case rule, on
purpose: it is the PugetScope shape, one missing block raising eleven
labelled pairs across both tools, and it is what keeps the per-file collapse
in multi-iac-spec §5.1 measurable.

### The third miss, and the check that closed it

Added 2026-09-20 after the cases above, from a question about what
`k8s-secret-in-env` actually proves. **A hardcoded password in a container's
`env:` was detected by neither tool, and the direction was backwards: the
*correct* form raised a finding and the dangerous one did not.**

| manifest | fires |
|---|---|
| `valueFrom.secretKeyRef` (correct, but env) | `CKV_K8S_35` |
| `value: "<literal password>"` (dangerous) | **nothing** |
| the same literal under `password:` in a Secret's `stringData` | `CKV_SECRET_6` |

Isolated by a pair of cases, `k8s-literal-secret-in-env` and
`k8s-literal-secret-in-secret-object`, which differ only in where the value
sits. The cause is structural: checkov's `EntropyKeywordCombinator` needs a
keyword next to a high-entropy value, and Kubernetes' env list puts the
keyword under `name:` and the secret under `value:` -- two separate YAML
keys, never paired. The value is base64-charset only in both, so this does
not confound with the punctuation gap `rds-literal-password` isolates, and
the sibling firing is what makes the empty label evidence rather than an
absence.

It is *not* that env values go unscanned: an `AKIA...` key in the same
position fires `CKV_SECRET_2`, because `AWSKeyDetector` matches a shape and
needs no keyword. The blind spot is confined to credentials that are only
recognisable from the name beside them.

It was the third labelled miss in the eval and the first that was not a
Terraform one. **`IACP-0002` closes it** (`lambda/iac-scanner/checks/`), the
way `IACP-0001` closed the port-range gap, so `k8s-literal-secret-in-env` is
now a labelled hit rather than a labelled miss.

The check pairs the keyword with the value structurally rather than by
entropy: an `env` entry whose name contains a credential keyword and whose
value is a literal. **Entropy is deliberately not scored** -- a weak password
is still a hardcoded credential, and `changeme` in a manifest is a finding,
not a false positive. It walks Pod, Deployment, ReplicaSet, StatefulSet,
DaemonSet, ReplicationController, Job and CronJob, and `initContainers` as
well as `containers`, since a schema-migration init container is a normal
place for a password to sit.

What it excludes is only what is not a credential by construction: an empty
value, a `$(VAR)` reference to another variable (Kubernetes expands those at
runtime, and PugetScope's `DATABASE_URL` is built that way), and names that
point *at* a secret rather than hold one -- `..._NAME`, `..._FILE`,
`..._PATH`. Verified against eight fixtures covering each branch, and
against PugetScope's twelve real manifests, where it raises **zero**: that
repository uses `secretKeyRef` and `$(VAR)` throughout, which is exactly the
code the check must stay quiet on.

Like `IACP-0001` it admits cases a human may judge acceptable -- a throwaway
value in a local-development overlay looks exactly like this finding. Whether
that matters is a reviewer's call recorded in the dashboard, not something
the scanner decides (spec §8.1).

## The Azure cases (added 2026-09-22; relabelled 2026-09-23)

**Relabelled when KICS replaced Trivy on ARM and Bicep** (`multi-iac-spec`
§6.2). Every `trivy:AZU-*` label on an ARM case is gone, because Trivy no
longer scans the language; the KICS query covering the same control takes its
place. Re-measured through the scanner afterwards: **155 of 157 labelled
pairs fire across the whole 83-case corpus**, the two misses being the
long-standing `CKV_AWS_60` and `CKV_SECRET_6` tool gaps documented below. By
source: KICS 13/13, Trivy 57/57, checkov 85/87.

Two things the relabelling turned up.

**`arm-storage-no-infrastructure-encryption` detects nothing any more**, and
is kept as a labelled coverage gap rather than deleted. CIS Azure 4.2 was
raised on ARM only by Trivy's `AZU-0061`, and neither remaining tool has an
infrastructure-encryption query for ARM. The template genuinely lacks the
setting and no tool now says so. Deleting the case would have deleted the
only record of that.

**Both tools gate the trusted-services check the same way.** KICS's
`Trusted Microsoft Services Not Enabled` was labelled on the two
`default-allow` cases and does not fire there -- for exactly the reason
checkov's `CKV_AZURE_36` does not, which was the correction logged in the
first run. Measured across all four combinations 2026-09-23, both tools
behaving identically:

| `networkAcls` | fires? |
|---|---|
| absent entirely | yes |
| `defaultAction: Allow` | **no** |
| `defaultAction: Deny`, `bypass: None` | yes |
| `defaultAction: Deny`, `bypass: AzureServices` | no |

So the precondition is not "Deny is required before the bypass list is
checked" -- an absent block fires too, and absent means Allow in Azure. It is
that an *explicit* `Allow` switches the check off. Defensible either way:
`bypass` is a carve-out from a block, and with everything allowed there is no
block to carve out of. Two independent tools agreeing makes it the rule
rather than a quirk of one.

## The Azure cases: what they cover

14 cases: six ARM, six Bicep, and a clean control for each. They were labelled
a priori from what each rule is for, then confirmed by running the pinned
Trivy 0.74.0 and checkov 3.3.16 from the built scanner image over each case
directory on its own. **26 of 26 labelled pairs fire.** Three labels were
corrected by that run and one case was rebuilt; both are below, because the
corrections are the part worth reading.

The ARM cases are `azuredeploy.json`, the Bicep ones `main.bicep`. They cover
the same ground from both sides on purpose -- insecure transfer, a network
rule defaulting to Allow, an open management port, a Key Vault without purge
protection, a SQL server with no auditing -- so the two languages can be
compared directly rather than each being tested on whatever was convenient.
`bicep-module-and-resource` is the exception: it exists for the structural
guard rather than for detection, since a Bicep `module` deploys a whole
sub-template and deleting one has to be caught.

### Bicep is covered, and had one source for a day

*Rewritten 2026-09-23.* What follows described Bicep as checkov-only, which
was true of the two scanners this project had at the time and stopped being
true when KICS arrived: it parses `.bicep` natively, so every Bicep case now
has two sources and the self-check compares two tools. The original reasoning
is kept below because OpenTofu still needs it.

The clearest sign of the change is `bicep-storage-network-default-allow`,
which used to expect one rule where its ARM twin expected three: CIS Azure
4.8 was reachable only through Trivy, and Trivy has no Bicep scanner. KICS
covers 4.8 on both languages, so the asymmetry is gone.

### The single-source caveat, which is now OpenTofu's alone

The mirror of OpenTofu above, with the tools reversed: Trivy has no Bicep
scanner at all (`multi-iac-spec` §2), so every Bicep case is labelled with
checkov expectations only, and a Bicep finding's self-check compares one
source rather than two. That is weaker, not broken -- the comparison is per
`(source, rule_id)`, so it degrades to checkov alone.

Unlike OpenTofu, this is now **said in the UI rather than left in this file**:
a finding, a row in the findings table and a fix group on a single-source
target all carry a "checkov only" badge beside the verdict
(`dashboard/src/review/coverage.ts`). OpenTofu gained the same badge in the
same change, since its caveat had been recorded only here since September.

The cost is visible in one case. `bicep-storage-network-default-allow` expects
one rule where its ARM twin expects three: CIS Azure 4.8 (trusted services) is
reached only through Trivy's `AZU-0010`, so on Bicep that control is simply
not reachable. That is the single-source cost made concrete, not a gap in the
case.

### The corrections the confirming run produced

**`CKV_AZURE_36` does not fire when `defaultAction` is `Allow`.** Both
`default-allow` cases expected it for the trusted-services half of the
finding. checkov only asks about the bypass list once the default action is
Deny, which is right: with Allow there is nothing to bypass. The ARM case is
labelled with Trivy's `AZU-0010` instead; the Bicep case loses the
expectation entirely, per the paragraph above.

**`clean-arm-hardened` was a hardened storage account, and could not be
one.** `AZU-0056` (blob soft delete), `AZU-0057` (logging) and `AZU-0058`
(geo-redundancy) cannot be cleared on an ARM storage account by configuring
what they name. The template that exposed it declared `Standard_GRS` and
still raised `AZU-0058`; Trivy's own pass/fail census over 175 real templates
then showed `AZU-0058` and `AZU-0057` never pass on any of them. The adapted
state a check receives has `accountreplicationtype` empty, because the
adapter reads `properties` and not its sibling `sku`. The same intent in
Terraform clears all three, so the checks are fine and the adapter is not. A clean control that cannot be clean is not a control, so it
was rebuilt from a hardened NSG and VNet, which both tools read correctly.
Both clean controls now return zero findings from both tools.

Three of those rules were **unmapped in the corpus** as a result, so they are
reported but never drafted; `corpus/README.md` has the reasoning.

## Mapping coverage

The same run also reports what fraction of findings have a candidate control
in `rule_mappings.json` — spec §7.1's second half. Read from the file rather
than from a `mapping-agent` run: it is a property of the corpus, costs
nothing, and is deterministic.

| | 2026-11-03, corpus corrected | 2026-11-01, 90 cases | 2026-09-12, 40 cases |
|---|---|---|---|
| labelled pairs that fired | **133/133 — 100%** | 131/133 — 98.5% | 44/61 — 72% |
| all distinct rules fired | **176/242 — 72.7%** | 174/242 — 71.9% | 48/123 — 39% |

The 2026-11-03 column is the same findings against the corrected
`rule_mappings.json` (below): the read-only root filesystem pair is mapped.

The 2026-11-01 figures are from the run on image `b22fc47` above, with NIST
SP 800-53 loaded (see 2026-10-11 below); the 68 unmapped rules are listed in
its `--report`.

Two numbers because they answer different questions. The first is comparable
with detection recall above. The second is the honest one for a real PR: the
labels are a deliberate *minimum*, and a reviewer's queue reflects every
rule that fires. On 2026-09-12, 40 cases written to catch 67 specific pairs
raised 123 distinct rules. Most of that long tail was rules no case was
written for — `aws-rds-enable-performance-insights`,
`aws-eks-enable-control-plane-logging`, RDS backup retention — which were
real findings with no control in the three frameworks then loaded.

**2026-10-11:** with NIST SP 800-53 Rev. 5 loaded (`corpus/README.md`),
131 of the 133 distinct labelled pairs across every case have a candidate
(98%, from 86%). Measured offline from the labels and the file, not from a
run.

It measures whether a finding *can* be mapped, not whether the agent picks
well among the candidates. That is [mapping accuracy](#mapping-accuracy),
below.

### The two misses are real, and each names a specific gap

**`CKV_AWS_60` on `iam-role-assumable-by-anyone`.** The check
(`IAMRoleAllowsPublicAssume.py`) only ever inspects `statement['Principal']['AWS']`.
A trust policy with the bare `Principal = "*"` — the fully anonymous form,
the more dangerous of the two — is never examined. The sibling case
`iam-role-assumable-by-any-aws-principal` uses `Principal = { AWS = "*" }` and
hits, which is what isolates the blind spot to the bare form.

**`CKV_SECRET_6` on `rds-literal-password`.** `CKV_SECRET_*` belongs to
checkov's `secrets` framework, and the scanner runs `--framework terraform`
only. This is the §2 goal "hardcoded secrets" measured rather than assumed:
a literal master password in an `aws_db_instance` is not detected. Kept as a
positive on purpose — §8.2 item 4 is where it gets fixed, and this is the
number that should move when it does.

### A Trivy coverage gap that is labelled, not counted

Trivy's `AWS-0009` (tfsec's `aws-ec2-no-public-ip`; same engine) fires on
`aws_launch_configuration` and on nothing else. `aws_instance` with
`associate_public_ip_address = true` and `aws_launch_template` with the same
in `network_interfaces` are both blind spots. The three `*-public-ip` cases
pin this down; checkov's `CKV_AWS_88` covers all three resource types, so
the pipeline as a whole still catches it. The two modern-form cases are
labelled for checkov only, with the gap recorded in their `note`.

### OpenTofu is covered, and is Trivy-only

`.tofu` and `.tofu.json` joined the snapshot on 2026-09-16
(`docs/multi-iac-spec.md` §6 step 1). OpenTofu is Terraform's HCL, so the
rules already written apply unchanged: `opentofu-unencrypted-bucket` is
`s3-no-encryption` in a `.tofu` file and fires the same `AWS-0132`, and
`opentofu-encryption-block` puts OpenTofu's own `terraform { encryption
{ … } }` — which Terraform itself rejects — in front of the parser and still
gets its queue finding, with no `scan_errors`. If a Trivy bump ever stopped
tolerating that unknown block, the second case goes red.

**Measured the same day, and worth knowing: checkov does not open `.tofu`.**
Zero checkov findings on either case, where the identical `.tf`
(`s3-no-encryption`) raises `CKV_AWS_145` and six more. So OpenTofu files
have Trivy-only coverage — described here as the mirror of Bicep being
checkov-only until KICS gave Bicep a second source on 2026-09-23, leaving
OpenTofu the only single-source target — which
also means a single-source self-check for them. Labelled in both cases
rather than counted as a miss.

### Public ingress on non-admin ports: a gap the Trivy swap opened, and the check that closed it

tfsec's `aws-ec2-no-public-ingress-sgr` fired on any ingress rule open to
`0.0.0.0/0`, whatever the port. Trivy's `AWS-0107` is the same check
narrowed upstream to SSH and RDP (`net.is_ssh_or_rdp_port` in
trivy-checks). Found on 2026-09-13, when the two PugetScope findings that
motivated `context-agent` — port 80 and the NodePort range 30000-32767 open
to the world — were simply not admitted after the swap.

Closed the same day by the project's first custom check, **`IACP-0001`**
(`lambda/iac-scanner/checks/aws_ec2_no_public_ingress_any_port.rego`,
shipped in the scanner image and loaded with `--config-check` and
`--check-namespaces user` — without the second flag a check from disk loads
and silently never fires). It reports an ingress rule open to every IP on
any TCP/UDP port range that `AWS-0107` does not already cover, so the two
never report one rule twice: 80, 443 and the NodePort range fire under
`IACP-0001`; 22, 3389 and "all ports" stay with `AWS-0107`. Deterministic
and versioned with the image, so it satisfies §8.1 like any built-in rule.

Two cases pin it down. `sg-http-from-anywhere` expects checkov's
`CKV_AWS_260` (per-port rules exist for 80, 20/21, 23 and a few others) and
`IACP-0001`; `sg-port-range-from-anywhere` expects `IACP-0001` alone, since
checkov has nothing for an arbitrary range. Both rules, and `CKV_AWS_260`,
map to OWASP CNAS-6 (default-deny network access controls), the same control
as the egress twin `AWS-0104`. A public web tier looks exactly like this
finding, on purpose: whether port 80 open to the world is intended is the
reviewer's call, not the scanner's.

### tfsec → Trivy, 2026-09-12

The scanner swapped tfsec for Trivy (§8.2 item 6). Trivy's report carries
only its own id (`AWS-0107`), never the tfsec long id, so every tfsec label
was re-keyed by reading `long_id → id` out of trivy-checks' check metadata
at the exact commit Trivy 0.74.0 embeds. Three checks had been renamed
upstream and were matched by hand (`aws-cloudtrail-enable-at-rest-encryption`
→ `AWS-0015`, `aws-rds-no-public-db-access` → `AWS-0180`,
`aws-s3-enable-bucket-logging` → `AWS-0089`). Two are deprecated in Trivy
and off by default, so they can never fire; see the corrections log. The
translated labels were then run through the same Trivy binary locally
before deploy: 26/26 fired, and the deployed run matched.

## Mapping accuracy

Whether mapping-agent cites the right control, which coverage above cannot
say (docs/completion.md phase 2 step 1). `run_mapping_eval.py` reports it.
**First measured 2026-11-01** ([result](#result-2026-11-01)): 154 of 181
labelled findings mapped to a right control, the same in three runs. The 27
that were not are the corpus's doing, not the agent's: on those pairs no
candidate it could pick was right. With the corpus corrected against the
labels, all 181 map right ([2026-11-03](#corrected-2026-11-03)), which closes
those gaps and is not a second measure of accuracy, since the labels drove
it. In both, 99.4-99.7% of citations are faithful
quotations of the control. Since 2026-11-21 mapping runs on Haiku 5.5, with
the same 181 of 181 for about a 44th of the cost, and citations a little
less faithful to the letter ([2026-11-21](#mapping-on-haiku-55-2026-11-21)).

**Since phase 2 step 5 mapping is a lookup, with no model.** A finding
carries every candidate its rule has, each cited by the excerpt reviewed in
`corpus/frameworks/`. The sections below are the record of why that was
safe: every candidate was already right for every labelled pair, and the
model only added a quotation, which an excerpt held by `test_corpus.py`
replaces. `run_mapping_eval.py` still scores a run, now as right only when
every control a finding carries is expected.

### Why it is three numbers and not one

mapping-agent is handed a rule's candidate controls from `rule_mappings.json`
and must pick exactly one; its output has no way to say none fits. 158 of
the 180 labelled pairs have a single candidate, so on those the model makes
no choice at all, and whether the mapping is right is decided by the corpus
file. One accuracy figure would mostly measure the corpus and dilute the
agent's real decisions to a handful of pairs. So:

- **Corpus correctness**, from the files alone, with no model: for each
  pair, whether every candidate is right (the agent cannot be wrong), only
  some are (its choice decides), none is (it cannot be right), or there is
  none, rightly or not.
- **The agent's choice**, from pipeline runs of the cases, on the pairs
  whose candidates are only partly right. Run three times, because the
  answer varies, and reported per run and as how many pairs were answered
  the same way every time.
- **Citation fidelity**, from the same runs, on every mapped finding: is
  the citation what the prompt asks for, a verbatim excerpt of under 15
  words from the chosen control's text. Nothing in the pipeline checks it,
  and the dashboard shows it in quotation marks.

The runs go through the deployed pipeline, stopped after mapping:

```
python scripts/scan.py corpus/eval/cases --pr-id eval-map-1 --no-remediate
python corpus/eval/run_mapping_eval.py --pr-id eval-map-1 --pr-id eval-map-2 --pr-id eval-map-3
```

With no `--pr-id`, it reports corpus correctness alone, which needs no AWS.

### How the labels were made

Each labelled pair carries `expected_controls`: the controls in
`corpus/frameworks/` that a correct mapping of that finding may cite. Any
one of them counts as right. `corpus/test_corpus.py` fails on a pair with
no `expected_controls`, and on one that names a control the corpus does not
have.

1. **A pair's label is what its rule checks**, not what its case is about
   and not what else is wrong in the file. A control is in the set when the
   configuration the rule detects violates what the control's text
   requires. Related in topic is not enough.
2. **A platform's benchmark applies to that platform only**: CIS AWS to
   AWS resources, CIS Azure to Azure, CIS Kubernetes to manifests. NIST
   800-53 applies wherever one of its controls is violated directly.
3. **The catch-alls are a last resort.** OWASP CNAS-1 ("secure-by-default
   configuration") and CIS Kubernetes 5.6.3 ("apply a securityContext")
   would fit almost any misconfiguration, and a control every finding
   satisfies would make the number mean nothing. Each is labelled only when
   no more specific control in the corpus fits, or, for 5.6.3, when the rule
   checks exactly that.
4. **An empty set is a label**: no control in the corpus applies, so any
   mapping is wrong and no candidate is the right outcome.
5. **The labeller does not look at the answers.** Labels were made from
   each rule's own title and description and the control texts, without
   reading `rule_mappings.json` or anything mapping-agent wrote. Drafted by
   Claude (Opus 5.5) on 2026-11-01 and reviewed by Konrad the same day
   (`#79`), who accepted them unchanged, before any number was computed.

The calls a reviewer is most likely to dispute:

- **A customer-managed-key rule is key management, not encryption at
  rest.** `AWS-0132` and `CKV_AWS_145` on a bare S3 bucket, and the CMK
  rules for CloudWatch Logs, DynamoDB and Lambda, are labelled NIST SC-12
  only. The data is already encrypted by the service's own key (S3 has
  encrypted every bucket by default since 2023), so CIS AWS 2.1.1 and
  SC-28(1) are not violated by what those rules check, though the S3
  cases' notes name 2.1.1. KICS's "S3 bucket without server-side
  encryption", which does check for encryption, is labelled 2.1.1.
- **A writable root filesystem is CNAS-1.** No control in the corpus names
  it, and mapping it to CIS Kubernetes 5.6.3 would be force-mapping, as the
  case's note already says.
- **Log retention left unset is AU-11**, reading AU-11 as "the period is
  decided", which `CKV_AWS_338` states outright and `CKV_AWS_66` implies.
- **Trivy `KSV-0112`** ("manage all resources") is labelled NIST AC-6 only:
  its description does not say it checks for wildcards, so CIS Kubernetes
  5.1.3 is not established from it.

### Result, 2026-11-01

Three runs against the **deployed** stack, `eval-map-20261101-1` to `-3`:
the scanner image `b22fc47` (`sha256:a60b6aaa`), mapping-agent on
`claude-opus-5` at effort low, and the corpus files as at `main` `d7578d8`,
unchanged since `scripts/drift.py` last reported the deployed corpus
matching `main`. Each run scanned the
90 cases (517 findings, of which five share another's `finding_id`, so 512
records), mapped all 347 with a candidate, and left 165 raw with their
reason. No mapping call failed or was refused. The three cost **$7.65**
together: 685,088 input and 169,079 output tokens at $5 and $25 per million,
over 1,037 logged calls for 1,041 mappings written (four calls' usage lines
are missing from the log).

**Corpus correctness**, from the files alone:

| what the candidates allow | pairs |
|---|---|
| every candidate right: the agent cannot be wrong | **152 / 180, 84.4%** |
| only some right: the agent's choice decides | 0 |
| no candidate right: the agent cannot be right | 24 |
| no candidate, though one applies | 4 |

**The agent's choice: nothing to measure.** The 18 pairs with more than one
candidate all offer equivalents from different frameworks (OWASP CICD-SEC-6
and CNAS-5 for a hardcoded secret, CICD-SEC-9 and CNAS-4 for an unpinned
module), every one of them right. So on today's corpus mapping-agent never
makes a choice that matters, and its accuracy is the corpus's. The runs
bear that out: of the 181 labelled findings that fired (two labelled pairs
are known misses), **154 were mapped right (85.1%), 23 wrong and 4 had no
candidate, identically in all three runs**, exactly as the corpus predicts.

**Citation fidelity**, on every mapped finding, labelled or not:

| | run 1 | run 2 | run 3 |
|---|---|---|---|
| verbatim from the control's text | 331 | 332 | 333 |
| verbatim from its title | 6 | 5 | 5 |
| elided, the cut marked with "..." | 8 | 8 | 8 |
| not an excerpt | 2 | 2 | 1 |
| **a faithful quotation** | **345 / 347, 99.4%** | **345 / 347, 99.4%** | **346 / 347, 99.7%** |
| 15 words or more (asked: under 15) | 19 | 20 | 20 |

Nothing was invented. Every "not an excerpt" is NIST SC-8(1), whose text
is a template, "to [Selection (one-or-more): prevent unauthorized disclosure
of information; detect changes to information] during transmission", quoted
as one clean sentence with nothing to show the brackets were removed. The
title and elided quotations are faithful, though the prompt asks for the
text, and the dashboard shows each in quotation marks as a verbatim
excerpt. The long ones are 15 or 16 words (median 10), on CIS AWS 1.15 and
2.1.5 and NIST AU-12 and SC-28(1).

**The 28 pairs the agent cannot get right**, by what `rule_mappings.json`
offers:

| pattern | pairs | offered | labelled |
|---|---|---|---|
| customer-managed-key rules on S3 (`AWS-0132` x5, `CKV_AWS_145`) | 6 | CIS AWS 2.1.1 | NIST SC-12 |
| IAM rules narrower than `*:*` (`CKV_AWS_63`, `_109`, `_110`, `_111`, KICS data exfiltration) | 5 | CIS AWS 1.16 | NIST AC-6 |
| public IPs and subnets (`CKV_AWS_88` x2, `CKV_AWS_130`, `AWS-0009`, `AWS-0164`) | 5 | OWASP CNAS-1 | NIST SC-7 |
| public endpoints and databases (`CKV_AWS_17`, `CKV_AWS_39`, `AWS-0040`, `AWS-0180`) | 4 | OWASP CNAS-6 | NIST SC-7 |
| any principal may assume a role (`CKV_AWS_60` x2) | 2 | NIST AC-6 | NIST AC-3 |
| KICS any-port open ingress (`4a1e6b34`) | 1 | CIS AWS 5.2 | NIST SC-7, CNAS-6 |
| Trivy `KSV-0112`, full control of a namespace | 1 | CIS Kubernetes 5.1.3 | NIST AC-6 |
| writable root filesystem (`KSV-0014`, `CKV_K8S_22`, two cases each) | 4 | none | OWASP CNAS-1 |

This is the baseline. The corpus is corrected in a change of its own, and
measured again, so the difference is the correction's.

### Corrected, 2026-11-03

The 20 rules behind those 28 pairs now offer what the labels say
(`corpus/README.md`, the last section). Corpus correctness is **180 of
180**: every candidate right on every pair.

Three more runs against the **deployed** stack by the same method,
`eval-map-20261103-1` to `-3`: the scanner image `123b79f`
(`sha256:9f79cbf0`), mapping-agent on `claude-opus-5` at effort low, and the
corpus at `main` `123b79f`, uploaded before they started. Each run mapped 351
findings and left 161 raw with their reason, and no call failed or was
refused. They cost **$7.76**: 697,665 input and 171,012 output tokens, over
1,053 logged calls for 1,053 mappings.

| labelled findings | 2026-11-01 | 2026-11-03 |
|---|---|---|
| mapped to a right control | 154 / 181, 85.1% | **181 / 181, in all three runs** |
| mapped to a wrong one | 23 | 0 |
| no candidate | 4 | 0 |

| citations, every mapped finding | run 1 | run 2 | run 3 |
|---|---|---|---|
| verbatim from the control's text | 338 | 338 | 336 |
| verbatim from its title | 5 | 5 | 5 |
| elided, the cut marked with "..." | 7 | 7 | 8 |
| not an excerpt | 1 | 1 | 2 |
| **a faithful quotation** | **350 / 351, 99.7%** | **350 / 351, 99.7%** | **349 / 351, 99.4%** |
| 15 words or more (asked: under 15) | 20 | 21 | 22 |

Every "not an excerpt" is NIST SC-8(1) again, in the same rewrite as before.

**Read the 181 for what it is.** The labels drove the correction, so the
corpus could not come out otherwise. The runs show that the deployed
pipeline read the corrected corpus and followed it, and nothing more. **85.1%
remains the only blind measure of the corpus, and the number to quote.** It
says little about what the labels do not reach: 170 of the 351 findings
mapped in a run are on no labelled pair, and 176 of the corpus's 309 mapped
rules have never been labelled. Of those, 12 offered the controls this
correction moved other rules away from. They were reviewed afterwards, five
moved to NIST SC-7 (`corpus/README.md`), and none of the five fires on a case
here, so the numbers above stand. The other 164 have not been reviewed. The
agent's choice is still unmeasured, since no labelled pair offers it one that
matters.

### Mapping on Haiku 5.5, 2026-11-21

On this corpus mapping-agent's pick never decides anything (above): its work
is the citation and the rationale. So the question for a cheaper model was
whether those held. Three runs by the same method,
`eval-map-20261121-haiku-1` to `-3`, with `claude-haiku-5-5` at effort low
and everything else as deployed: the scanner image `4375dd6`
(`sha256:83b26daa`) and the corpus from `main`, which `scripts/drift.py`
reported matching before the model was changed.

| | Opus 5, 2026-11-03 | Haiku 5.5, 2026-11-21 |
|---|---|---|
| labelled findings mapped to a right control | 181 / 181 | **181 / 181, in all three runs** |
| findings mapped, left raw, per run | 351, 161 | 351, 161 |
| faithful quotations | 99.4-99.7% | 98.0% in every run |
| 15 words or more (asked: under 15) | 20-22 per run | 112-115 per run, the longest 22 |
| cost of three runs | $7.76 | **$0.18** |
| time per run | about 18 minutes | about 10 minutes |

**Haiku invented nothing.** Its seven non-excerpts per run are all real
control text with words dropped and nothing to say so: the parenthetical list
in CIS AWS 2.1.5 (12 times across the runs), a clause of CIS Azure 4.15
(once), and the template brackets of NIST CM-14 (twice) and SC-8(1) (six
times), the last the same rewrite Opus made. Opus marked its cuts with "...";
Haiku never did, and it quotes longer passages than the prompt allows. The
citations keep their meaning, but the dashboard shows each as a verbatim
quote, so a check in code that refuses or trims one that is not would close
the gap whichever model runs.

**Why a cheap model is enough here:** the corpus offers each rule only
controls that are right for every finding it raises (`corpus/README.md`), so
the model's job is to cite, not to judge. If the corpus stopped holding to
that, this eval could not show whether Haiku chooses as well as Opus, because
no labelled pair offers a choice that matters.

Its longest response was 667 output tokens, against mapping-agent's cap of
1,024, so nothing was cut off. 1,041 usage lines were logged for 1,053
mappings. Kept: `mapping_agent_model` defaults to `claude-haiku-5-5` from this
run on, and remediation and context-agent stay on `claude-opus-5`.

## Fix quality

`docs/completion.md` phase 2 step 2. A clean rescan shows a finding is gone,
not that the infrastructure still works, so this measures the fixes three
ways: what the pipeline's own checks say, run to run, and what a person
reading them says.

**Runs, 2026-11-22**, through `scripts/scan.py` against the deployed stack,
every scored by `run_fix_eval.py` (this directory):

| Run | Input | Drafts | Cost | Time |
|---|---|---|---|---|
| `fixeval-20261122-cases-1` | every case in `cases/` | 200 | $6.08 | 26.7 min |
| `fixcmp-20261122-sonnet55`, `fixeval-20261122-sub-2`, `-sub-3` | an 11-case subset, all six languages | 17, 18, 20 | $0.59, $0.61, $0.82 | about 3 min each |
| `fixeval-20261122-real-1` | 7 files from 4 pinned real repositories (below) | 32 | $1.46 | 7.8 min |

Total $9.56. Remediation on `claude-sonnet-5-5`, context-agent on
`claude-opus-5`, the scanner image `sha256:83b26daa` (built from `4375dd6`),
code and corpus at `7d26240`. `scripts/drift.py` reported no drift on that
commit. The real-code files, each byte-identical to its repository at the
commit `corpus/external/repos.json` pins: terragoat
`terraform/aws/{consts,iam,s3}.tf`, kubernetes-goat
`scenarios/insecure-rbac/setup.yaml` and
`scenarios/system-monitor/deployment.yaml`, microservices-demo
`kubernetes-manifests/frontend.yaml`, and azure-quickstart-templates
`quickstarts/microsoft.storage/storage-account-create/main.bicep`.

**Smaller than the plan.** C3 proposed every finding drafted three times and
50 fixes audited. This is one draft per finding over every case, three over
the subset, a real-code sample instead of every pinned repository, and 45
audited, to keep the spend near $10.

### What the pipeline's checks say

Over every case, 351 mapped findings:

| | |
|---|---|
| drafted | 200; the other 151 were superseded, cleared by a fix to the same resource first |
| **cleared the finding without adding one** | **133 of 200 (66.5%)** |
| **passed every gate**, so a reviewer sees it as clean | **67** |
| held, by the first gate it tripped | 133: an assumption 66, an introduced finding 41, not cleared 26 |
| suppression attempts, empty rationales | 0, 0 |
| deleted a resource | 2 (and 1 on real code), all held |
| median diff | 4 lines |
| `terraform validate` | 97 valid, 0 invalid (below) |

| Language | Passed | Held |
|---|---|---|
| Terraform | 37 | 67 |
| CloudFormation | 11 | 11 |
| Bicep | 7 | 15 |
| ARM | 5 | 12 |
| Kubernetes | 4 | 26 |
| OpenTofu | 3 | 2 |

**Most holds are judgement calls the gates are meant to stop.** The
assumption gate tripped on 102 drafts, and 66 were held by it alone: fixes
that close a port, narrow egress or move a namespace, where whether anything
breaks depends on what the file cannot show. Kubernetes is held most (26 of
30), because nearly every pod-security fix rests on what the container needs.

**Real code**: 32 drafted, 9 passed, 23 held. 42 findings, 35 of them in
terragoat's `s3.tf`, were not drafted because the run reached the eight drafts
one file is allowed (`MAX_DRAFTS_PER_FILE`); the next run picks them up.

**Validity.** No fix made a file invalid: 126 fixes validated across the five
runs. Not checked:
- **Every other language.** Nothing here validates them; phase 4 decides
  whether to.
- **terragoat**, all 12 of its fixes. It is written in Terraform 0.11
  syntax (quoted type constraints), which current Terraform rejects before
  any fix applies.
- **`module-git-unpinned`**, whose module points at a placeholder repository
  that `terraform init` cannot fetch.
- **3 fixes that left the file unchanged**: the port-80 web tier the agent
  declined to touch, and two findings an earlier fix had already cleared.
- **3 fixes on `tf-json-unencrypted-bucket`.** One rewrote the 18-line
  `main.tf.json` as a single line with no final newline, and Python's
  `difflib` writes such a diff without the marker `patch` needs, so neither
  it nor the two fixes built on it would apply. Commits were never affected,
  since they are built from file contents; the dashboard showed a broken
  diff. Fixed in `#90` (2026-11-25); the three stored diffs are left as
  recorded. That fix passed the self-check, so a reviewer would have seen
  an 18-line file replaced by one line.

The scorer validates each fix in one shared working directory. The first
attempt ran `terraform init` per case, and on Windows, where Terraform's
plugin cache cannot symlink, each init copied the 735 MB AWS provider and the
disk filled.

### Run to run

On the subset, three runs: 34 findings were drafted in at least two. Seven
passed in all three, one in two, one in one, and 25 in none. **Whether a
finding passes is fairly stable; the exact fix is not.** Of the 8 that passed
in two or more runs, 3 made the same change each time. The comparison
ignores spacing within a line but not lines re-aligned around a new
attribute, so it undercounts agreement.

### The audit

45 fixes, sampled by `run_fix_eval.py --audit-sample` from `cases-1` and
`real-1`, stratified by language and by passed or held: 39 from the cases, 6
from real code. Claude drafted each verdict against completion's rubric (it
removes the weakness and not only the trigger, it keeps what the resource was
for, it would apply), and Konrad reviewed all 45 and accepted them. Each
verdict, with one sentence of why, is in `fix_audit.json`.

| | Correct | Wrong |
|---|---|---|
| **Passed**: 15 of the 76 passed fixes | 13 | **2** |
| **Held**: 30 of the 156 held fixes | 24 | **6** |

The sample is stratified, not proportional, so these are rates within each
group, not estimates for the runs as a whole, and 15 is a small *n*.

**The two wrong fixes that passed:**
- **ARM SQL auditing** (`arm-sql-no-auditing`). It turns auditing on with
  Azure Monitor as the target and no diagnostic setting to deliver it, so
  nothing is recorded. The scanner checks only that auditing is enabled. The
  Bicep version made the same fix and was held, but only because it added a
  KICS finding, not for this.
- **Online Boutique** (`frontend.yaml`). It hard-codes a namespace into one
  Service of an application deployed by namespace at apply time. It passed
  only because it was built on the Deployment's namespace change, which was
  held, and is wrong (below).

**The six wrong fixes that were held**, which is the gates working:
- The CloudTrail trail gets a name, which replaces the trail.
- The Deployment moves namespace without its ServiceAccount, so no pod starts.
- The wildcard Role loses `bind` and `escalate` but keeps write access to
  every resource, roles and secrets included.
- `iam:PassRole` is removed from a policy whose `lambda:CreateFunction`
  cannot work without it.
- The module is pinned to a tag, which the rule does not accept.
- The Bicep SQL auditing fix above.

**What the loop adds**, the three numbers completion asks for:
1. **Drafts that cleared their finding without adding one: 133 of 200
   (66.5%).** The self-check scans one draft per finding. For 52 that is
   the redraft made with context-agent's answers, and no record says what
   their first draft would have scored, so context-agent's share cannot be
   separated out. No draft is redone for failing the self-check.
2. **Passed fixes the audit judged correct: 13 of 15.**
3. **Held fixes that were in fact wrong: 6 of 30.** The other 24 were
   right, held because they rest on something the file cannot show, which
   is what the gates are for.

[TerraRepair](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ESEM.2026.68)
found 78.9% of scanner-verified fixes correct on human review. That is
context, not a comparison: its cases, model and scanners differ, and 13 of 15
carries a wide margin.

### A gap in the assumption gate

The gate holds a fix when the model lists something in `assumptions`; it does
not read the rationale. The prompt asks for a claim the model could not
verify and that would break the system or leave the finding if false. A
follow-up the fix needs reads as advice instead, and lands in the rationale.
- **The Lambda CMK** (`lambda-env-unencrypted`): the rationale says the
  execution role, defined outside the file, must be granted `kms:Decrypt`
  on the new key, and without it the function fails at invocation.
  Nothing went into `assumptions`. It was held only because the new key
  has no explicit policy, which raised `CKV2_AWS_64`.
- **ARM SQL auditing**: the rationale says audit logs reach nowhere until a
  diagnostic setting exists. It passed.

Two of the 45, one of them reaching a reviewer as clean. The next section
measures the follow-up: asking for these explicitly.

### Work required elsewhere, 2026-11-26

remediation-agent now asks for a third list beside `assumptions` and
`questions`: `required_elsewhere`, work the fix needs that its file does not
do. A fix with anything in it is held, as with an assumption. Both prompts,
the Terraform-family one and CDK's, give the same two tests:
- (a) the fix needs the change to work once applied, and this file does not
  make it;
- (b) without the change, applying the fix would break the running system
  or leave the weakness in place, however clean the rescan.

The examples are a role granted use of a new key and a destination for
newly enabled logs. **A change whose absence stops the plan or deploy
before it changes anything is excluded**, such as a new required parameter.
That failure is loud and safe, and the first version, which gave "a value
every deployment must now supply" as an example, held fixes the audit had
judged correct.

**Runs**, each on the 11-case subset plus the three cases behind the gap
(`lambda-env-unencrypted`, `arm-sql-no-auditing`, `bicep-sql-no-auditing`),
on the dev stack running branch `exp/prerequisites`. Remediation was on
`claude-sonnet-5-5` and context-agent on `claude-opus-5`:

| Version | Runs | Cost |
|---|---|---|
| first, with the parameter example | `fixexp-20261126-req-1` to `-3` | $2.34 |
| narrowed, as merged | `fixexp-20261126-narrow-1` to `-3` | $2.48 |

**The three gap fixes, held in 3 of 3 runs by both versions:**

| Fix | Before | Narrowed version |
|---|---|---|
| ARM SQL auditing (KICS `e055285c`) | passed, wrong | held; the diagnostic setting listed in every run |
| Lambda CMK (`CKV_AWS_173`) | held for an unrelated finding | held; the `kms:Decrypt` grant listed in every run, the only gate in two |
| Bicep SQL auditing (`CKV_AZURE_23`) | held for an unrelated finding | held by this gate alone, in every run |

**What it costs in right fixes.** On the 11 subset cases:

| | Passed per run | Total, 3 runs |
|---|---|---|
| Before the field (`fixcmp-20261122-sonnet55`, `sub-2`, `sub-3`) | 7, 9, 8 | 24 |
| First version | 8, 8, 8 | 24 |
| Narrowed version | 10, 7, 11 | 28 |

The totals sit within run-to-run spread, so the narrowed version is not
shown to pass more. What changed is which fixes:
- **The first version held 3 correct fixes.** The ARM RDP and Bicep SSH
  fixes point an open rule at a new parameter with no default, and passed
  in 2 and 1 of 3 runs before. Under the first version they passed in none,
  because the model listed the parameter.
- **The narrowed version gave them back.** They passed in 1 and 2 of 3.
  The model still lists a parameter sometimes (8 entries over three runs,
  down from 20), usually reasoning that a deployer could still pass `*`.
  None of the 8 was the only reason a fix was held.

**The rest of what it listed is real work:**
- signing the deployment package, when a fix enforces code signing;
- creating the Kubernetes Secret a fix now reads the password from;
- a private endpoint, when a fix turns off a SQL server's public access.

The one piece of advice, "rotate the Postgres password", came twice, each
time beside the Secret to create, and so held nothing on its own.

Not measured: what these lists do to the audit's held-and-wrong count, or
to the full case set. Both need more runs than the $5 spent here.

### Every case again, after C11, 2026-12-21

`fixeval-20261221-cases-1`, one run over every case on `ae112a2`, after
the subset above: $4.90 and 19.5 minutes ($3.23 remediation, $1.67
context-agent), against step 2's `fixeval-20261122-cases-1`.

| | 2026-11-22 | 2026-12-21 |
|---|---|---|
| Findings | 512 | 512 |
| Drafted | 200 | 243 |
| Passed every gate | 67 | 89 |
| Held | 133 | 154 |
| Cleared the finding without adding one | 133 (66.5%) | 169 (69.5%) |
| Superseded | 151 | 210 |
| Not drafted, over the budget | 0 | 34, in 7 files |
| Errors | 0 | 3 |
| `terraform validate` | 97 valid, 0 invalid | 129 valid, 0 invalid |

| Language | Passed, held (11-22) | Passed, held (12-21) |
|---|---|---|
| Terraform | 37, 67 | 55, 80 |
| CloudFormation | 11, 11 | 18, 19 |
| Bicep | 7, 15 | 6, 16 |
| ARM | 5, 12 | 5, 13 |
| Kubernetes | 4, 26 | 3, 23 |
| OpenTofu | 3, 2 | 2, 3 |

**The newly eligible findings.** 161 findings had no control and none was
drafted before. 22 stay raw as triaged, 16 `hygiene` and 6 `not-fixable`.
Of the other 139: 31 passed, 28 held, 55 were cleared by another fix, 24
were over a file's budget and 1 errored.

**The findings with a control** did slightly worse: 58 passed against 67,
126 held against 133. Finding by finding, 47 passed both times, 9 moved
from held to passed and 13 the other way, which is the run-to-run
variation § Run to run describes. 10 were over the budget, 7 of them LOW,
where none was before, 4 of them fixes that had passed. That is the cost
of drafting more per file with the same eight drafts: severity, not a
control, now decides what is left for the next run.

**Two things to fix, neither caused by this step**, and a third from the
subset above. All three are fixed since, as described after this list.
- *The three errors* are `cfn-json-syntax`. Each draft rewrote the
  10-line template as one line of JSON, as `tf-json-unencrypted-bucket`'s
  fix did in step 2, and Trivy then exited 2 on it while the original
  scans cleanly. The scanner reports the first 500 characters of Trivy's
  error output, which its start-up and version notices fill, so the cause
  is not in the log. The findings keep their status, so a later run tries
  again.
- *A fix that adds a resource can move a rule rather than clear it.* A
  logging fix adds a log bucket that has no logging of its own, and the
  self-check counts a rule as new only if it did not fire in the file
  before (`docs/completion.md` phase 2 step 5, the live check of
  2026-12-20).
- *The open-port fixes passed or were held on wording* (§ The regression
  subset, After C11): AWS-0107 and `CKV_AZURE_10` went from 0 of 3 to 3 of
  3 with the same edits, because the model stopped writing "the deployer
  supplies the CIDR" as an assumption.

**How they were fixed.**
- *Trivy's crash.* Run locally on the pinned image, the one-line draft
  panics inside Trivy 0.74 (`slice bounds out of range [-1:]` in
  `cloudformation/parser.(*Property).AsRawStrings`, reached from the S3
  adapter's `getBucketPolicies`); the same JSON pretty-printed scans with
  exit 0 and the expected AWS-0089 and AWS-0132. remediation-agent now
  lays out a one-line JSON draft with the original's indent when the
  original spanned lines, which also keeps the diff readable, and the
  scanner reports a Go panic from its `panic:` line and anything else from
  the end of the tool's output, 1,500 characters either way.
- *Moved rules.* A rule now counts as new when it fires on a resource it
  did not fire on before, and every instance of it was on a named
  resource before, so a rule first reported by position is not judged by
  name. Replayed on the 89 passed fixes of `fixeval-20261221-cases-1`, it
  holds one: the `cfn-s3-unencrypted` logging fix, the case it is for.
- *Inputs a fix adds.* A value for a parameter or variable the fix added
  with no default is no longer an assumption, for the same reason it is
  not `required_elsewhere`: without it the deploy stops before anything
  changes. Code lists those inputs in `proposed_fix.required_inputs`, and
  the dashboard and the CLI show them on the fix. These need a run to
  measure; the next subset run is it.

### What settles a hold, 2026-12-25

`docs/completion.md` phase 2 step 6. Holds are 154 of the 243 drafts in
`fixeval-20261221-cases-1`, so what it takes to settle one decides
whether review is usable. With one reviewer, timing a review would be weak
evidence, so this classifies instead, from the stored drafts and with no
model call. `run_fix_eval.py --holds-out` wrote every held fix to
`hold_classes.json`, with the gates that held it, the assumptions and work
required elsewhere the model listed, and the findings the rescan added.

**By the first gate that held it:**

| Gate | Held | Of them, also held by an assumption |
|---|---|---|
| Assumption | 67 | 67 |
| Introduced a finding | 49 | 26 |
| Not cleared | 25 | 9 |
| Required elsewhere | 13 | 0 |

**The 102 an assumption held** are each classified by what would settle
it (`settled_by`), with the question that would and one sentence of why.
Claude drafted these, and Konrad reviewed all 102 and accepted them.
- `deployment`: one question the running system answers, from flow
  logs, CloudTrail, access logs, or a describe call. "Does anything reach
  this storage account's public endpoint from a network the new rules do
  not allow?" "Which Postgres major version is the running instance on?"
- `repository`: one question code or configuration outside the file
  answers. "Does the container write to its root filesystem?" "Is this
  bucket the target of any server access logging configuration?"
- `decision`: no single fact settles it. The owner has to choose
  (encryption forces an instance to be replaced), there is work to
  schedule (clients must switch to a new secret), or it takes two facts.
- `input`: the assumption is only that the deployer sets an input the
  fix added, which `#112` stopped counting as an assumption.

| Settled by | Fixes | Held by the assumption alone |
|---|---|---|
| One question about the deployment | 60 | 32 |
| One question about the repository | 24 | 15 |
| A decision | 13 | 2 |
| An input's value, since `#112` | 5 | 1 |

So **84 of the 102 (82%) need one question answered**, and for 47 of
them that answer is all that stands between the hold and a pass. A
reviewer who can answer it settles the fix in one step. Of the 18 that
one question does not settle, 13 need a decision and 5 are no longer
assumptions.

What this says about the design: most questions are about the running
system, which CascadeSec does not see. context-agent asks the repository,
and the eval cases are single files with nothing around them, so it had
nothing to search. Of the 24 repository questions, 15 are Kubernetes
workloads asking what the application does (does it write to its root
filesystem, does it need a capability), which the application's own code
answers in a real repository.

The other 52 holds have no assumption, and are classified by their gate
alone: 17 introduced a finding, 13 need work elsewhere, 7 did not clear,
and 15 tripped more than one of those gates.

## The regression subset

`docs/completion.md` phase 2 step 4. Before merging any change to a prompt,
a model id, the corpus or a gate, run the subset against the dev stack
deployed from that branch, and paste what it prints into the pull request:

```
python corpus/eval/run_regression.py                         # 3 runs, then the comparison
python corpus/eval/run_regression.py --score ID ID ID        # runs already made; spends nothing
python corpus/eval/run_regression.py ... --save              # make this the last; commit it with the change
```

**The cases** are the 11 in `regression_subset.json`, which every model
and gate comparison since 2026-11-21 has used: all six languages, and
the judgement calls a gate has to hold (open SSH and RDP, full admin, a
wildcard role, a literal secret). Each run is `scripts/scan.py` on a copy
of them with a fresh pr_id, so nothing carries over from an earlier run.
On Sonnet 5.5 a run costs $0.60 to $0.80 and takes about 3 minutes.
Scoring takes 5 to 10 minutes more, mostly `terraform validate`
(`--no-validate` skips it).

**What a run records** is phase 2's own measures, on these cases:
passed, held, superseded and not drafted; cleared cleanly; each gate
tripped; fixes that fail `terraform validate`; each labelled finding
mapped right or not; faithful citations; cost and minutes. For each
finding (file, rule, resource) it also records the outcome in every run.

**How a run is compared with the last.** `regression_last.json` holds the
last result, with the date, commit and models it ran on. Each measure is
printed for both, run by run. Then come the findings whose number of
passes changed, then a list headed "Look at". A fix's draft varies from
run to run: with nothing changed, the 2026-11-22 runs passed 7, 9 and 8.
So a total inside the last's range is not a change. The list holds what
falls outside it, or should never happen:
- a labelled finding not mapped right, or fewer faithful citations than
  the last's worst run;
- a suppression or a deleted resource, or a fix failing `terraform
  validate`, where the last had none;
- more passes, or fewer, than the last's range, or more holds for an
  introduced finding or more findings left undrafted;
- a finding that passed in every last run and in none now, or the other
  way round, which may mean a gate loosened;
- a finding only one side has, which usually means the scanner changed;
- cost up by half.

A flag means reading those fixes' diffs on the dashboard (`/prs/<pr_id>`),
not that the change is wrong. More passes can be a gate failing to hold
what it should. A change that is kept is merged with a new last
(`--save`), so the next change is compared with it.

**First runs, 2026-12-09.** The command was first checked on stored runs.
Scoring the 2026-11-22 runs gave the figures this README records for them.
Scored against those, the 2026-11-26 runs of the `required_elsewhere` gate
as `#92` merged it (`fixexp-20261126-narrow-1` to `-3`, three more cases
left out) flagged only their total passed: 10, 7 and 11 against 7, 9 and
8, which § Work required elsewhere had read as run-to-run spread.

Then three runs went through the stack deployed from `main` at `cb6ea58`,
after `drift.py` reported no drift: `regress-20261209-1351-1` to `-3`, for
$1.77 in all. `#95` had put checkov's severities into remediation's prompt
and draft order without a subset run, so these were that check, made late.
Against the 2026-11-26 runs, nothing fell outside the range:

| | 2026-11-26 | 2026-12-09 |
|---|---|---|
| Fixes passed | 10, 7, 11 | 8, 9, 8 |
| Held | 8, 13, 8 | 12, 13, 9 |
| Labelled findings mapped right | 20 of 20 each | 20 of 20 each |
| Faithful citations | 34 of 34 each | 34 of 34 each |
| Suppressions, deleted resources, invalid Terraform | none | none |

Five findings changed their number of passes. Three changed by more than
one, and reading their drafts shows run-to-run variation in judging one
correct fix, not a change in what is drafted. All three cases open a port
to the internet, and the right fix adds a CIDR parameter with no default:
- The CloudFormation SSH fix passed in 3 of 3, against 1. All three
  drafts are correct, and two also reject `0.0.0.0/0` in the parameter's
  pattern.
- The ARM RDP and Bicep SSH fixes, the same change, passed in none,
  against 1 and 2. Each time the model wrote "the deployer will supply a
  trusted CIDR" as an assumption, and the assumption gate holds what it
  is told. In four of the six it also put the parameter in
  `required_elsewhere`. That list's definition excludes a required
  parameter, because a missing one stops the deploy before anything
  changes. Since that gate holds anything listed, those entries held the
  fix too, but the assumption held each of them anyway. § A gap in the
  assumption gate describes the same dependence on what the model
  chooses to state.

These runs were the committed last until the next ones.

**After mapping became a lookup, 2026-12-14.** `#99` and `#100` changed the
control lines in remediation's prompt: every candidate control instead of
the model's pick, each with its reviewed excerpt instead of the model's
quotation. Three runs on the stack deployed from `main`, at `f7ba501` and
with `drift.py` reporting no drift, check that: `regress-20261214-2118-1`
to `-3`, for $1.99 in all.

| | 2026-12-09 | 2026-12-14 |
|---|---|---|
| Fixes passed | 8, 9, 8 | 7, 7, 8 |
| Held | 12, 13, 9 | 12, 13, 11 |
| Labelled findings mapped right | 20 of 20 each | 20 of 20 each |
| Faithful citations | 34 of 34 each | 37 of 37 each |
| Suppressions, deleted resources, invalid Terraform | none | none |

There are three more citations a run because a finding now carries every
candidate. Two things were flagged: the total passed, and the
CloudFormation SSH fix, which passed in 3 of 3 and is now held in 3 of 3.
That fix accounts for the fall in the total. The two other findings that
moved did so by one pass each, in opposite directions.

All six drafts of the CloudFormation fix replace `0.0.0.0/0` with an
`AdminCidr` parameter that has no default, and all six clear the finding.
This time each also listed an assumption, that the admins connect from one
known range and anyone outside it loses SSH, and the assumption gate held
it. That is the variation described above for the open-port cases: in the
six runs under the same gates before this change, the fix passed in 4.
Three runs cannot show that the new excerpt, which no longer says "such as
22 (SSH)", played no part. If it did, the cost is a review, not a wrong
fix let through. The change is kept, and these runs were the committed
last until 2026-12-21.

**After C11, 2026-12-21.** `#105` drafts a fix for every finding except
those on rules triaged `hygiene` or `not-fixable`, with or without a
control, and `#106` names CloudFormation resources. The first three runs,
`regress-20261221-1117-1` to `-3` on `77a732b` ($1.70), passed twice as
many fixes, and one finding did worse: in `rds-literal-password`, where
every finding is on line 1, the newly eligible ones took the file's eight
drafts, two of them LOW, and the MEDIUM AWS-0077 was left `not-drafted`
in all three runs, where it had passed in all three before. `#110` then
drafts a file's most severe findings first. Three more runs, on `ae112a2`
with `drift.py` reporting no drift, `regress-20261221-1411-1` to `-3`
($1.87):

| | 2026-12-14 | after C11 | after `#110` |
|---|---|---|---|
| Fixes passed | 7, 7, 8 | 15, 14, 14 | 16, 17, 15 |
| Held | 12, 13, 11 | 9, 11, 11 | 7, 7, 9 |
| Superseded | 15, 14, 15 | 27, 26, 26 | 28, 27, 27 |
| Not drafted, over the budget | 0 | 2 each | 2 each |
| Labelled findings mapped right | 20 of 20 each | 20 of 20 each | 20 of 20 each |
| Faithful citations | 37 of 37 each | 37 of 37 each | 37 of 37 each |
| Suppressions, deleted resources, invalid Terraform | none | none | none |

AWS-0077 passes in 3 of 3 again, and no finding passes in fewer runs than
before. Five passes a run are fixes for findings with no control.
The two left undrafted are LOW findings in the RDS file.

Two SSH fixes went from 0 of 3 to 3 of 3, Terraform's AWS-0107 and
Bicep's CKV_AZURE_10, and the CloudFormation one from 0 to 2. Their drafts
are the change they always were, the open source replaced by a required
variable or parameter with no default, and no gate changed. The model no
longer wrote that the deployer must supply the range, so neither the
assumption gate nor `required_elsewhere` had anything to hold. These are
correct fixes, but how often they are held depends on what the model
chooses to state (§ A gap in the assumption gate), and that is phase 2
step 6's subject.

These runs were the committed last until 2026-12-24.

**After `#112`, 2026-12-24.** `#112` took a value for an input the fix
added out of the assumptions the model may list, and lists those inputs in
code as `required_inputs`; it also counts a rule that moves to a new
resource as new, and keeps a JSON draft's layout. `#113` pinned the
scanner image built with it. Three runs on the stack deployed from `main`
at `6fda3f0`, with `drift.py` reporting no drift:
`regress-20261224-1406-1` to `-3`, for $1.25 in all.

| | 2026-12-21 | 2026-12-24 |
|---|---|---|
| Fixes passed | 16, 17, 15 | 16, 17, 17 |
| Held | 7, 7, 9 | 8, 8, 7 |
| Held by an assumption | 7, 7, 8 | 5, 7, 5 |
| Held by `required_elsewhere` | 2, 2, 2 | 1, 1, 1 |
| Superseded | 28, 27, 27 | 27, 26, 27 |
| Not drafted, over the budget | 2 each | 2 each |
| Labelled findings mapped right | 20 of 20 each | 20 of 20 each |
| Faithful citations | 37 of 37 each | 37 of 37 each |
| Suppressions, deleted resources, invalid Terraform | none | none |

No finding passes in fewer runs. The open-port fixes in Bicep, ARM and
CloudFormation pass in 3 of 3, the CloudFormation one against 2, and none
lists an assumption: each names its new parameter in `required_inputs`
(`sshAllowedSourcePrefix`, `rdpAllowedSourceCidr`, `AdminCidr`), which is
what the reviewer is shown. They now pass by the rule, not by what the
model chose to write. Every assumption still listed is about the running
system, not an input's value, and each is one a reviewer should check:
the Postgres major version a parameter group's family must match, what
the principals of a narrowed IAM policy or Kubernetes Role still need,
that a container does not need privileged mode, and that instances need
only outbound HTTPS once egress is narrowed to 443.

Terraform's CKV_AWS_24 is held in 3 of 3, as before, and not by a gate:
its fix replaces `0.0.0.0/0` with a variable that has no default, and
Checkov still reports the rule, while Trivy's AWS-0107 passes on the same
edit. That is a scanner's reading of an unset variable, for step 6. No
case in the subset adds a resource or is a JSON template, so the other two
changes had nothing to act on here.

These runs are **the committed last**.

## How the labels were produced, and what happened to them

This section exists so the number above is not circular.

**checkov labels were verified a priori** against the vendored source
(`layers/checkov/python/checkov/` at the time; the same pinned version is now
installed in the scanner image) — every `CKV_*` id in every `expected.json`
appears as a check id in the exact version deployed. (Rule ids live in
`.py`, `.yaml` **and** `.json` graph checks; an index that skips the JSON
files misses the S3 rules entirely.)

**Trivy labels were verified against source** — every `AWS-*` id in every
`expected.json` is the `id` of a check in trivy-checks at the commit Trivy
0.74.0 embeds, and each was observed firing on its case with that binary
run locally. (The tfsec labels they replaced could not be: no binary ran
here, and only the short-name component of each id had been confirmed
embedded in the deployed binary.)

**Corrections log.** The first run scored 92.3%. Each miss was then classified
as either a label error (mine — corrected, listed here) or a scanner gap
(kept, reported above). Nothing was relabelled to match output without a
source-level reason.

| run | case | was | now | why |
|---|---|---|---|---|
| 1→2 | `iam-credentials-exposure` | `CKV_AWS_107` | `CKV_AWS_287` | 107 is the `aws_iam_policy_document` data-source variant; the resource check is 287, and it had fired |
| 1→2 | `iam-privilege-escalation` | `CKV_AWS_110` | `CKV_AWS_286` | same split; 286 had fired |
| 1→2 | `ec2-public-ip` | + `tfsec aws-ec2-no-public-ip` | checkov only | tfsec raised nothing on `aws_instance`; see the coverage gap above |
| 1→2 | `clean-sg-restricted` | orphaned SG | attached to an ENI | `CKV2_AWS_5` (SG attached to nothing) is a fair finding, so the control was not clean |
| 1→2 | *(added)* `iam-role-assumable-by-any-aws-principal` | — | `CKV_AWS_60` | isolates the bare-`"*"` blind spot to that form |
| 2→3 | *(added)* `launch-configuration-public-ip` | — | `tfsec aws-ec2-no-public-ip` | tests where the tfsec rule does apply; it fired |
| 3→4 | `launch-template-public-ip` | `tfsec aws-ec2-no-public-ip` | `CKV_AWS_88` | tfsec raised nothing on the launch template either; the rule is launch-configuration only |
| tfsec→Trivy | every `tfsec` label (27 cases) | `tfsec <long-id>` | `trivy AWS-nnnn` | Trivy emits its own id only; translated from trivy-checks metadata, see above |
| tfsec→Trivy | `s3-no-encryption`, `tf-json-unencrypted-bucket` | `aws-s3-enable-bucket-encryption` | `AWS-0132` | `AWS-0088` is deprecated in Trivy (AWS encrypts S3 by default since 2023) and off by default; `AWS-0132` (customer-managed key) is what fires on a bare bucket, and is the Trivy-side twin of the `CKV_AWS_145` the cases already expect |
| tfsec→Trivy | `iam-policy-full-admin`, `iam-policy-document-full-admin` | + `aws-iam-no-policy-wildcards` | checkov only | `AWS-0057` is deprecated in Trivy with no replacement; nothing on the Trivy side fires on a `"*":"*"` policy |
| 2026-09-13 | *(added)* `sg-http-from-anywhere` | — | `CKV_AWS_260` | Trivy's `AWS-0107` is SSH/RDP-only where tfsec's fired on any port; see the gap above |
| 2026-09-13 | *(added)* `sg-port-range-from-anywhere` | — | *(nothing)* | neither tool covers an arbitrary port range open to the world; labelled empty so the gap is recorded and counted nowhere |
| 2026-09-13 | `sg-http-from-anywhere`, `sg-port-range-from-anywhere` | as above | + `trivy IACP-0001` | the project's own check landed the same day and fired on both; the empty label lasted hours |
| 2026-09-16 | *(added)* `opentofu-unencrypted-bucket`, `opentofu-encryption-block` | — | `trivy` only | both labelled Trivy-only from the start on the theory that checkov globs `*.tf`; the run confirmed it — zero checkov findings on either |

## What recall means here, and what it does not

Recall is per expected `(source, rule_id)` pair: hit if that pair fired on
that case's file at least once. The labels are a **minimum** — a bare S3
bucket raises a dozen rules, and its case expects only the encryption pair.
Extra findings are reported but never counted against recall, because they
are correct.

The two clean controls are the only precision signal. Anything they raise
is reported as a false positive. Getting a truly zero-finding case is
harder than it sounds — an unattached security group is a finding — which is
its own small lesson about what "clean" means to these tools.

Not measured: mapping recall (§7.1's second half, needs labelled control
mappings), remediation safety (§7.2), fix acceptance (§7.3).

### Adding an ARM or Bicep case

`terraform fmt -check -recursive cases/` does not reach them -- it handles
`.tf` and `.tfvars` only -- so the validity check is the run itself. A case
whose sample does not parse shows up as a `scan_errors` entry rather than as
a quiet zero, for ARM because the scanner parses the JSON itself and for
Bicep because checkov reports `parsing_errors`. Both were confirmed on real
templates: checkov reported 8 genuine parse failures across
`azure-quickstart-templates`, 4 ARM and 4 Bicep. So "the case is valid"
means the run reported `scan_errors: 0`, and that is checked rather than
assumed.

An ARM case's sample must carry a top-level `$schema` naming a
`deploymentTemplate`, or nothing will upload it: `.json` is admitted by
content, not by name. A CloudFormation case in the JSON syntax has the same
requirement against the other marker -- `AWSTemplateFormatVersion`, or a
`Resources` mapping whose every entry carries an `AWS::`/`Alexa::`/`Custom::`
`Type`. This is also what keeps each case's own `expected.json` out of its
snapshot. A CloudFormation case in YAML needs no marker to be uploaded,
since `.yaml` is admitted by suffix for Kubernetes -- but it should carry one
anyway, because that is what the scanner's tools classify it by.

## The CloudFormation cases (added 2026-09-23)

Seven cases: five positive, one clean control, and one that exists for the
file format rather than a vulnerability. **Labelled locally against the same
pinned Trivy 0.74.0, checkov 3.3.16 and KICS 2.1.20 the scanner image
carries**, because the deployed scanner had not been rebuilt when they were
written — the Kubernetes and Azure cases were added the same way. *Re-run
`run_eval.py` after the deploy and fold these into the headline.*

| case | what it injects | sources that see it |
|---|---|---|
| `cfn-s3-unencrypted` | bucket with no encryption, versioning, logging or public-access block | trivy, kics |
| `cfn-sg-open-ingress` | SSH from `0.0.0.0/0`, unrestricted egress | trivy, checkov, kics |
| `cfn-iam-full-admin` | `Action: '*'` on `Resource: '*'` | checkov, kics |
| `cfn-rds-literal-password` | hardcoded `MasterUserPassword` | checkov, kics |
| `cfn-cloudtrail-no-validation` | log validation off, single-region, no CMK | trivy, checkov, kics |
| `cfn-json-syntax` | the bucket again, in the JSON syntax | trivy, kics |
| `clean-cfn-hardened` | nothing — the false-positive control | none, on all three |

**`cfn-json-syntax` is the odd one and is deliberate.** CloudFormation is the
first language admitted in two syntaxes under one `target_type`, so "both
syntaxes are the same target" is a claim the eval holds rather than a comment
in the scanner. It also exercises the JSON admission path, which is where
CloudFormation collides with ARM: both are content-sniffed off a bare
`.json`, and this file has to come back `target_type` `cloudformation`
rather than `arm`.

### Two per-tool gaps, labelled rather than papered over

**checkov raises no S3 encryption check on a template.** On
`cfn-s3-unencrypted` it reports `CKV_AWS_18`, `21` and `53`–`56` — logging,
versioning and the four public-access-block checks — and nothing about
encryption, where Trivy has `AWS-0132` and KICS has `b2e8752c`. So the
project's opening example, the unencrypted bucket, is two-source in
CloudFormation where it is three-source in Terraform.

**Trivy reports nothing at all on a full-admin IAM policy** — and this one is
*not* a CloudFormation gap, which is why the case says so. Trivy deprecated
`aws-iam-no-policy-wildcards` (`AWS-0057`), it is off by default and nothing
replaced it, so the Terraform case `iam-policy-full-admin` is checkov-only
for exactly the same reason. The difference is that KICS covers it here,
which the Terraform case cannot say: KICS is scoped to ARM, Bicep and
CloudFormation.

### What the clean control had to do to be clean

Two KICS queries fire on essentially any CloudFormation template, and both
are tool behaviour rather than security judgement:

- `0104165b` (*DB Security Group Open To Large Scope*) wants an ingress CIDR
  of fewer than 256 hosts, so the control uses a `/25` — a `/24` is exactly
  256 and one host too many.
- `8d29754a` (*IAM Access Analyzer Not Enabled*) fires on any template that
  does not declare an `AWS::AccessAnalyzer::Analyzer`, which is an
  account-level control expressed as a per-template check.

Both are *satisfiable*, unlike the four Trivy ARM rules in
`docs/trivy-azure-arm-adapter-gap.md`, so they are satisfied here rather than
dropped from the corpus. Worth knowing anyway: they will fire on nearly every
real template a user scans.

### Corpus cost was low, as §6 step 4 predicted

**11 of the 21 labelled rules were already mapped**, through the Terraform
work — Trivy and checkov report the same `AWS-*` and `CKV_AWS_*` ids on a
template as on HCL, and only one candidate in the whole table is
`target_type`-scoped (Kubernetes'). The ten added are seven KICS AWS query
ids — KICS had only Azure keys until now — and checkov's three IAM
constraint checks, each landing on the control its Trivy or checkov
counterpart already carried.

## Adding a case

```
cases/<name>/main.tf          # one clear injected vulnerability, self-contained
                              # (manifest.yaml, azuredeploy.json, main.bicep,
                              #  template.yaml/.json per language)
cases/<name>/expected.json    # {description, category, expected: [{source, rule_id}], note?}
```

Use one of the file names in `run_eval.py`'s `CASE_FILE_TARGET_TYPES`, or add
yours there with the language it should scan as: every finding's
`target_type` is checked against it, and a name the table does not know
stops the run (and fails `test_corpus.py` in CI).

Keep `main.tf` minimal and valid — `terraform fmt -check -recursive cases/`
must pass, which also proves every case parses. Verify a checkov id against
the checkov source at the version `lambda/iac-scanner/Dockerfile` pins
before labelling it, and a Trivy id against the check metadata in
trivy-checks at the commit the pinned Trivy embeds (the Dockerfile names the
version; Trivy's `go.mod` names the commit).
Trivy ids are the bare `AWS-nnnn` form the report emits, not `AVD-AWS-nnnn`
and not the tfsec long id. If an id is a guess, say so in `note` and let the
run decide.

Runs cost one scanner invocation regardless of case count: everything is
uploaded under one prefix and Trivy/checkov treat each subdirectory as its own
module. The prefix is deleted afterwards unless `--keep` is passed.
