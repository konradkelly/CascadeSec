# Control corpus

Reference text `mapping-agent` cites when it maps a raw finding to a control
(spec §4.4 step 4, §6). Lives in S3 under `corpus/` on the artifacts bucket;
`upload.sh` syncs this directory there.

## Structure

- `frameworks/*.json` — one file per framework. Each control has a
  `control_id`, `title`, and short `text` description. Each control a rule
  can map to also has an `excerpt`: the words a finding cites, verbatim from
  `text` with any cut marked `…`, under 15 words, drafted once and reviewed
  by Konrad (docs/completion.md phase 2 step 5). `test_corpus.py` holds
  every mapped control to having one and every excerpt to its text.
- `rule_mappings.json` — maps a scanner finding's `(source, rule_id)` to
  candidate controls. `mapping-agent` looks a finding up here and writes
  every candidate, each cited by its `excerpt`. No model is asked (since
  docs/completion.md phase 2 step 5), so a control_id is never guessed and
  a citation is never reworded: both come from these files.

  A candidate may carry an optional **`target_type`**, which offers it only
  to findings from that target:

  ```json
  "checkov:CKV_SECRET_6": [
    { "framework": "OWASP-CloudNative",   "control_id": "CNAS-5" },
    { "framework": "CIS-Kubernetes-2.0",  "control_id": "5.4.2",
      "target_type": "kubernetes" }
  ]
  ```

  A candidate without the field applies to every target, which is most of
  them — the field is only needed for a rule that fires on more than one
  language. Added 2026-09-20; see below.

  Its **`unmapped`** section lists the rules that were looked at and
  deliberately given no candidate, each with a `reason` and a `note`:

  ```json
  "checkov:CKV_AZURE_43": { "reason": "hygiene", "note": "Storage account naming rules." }
  ```

  `no-control` (no loaded framework has a control it violates), `hygiene`
  (conventions, not exposure) or `not-fixable` (no edit to the file is the
  right fix: either none clears it with the current scanners, or what it asks
  for belongs to the whole account, as KICS's IAM Access Analyzer rule does). `mapping-agent` copies the reason onto the
  finding as `unmapped_reason`, and a rule in neither section gets
  `unreviewed` -- the only one of the four that is a backlog. The dashboard
  groups raw findings by it. Added 2026-10-11; see below. The reason also
  decides whether a raw finding gets a fix: every one does except on rules
  triaged `hygiene` or `not-fixable` (docs/completion.md phase 2 step 5,
  C11). So a rule no edit to the file should fix must be triaged
  `not-fixable`; leaving it out of both sections gets it drafted.
- `checkov_severity.json` — a severity for each checkov rule seen to
  fire (225 of the scanner's 1,243 checkov checks; the rest are
  docs/completion.md phase 4 step 6), because
  checkov rates none of its findings offline (its ratings come from Prisma
  Cloud's API). The scanner reads it, not mapping-agent: iac-scanner rates a
  checkov finding from it and records `severity_source: "cascadesec"`, so
  every surface can say the rating is ours. Each rating names its `basis`:
  the Trivy or KICS rule that checks the same thing, whose severity it takes
  (`references` records those as the pinned tools rate them), or `rubric`,
  the four levels written in the file. `test_corpus.py` holds every checkov
  rule in `rule_mappings.json` to having a rating and every borrowed rating
  to its reference. A rule not listed stays `UNKNOWN`, which the CLI's
  `--unrated` decides about. The image bakes it in with the rest of the
  corpus; `upload.sh` does not send it, since nothing reads it from S3.
  Added 2026-11-30 (docs/completion.md phase 1 step 8).

## On the control text

The `text` field in each framework file is an **original summary I wrote**,
not a verbatim quote from the official CIS or OWASP documents — CIS Benchmark
text in particular isn't freely redistributable. Control IDs, titles, and
framework versions were verified against the sources listed in each file's
`source` field; the summaries are accurate to the control's actual meaning
but are our own wording, not a copy of the official text.

`nist-800-53-r5.json` is the exception: its `text` **is** the official
text, generated from NIST's own OSCAL catalog rather than written. NIST
publications are US government works and not subject to copyright, so the
citation `mapping-agent` quotes is a quote of the control itself.

## Coverage

Only 9 CIS-AWS-1.4 controls, 4 OWASP-CloudNative items, and 2
OWASP-CICD-Top10 items are included — enough to cover the finding types
`iac-scanner`'s test fixture actually produces (S3 public access,
encryption, logging; open security-group ingress), plus IaC-relevant items
(secrets storage, module pinning) not yet exercised by the fixture. This is
deliberately partial, not the full benchmarks: `rule_mappings.json` only maps
rule_ids we've actually observed rather than guessing ahead of evidence, and
a scanner rule with no confident mapping (e.g. pure hygiene checks like
"add a description to this security group rule") is left unmapped rather
than forced onto a control it doesn't really violate. Extend both files as
new rule_ids turn up in real scans.

## Coverage

51 rules mapped, against 16 CIS controls and the two OWASP lists. Measured
against `eval/`, whose 45 cases were all observed in a real scan:
**47 of 64 labelled `(source, rule_id)` pairs have a candidate control (73%)**,
from 9 rules before 2026-09-12. (Re-keyed from tfsec to Trivy ids the same
day, which also retired one mapped rule: Trivy deprecated
`aws-iam-no-policy-wildcards` and nothing replaces it.)

| category | mapped |
|---|---|
| missing-encryption | 10/21 |
| network-exposure | 17/18 |
| logging-monitoring | 8/10 |
| iam-over-permissioning | 5/8 |
| hardcoded-secrets | 5/5 |
| unpinned-modules | 2/2 |

The 17 unmapped pairs are unmapped on purpose, and they cluster:

- **Encryption at rest for resources CIS AWS 1.4 does not cover** — SNS, SQS,
  DynamoDB, EFS, Lambda environment variables, CloudWatch log groups. The
  benchmark has controls for S3, EBS, RDS and CloudTrail and stops there.
  Mapping these to a general "insecure configuration" control would be
  force-mapping.
- **Cloudsplaining IAM findings** (`CKV_AWS_286`, `CKV_AWS_287`) — privilege
  escalation and credentials exposure. CIS 1.16 is specifically about
  `"*:*"` admin policies, which is narrower than what these match.
- **Log retention** (`CKV_AWS_66`, `CKV_AWS_338`) — a real control gap rather
  than a missing mapping.

Closing those needs new framework content, not new mappings, which is a
different judgement call: the `text` of a control is what `mapping-agent`
cites verbatim, so adding one means writing text that will be quoted as
ground truth.

### Kubernetes (added 2026-09-19)

`cis-kubernetes-2.0.json` is section 5 of the CIS Kubernetes Benchmark
v2.0.0 -- the Policies section, the one a manifest can satisfy or violate;
sections 1-4 audit the control plane and nodes. 18 controls. Ids and titles
were verified against kube-bench's `cfg/cis-2.0/policies.yaml`, which
carries the benchmark's own numbering (the benchmark PDF needs a CIS
WorkBench login and is not redistributable, so the summaries are ours as
above). Section 5 is numbered identically from v1.10 through v2.0; v1.9 and
earlier are *not* the same numbering, so a citation here should not be read
against them.

The 23 new mappings are grounded the same way as the AWS ones: every rule
was raised by the pinned Trivy 0.74.0 and checkov 3.3.16 on PugetScope's
`k8s/` (14 manifests; 239 Trivy findings across 19 rules, 250 checkov across
20). Measured against that scan, **296 of 489 findings (23 of 39 rules) now
have a candidate control.** `:latest` tags and images not pinned by digest
map to the same CNAS-4 / CICD-SEC-9 pair the Terraform module-pinning rules
do, since it is the same problem.

Extended 2026-09-20 with the rules the Kubernetes eval cases raise: 23
more mappings (90 -> 113) and one more control, **5.1.8** (bind, impersonate
and escalate), which `CKV_K8S_157`/`158` need and the first pass did not
carry. These cover the 5.2 family end to end -- privileged, hostPID, hostIPC,
hostNetwork, added capabilities, hostPath, hostPort -- plus wildcard RBAC
(5.1.3). Across those cases **44 of the 51 distinct rules raised now have a
candidate control**.

Extended again 2026-09-20 with `5.4.2` (consider external secret storage)
and a mapping for `IACP-0002`, this project's own check for a literal
credential in a container `env` (see `eval/README.md`). `IACP-0002` maps to
`5.4.1` plus the `CNAS-5`/`CICD-SEC-6` pair the other hardcoded-secret rules
use.

**`5.4.2` is cited through a scoped candidate, which is why that field
exists.** The finding that wants it is a Secret committed with a plaintext
`stringData`, which raises `CKV_SECRET_6` -- and that rule fires on
Terraform too, so before scoping the control could only be added to both
languages or neither. Adding it to both would have offered a Kubernetes
control as a candidate for a `.tf` finding, which is force-mapping by a
different route. `CKV_SECRET_6` now carries `CNAS-5` and `CICD-SEC-6` for
every target and `5.4.2` for Kubernetes alone.

Two things follow, and both are tested. A `target_type` that does not exist
is the worst typo this file can hold -- the candidate is silently never
offered, the finding stays `raw`, and nothing reports an error, so it looks
exactly like a rule nobody mapped; `test_a_scoped_candidate_names_a_target_type_that_can_exist`
catches it. And a finding written before the `target_type` split carries
none, so it is offered universal candidates only: withholding a control is
the safe direction when the language is unknown.

The 16 unmapped rules are unmapped on purpose, and again they cluster:

- **Resource requests and limits** (`KSV-0011/0015/0016/0018`,
  `CKV_K8S_10-13`; 104 findings) -- not in the CIS Kubernetes Benchmark at
  all. A control gap, like log retention was for AWS, not a missing mapping.
- **Read-only root filesystem** (`KSV-0014`, `CKV_K8S_22`; 28 findings, the
  only unmapped rule Trivy rates HIGH; mapped to OWASP CNAS-1 since
  2026-11-03, see the last section) -- the benchmark reaches it only by
  reference, 5.6.3 pointing at the Docker benchmark's list of security
  contexts. Mapping it to 5.6.3 would be force-mapping: a container with a
  securityContext and a writable root does not violate "apply a
  SecurityContext".
- **High UID/GID** (`KSV-0020/0021`, `CKV_K8S_40`; 42 findings) -- stricter
  than 5.2.7, which asks for not-root, not for UID > 10000.
- **Hygiene** -- liveness probes (`CKV_K8S_8`), `imagePullPolicy: Always`
  (`CKV_K8S_15`), privileged ports (`KSV-0117`).

What the number means for the pipeline: multi-iac-spec §5 warned that the
only thing keeping 239 Kubernetes findings out of remediation was the
*absence* of this corpus. It is no longer absent. 296 findings on one
repository would each be drafted at full price, so the deliberate volume
filter in that section is now due, not deferred.

### Azure: ARM and Bicep (added 2026-09-22; scanners changed 2026-09-23)

`cis-azure-3.0.json` is the part of the CIS Microsoft Azure Foundations
Benchmark v3.0.0 that a deployment template can satisfy or violate: 3.3 (Key
Vault), 4 (Storage), 5.1 and 5.3 (SQL and MySQL), 7 (Networking), 8 (Virtual
Machines) and 9 (App Service). 29 controls. Sections 1-2 audit Entra and the
directory, and 3.1 audits the subscription's Defender plans; no template rule
could ever cite either, so they are absent for the same reason sections 1-4 of
CIS Kubernetes are. Ids and titles were verified against Prowler's
`compliance/azure/cis_3.0_azure.json`, which carries the benchmark's own
numbering and plays the role kube-bench's config plays for Kubernetes.

**The edition is part of the citation here, which it was not for Kubernetes.**
CIS Kubernetes section 5 is numbered identically from v1.10 to v2.0, so that
file could take the current edition and the choice did not change a citation.
Azure is not like that. v4.0.0 is current, and we deliberately did not take it:
it renumbers every storage control -- 4.1 "Secure transfer required" becomes
10.3.4 -- and it drops the SQL auditing controls outright. 5.1.1 and 5.1.6 have
no v4.0 equivalent; its only SQL entries are Defender plans and Activity Log
Alerts, both subscription-level and invisible to a template. Auditing is among
the highest-volume families the pinned scanners raise on Azure templates, so
citing v4.0 would have meant leaving it unmapped in exchange for nothing. A
citation in this file should not be read against v4.0.

The 50 new candidates are grounded the same way as the AWS and Kubernetes ones:
every rule was observed firing from the pinned Trivy 0.74.0 and checkov 3.3.16,
run from the deployed scanner image over `Azure/azure-quickstart-templates`
(sha `17d3abd`, the storage, keyvault, sql and network quickstarts -- 175 ARM
templates and 107 Bicep files). That scan raised **1270 findings across 98
distinct rules**: Trivy 264 across 30, checkov 1006 across 68 (640 `arm`, 366
`bicep`). Measured against it, **809 of 1270 findings (46 of 98 rules) now have
a candidate control.**

Two measurements from that run worth keeping.

**Trivy produced a result for 92 of the 175 ARM templates.** Checked
2026-09-23 rather than left as a worry: the other 84 declare resource types
Trivy has no Azure checks for -- 44 virtual networks, 32 public IPs, 15
application gateways -- and `--debug` reports `[rego] Scanning inputs count=1`
for them, so they are parsed and scanned and match nothing. Exactly one of the
84 declares something checkable, and it is a `vaults/accessPolicies` child
rather than a vault. So this is ordinary coverage, not a silent skip.

What does still hold is why the scanner parses ARM itself rather than widening
a stderr regex: Trivy emits no parse error for ARM at all (multi-iac-spec §4).
checkov reported 8 real `parsing_errors` on the same tree, 4 ARM and 4 Bicep,
which is that path working as intended.

**checkov reports no severity on Azure either.** All 1006 checkov findings carry
`severity: None`, as all 250 Kubernetes ones did. The §5.1 conclusion that a
severity floor is Trivy-only in practice holds unchanged for a second cloud.

#### KICS replaced Trivy on ARM and Bicep, 2026-09-23

A day after the section above was written, the four rules it describes were
dealt with at the root rather than filtered: Trivy stopped scanning ARM, and
KICS took over ARM and Bicep. Trivy keeps Terraform and Kubernetes, where it
is the better of the tools. `docs/multi-iac-spec.md` §6.2 has the comparison
and `docs/trivy-azure-arm-adapter-gap.md` the bug.

**18 new candidates, keyed `kics:<query-uuid>`.** The uuid rather than the
query name, because the name is prose and has been reworded upstream, where
the id is what KICS treats as the rule's identity. The name rides along as
the finding's title so a reviewer and the remediation prompt still get words.
Grounded the same way as everything else here: every id was raised by the
pinned KICS v2.1.20 on `azure-quickstart-templates`, through iac-scanner's
own normalisation. That scan gave **329 findings over 25 queries -- 189 on
ARM and 140 on Bicep**, with a severity on every one.

**Three Trivy mappings came back.** `AZU-0056`, `AZU-0057` and `AZU-0013`
were unmapped the day before for being unsatisfiable on ARM. Trivy no longer
sees ARM, and on Terraform's azurerm resources those rules are correct, so
the mappings are restored and the scanner-side filter is deleted. This is
worth pausing on: the rules were never broken, the pairing of rule and
*input* was. Unmapping them was the right call for the situation and the
wrong one to keep once the situation changed.

**Seven of the 25 KICS queries are unmapped**, and for the reasons the
section below already gives: `Azure Instance Using Basic Authentication`
(31 findings) is the same SSH-keys-vs-password gap in the benchmark;
`SQL Server Database With Alerts Disabled` (27) and `SQL Alert Policy Without
Emails` are Defender and notification settings, which live in the section 3.1
this file deliberately does not vendor; `Website with Client Certificate Auth
Disabled`, `Http20Enabled Disabled`, `AKS With Authorized IP Ranges Disabled`
and `Account Admins Not Notified By Email` have no CIS Azure control at all.

**One control lost its only source.** CIS Azure 4.2 (infrastructure
encryption) was detected on ARM only by Trivy's `AZU-0061`. Neither KICS nor
checkov has an equivalent query for ARM, so 4.2 is now reachable from
Terraform alone. The eval case that exercised it is kept as a labelled
coverage gap rather than deleted, so the hole is recorded where somebody will
trip over it.

#### Four Trivy rules that an ARM template cannot satisfy

Found while building the eval cases, and the reason three of them are
deliberately *not* mapped even though they fire constantly.

`AZU-0056` (blob soft delete), `AZU-0057` (storage logging), `AZU-0058`
(geo-redundant replication) and `AZU-0013` (Key Vault network ACLs) cannot be
cleared by configuring the thing they name.

Measured two ways on 2026-09-23. **Trivy's own `--include-non-failures` over
all 175 templates: `AZU-0057` is 0 PASS / 25 FAIL, `AZU-0058` 0 PASS / 25
FAIL, `AZU-0013` 0 PASS / 13 FAIL.** Not one real template satisfies any of
them. `AZU-0056` does show 7 passes, but every one is a storage account that
declares *nothing* about blobs -- the vacuous case -- and every template that
actually configures `deleteRetentionPolicy` alongside a realistic
`properties` block fails it, including with 365-day retention. So its pass is
not reachable from a failing state by any benign edit, which is the same
practical outcome.

**Why**, from dumping the adapted state a Rego check actually receives: the
ARM adapter populates the fields it reads out of `properties` --
`minimumtlsversion` comes back `TLS1_2`, `enforcehttps` `true` -- and leaves
the rest empty. On a fully hardened template `accountreplicationtype` is
`""` despite `"sku": {"name": "Standard_GRS"}`, and `queueproperties.
enablelogging` is `false` despite a `queueServices` child configuring it.
The adapter does not read `sku` (a sibling of `properties`) or the child
resources. The same intent in Terraform clears all of them, so the checks are
correct and the adapter is not.

*A second earlier claim, also withdrawn: that Trivy "claimed only 92 of the
175 templates" was offered as corroboration. It is not evidence of anything.
The other 84 declare resource types Trivy has no Azure checks for -- 44
virtual networks, 32 public IPs, 15 application gateways -- and `--debug`
confirms they are parsed and scanned. They match nothing because there is
nothing to match.*

*An earlier version of this section said a template using `Standard_LRS`
"escapes" `AZU-0058`. That was read off the failure list, where a check that
was never evaluated looks the same as one that passed. The pass/fail census
above is the right instrument and shows no passes at all.*

`AZU-0058` was never mapped (geo-redundancy is availability, not a CIS
control). The other three were, and were **unmapped again on 2026-09-22**.
The reason is remediation, not tidiness: a mapped finding is drafted, and a
finding that cannot be cleared by any edit to the file would be drafted,
self-checked, failed and redrafted on every run -- spending model calls and
reviewer attention on a fix that cannot exist. Unmapped, they still appear in
the findings list at status `raw`, which is the honest outcome: the scanner
reported something, we are not hiding it, and we are not pretending we can
fix it. §8.1 is untouched.

*Since C11 (2026-12-17) un-mapping a rule no longer keeps its findings from
being drafted: a raw finding is drafted unless its rule is triaged `hygiene`
or `not-fixable`. A rule like these is now triaged `not-fixable` in the
`unmapped` section. These four need nothing: Trivy no longer reads ARM (next
section), and on Terraform they are mapped and fixable.*

Revisit on the next Trivy bump. If the adapter starts reading these
properties, the mappings are four lines.

#### What is not mapped, and why

52 rules, 461 findings. Clustered, they are:

- **No CIS control exists for it.** The largest group. `CKV_AZURE_178`/`1`/`149`
  and `AZU-0039` (123 findings) all want SSH keys rather than password
  authentication on a VM -- v3.0 section 8 has no such control, which is a gap
  in the benchmark rather than a missing mapping. Same for
  `CKV_AZURE_43` (storage account naming, 53) and `CKV_AZURE_216` (Azure
  Firewall DenyIntelMode, 25).
- **Availability, not security.** `CKV_AZURE_206` and `AZU-0058` (74 findings)
  want geo-redundant replication, and `CKV_AZURE_229`/`225` want zone
  redundancy. Real advice, no CIS control, and mapping them to one would be
  force-mapping.
- **A control exists but for a different resource.** `CKV_AZURE_52` (MSSQL TLS,
  16) and `AZU-0026` (generic database minimum TLS, 13) have no MSSQL
  equivalent of 5.3.2, which is MySQL-specific by its own wording. Mapping
  either to 5.3.2 would cite a control about a different service. The two rules
  that *are* explicitly MySQL, `CKV_AZURE_28` and `CKV_AZURE_54`, are mapped to
  5.3.1 and 5.3.2 and were the reason those two controls were vendored.
- **Threat-detection and alerting** (`CKV_AZURE_25`/`26`/`27`, `AZU-0018`/`0023`;
  24 findings) are Defender and notification settings. v3.0 has them in 3.1,
  which is deliberately not vendored: those controls audit the subscription,
  and these rules audit a template's `securityAlertPolicies`. Adjacent, not the
  same claim.
- **AKS, App Gateway, Front Door, ACR and API Management** (~40 findings across
  20 rules) -- services v3.0 does not cover at all.
- **Hygiene** -- Key Vault secret content types (`AZU-0015`, `CKV_AZURE_114`),
  HSM-backed keys (`CKV_AZURE_112`), health checks, DNS endpoint counts.

Closing the first three needs new framework content rather than new mappings,
and that is the judgement call the top of this file describes: a control's
`text` is quoted as ground truth, so writing one is not a mechanical step.

### NIST SP 800-53 Rev. 5, and the unmapped section (added 2026-10-11)

Every section above ends the same way: the tail that stays unmapped is a gap
in the *frameworks*, not in the mappings, and "closing those needs new
framework content". This is that content. One framework rather than one per
cloud, because the gaps were the same kind everywhere -- encryption for
services the CIS benchmarks stop short of, customer-managed keys, log
retention, backups, resource limits, least privilege narrower than `*:*` --
and 800-53 states each of them once, for AWS, Azure, GCP and Kubernetes
alike.

It also removes the objection the AWS section raised against adding control
text: that `text` "will be quoted as ground truth", so writing one is a
judgement call. Nothing here was written. `nist-800-53-r5.json` is generated
from `NIST_SP-800-53_rev5_catalog.json` (release 5.2.0) at the
`usnistgov/oscal-content` commit its `source` pins, each `text` the
control's statement verbatim, with parameters printed as `[Assignment: ...]`
and enhancements titled under their base (`Protection of Information at Rest
| Cryptographic Protection`) the way the publication prints them. Only the 18
controls something cites are included.

**Measured on every external repository** (`external/`, scanned 2026-10-11
from the deployed scanner, 2,636 findings), counting a finding as covered
when it has a candidate:

| repository | findings | before | after |
|---|---|---|---|
| terragoat | 333 | 39% | 75% |
| terraform-aws-vpc | 58 | 71% | 84% |
| kubernetes-goat | 591 | 68% | 83% |
| microservices-demo | 618 | 69% | 77% |
| argocd-example-apps | 832 | 67% | 84% |
| azure-quickstart-templates | 204 | 71% | 84% |
| **total** | **2,636** | **64%** | **81%** |

And on the eval labels, 114 → 131 of 133 pairs (86% → 98%); the two left
are the read-only root filesystem pair below.

114 rules gained candidates. Most take one NIST control; where an existing
precedent fits, the precedent comes first and NIST sits beside it:

- **SC-28(1)** encryption at rest -- Elasticsearch, Neptune, EKS secrets,
  SNS, SQS, EFS. **SC-12** key management -- every "use a CMK" rule, KMS key
  policies, HSM-backed Key Vault keys. **SC-8(1)** in transit -- OpenSearch
  TLS, load-balancer listeners, RDS, and the MSSQL and generic-database TLS
  rules the Azure section could not place.
- **AU-11** log retention; **AU-12** logging turned on (EKS control plane,
  OpenSearch, Neptune, RDS, ELB, GCS, VPC flow logs).
- **CP-9** backups, **CP-10** point-in-time recovery (Aurora backtracking;
  S3 versioning is offered both), **CP-6** a copy in another region
  (S3 cross-region replication, Azure geo-redundant storage), **SC-36**
  spread across zones (RDS Multi-AZ, Azure zone redundancy).
- **SC-6** Kubernetes requests and limits, and Lambda reserved concurrency --
  the largest Kubernetes gap in the section above.
- **AC-6** the cloudsplaining family (`CKV_AWS_286`-`290`), `*` resources,
  any-principal trust, GKE's default node service account, and the RBAC
  rules CIS 2.0 does not number. **AC-3** OpenSearch fine-grained access.
- **RA-5** ECR scan on push; **CM-14** Lambda code signing and GKE Binary
  Authorization; **SA-22** deprecated Lambda runtimes; **SI-2** automatic
  minor upgrades and GKE release channels; **SI-4** SQL threat detection and
  its alert recipients.
- **Precedent rather than NIST:** `docker.sock` is a hostPath, so CIS 5.2.11;
  reading every secret is CIS 5.1.2; `KSV-0046` is wildcard RBAC beside
  `KSV-0044` on 5.1.3; GKE private clusters (on SC-7 alone since 2026-11-03)
  and authorized networks join the
  other public-exposure rules on CNAS-6 (with SC-7); the launch-configuration
  public IP and GKE's metadata server join the instance forms and IMDSv1 on
  CNAS-1.

**What is left, and why it is written down.** 55 rules are in the new
`unmapped` section; on the external scan they are **432 `no-control` and 62
`hygiene` findings, and no `unreviewed` ones**. Over half of the
`no-control` volume is one cluster:

- **High UID/GID** (`KSV-0020`/`0021`, `CKV_K8S_40`; 237 findings). Stricter
  than 5.2.7, and nothing in 800-53 asks for it either.
- **Read-only root filesystem** (`KSV-0014`, `CKV_K8S_22`; 63). SI-14
  (non-persistence) and SI-7 (integrity) were considered and are about
  something else; it stays where the Kubernetes section left it. (Mapped to
  CNAS-1 on 2026-11-03, below.)
- **Deletion protection.** AWS's Security Hub mapping puts RDS.8 under CM-3
  and SC-5(2), but neither control's text mentions deletion, so citing them
  would be citing AWS's mapping rather than the control. Same test for **IAM
  database authentication** (IA-2 asks for unique identification, which
  password users have) and **SSH keys over passwords** (IA-5(1) and (2)
  govern each method and prefer neither).
- Probes, tracing, monitoring granularity and performance settings: real
  advice, not a security control.

Some of the Azure section's "What is not mapped" list is now mapped -- MSSQL
TLS, geo- and zone-redundancy, SQL threat detection -- and the rest is in the
`unmapped` section with the same reasons. Its Azure rules were triaged from
the ids that section records; KICS queries it names without an id are not,
and will show as `unreviewed` until someone keys them.

### Corrected against the mapping-accuracy labels (2026-11-03)

The eval's mapping-accuracy labels (`eval/README.md` § Mapping accuracy)
were drafted without reading this file, and reviewed by Konrad, so they
measured it rather than repeated it. On 28 of their 180 pairs every
candidate here was wrong, or there was none. The 20 rules behind them now
offer what the labels say, by one rule: **a candidate must be right for
every finding its rule can raise.** mapping-agent sees the rule, not the
resource, so it cannot tell the case where a broader control happens to
apply.

| rules | was | now | why |
|---|---|---|---|
| `AWS-0132`, `CKV_AWS_145`: S3 with a customer-managed key | CIS AWS 2.1.1 | NIST SC-12 | AWS encrypts every bucket by default; a missing CMK is who holds the key, which is SC-12, as the other CMK rules already were |
| `CKV_AWS_63`, `_109`, `_110`, `_111`, KICS `022f8938` (data exfiltration) | CIS AWS 1.16 | NIST AC-6 | each fires on policies narrower than `*` on `*`, which is all 1.16 covers |
| `CKV_AWS_88`, `CKV_AWS_130`, `AWS-0009`, `AWS-0164`: public IPs | OWASP CNAS-1 | NIST SC-7 | a boundary question with a specific control; CNAS-1 is for when nothing fits |
| `CKV_AWS_17`, `CKV_AWS_39`, `AWS-0040`, `AWS-0180`: public endpoints and databases | OWASP CNAS-6 | NIST SC-7 | being reachable is not a network access rule that fails to default to deny |
| `CKV_AWS_60`: any principal may assume the role | NIST AC-6 | NIST AC-3 | no authorization is enforced at all, which is AC-3 rather than over-granting |
| KICS `4a1e6b34`: open ingress on any port | CIS AWS 5.2 | NIST SC-7, OWASP CNAS-6 | 5.2 is ports 22 and 3389 only |
| `KSV-0112`: full control of a namespace | CIS Kubernetes 5.1.3 | NIST AC-6 | its check is not stated as a wildcard rule |
| `KSV-0014`, `CKV_K8S_22`: writable root filesystem | none (`no-control`) | OWASP CNAS-1 | still no specific control; the catch-all, a permissive default relied on |

The last row reverses the 2026-09-19 and 2026-10-11 decisions above. Those
weighed CIS 5.6.3 and NIST SI-14 and SI-7 and rejected each, rightly;
neither names CNAS-1, and the labels' rule for it, "only when nothing more
specific fits", is met here and nowhere else in the eval.

On the eval this makes every candidate right for all 180 pairs. That is true
by construction, since the labels are what changed it, so it is not
evidence beyond those pairs. Deployed, the pipeline mapped all 181 labelled
findings to a right control in each of three runs (`eval/README.md`).

**Five more, on rules the eval does not label.** The table above moved rules
away from CNAS-1 and CNAS-6, and 12 rules with no label still offered one of
them. Each was made to fire on a scratch Terraform file and judged by the
same test, from the scanner's own title and description. This review was not
blind: their candidates were known when they were read.

| rules | was | now | why |
|---|---|---|---|
| `CKV_AWS_137` (Elasticsearch outside a VPC), `AWS-0053` (internet-facing load balancer) | OWASP CNAS-6 | NIST SC-7 | being reachable is not a network access rule that fails to default to deny |
| `CKV_GCP_25`, `CKV_GCP_64`, `GCP-0059`: private clusters and nodes | OWASP CNAS-6, NIST SC-7 | NIST SC-7 | the same; and with both offered, the agent could cite the wrong one |

The other seven stay. `CKV_AWS_79`, `CKV_GCP_69` and `AWS-0028`, the instance
metadata rules, stay on CNAS-1: nothing more specific fits, and Trivy's
description of `AWS-0028` says the permissive setting is the default.
`CKV2_AWS_12` stays on CIS 5.3 and CNAS-6, since the default security group
is a network access control that should deny. `CKV_GCP_12`, `CKV_GCP_20` and
`GCP-0061` stay on CNAS-6 and SC-7: network policy and authorized networks
are that kind of rule too, as the EKS allowed-CIDR pair is labelled. The
other 164 rules with no label have not been reviewed.

## Not the corpus: `eval/`

`eval/` is the detection-recall harness for `iac-scanner` (spec §7.1),
not control text. `upload.sh` does not sync it, and nothing at runtime reads
it. See `eval/README.md`.
