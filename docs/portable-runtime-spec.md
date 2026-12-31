# Portable runtime — spec

CascadeSec runs its whole pipeline on AWS: S3, DynamoDB, Step Functions,
Lambda, Fargate, Secrets Manager, KMS and Cognito. That is a fine way to
host it and a poor requirement to use it. Someone on Azure or GCP, or with
no cloud account, cannot run the agents at all today. The only cloud-free
path planned so far (cli-spec §3) is detection: findings, with no citation
and no fix.

This spec makes the cloud an optional deployment target rather than a
prerequisite, in three runtimes:

| Runtime | Runs where | Who it is for |
|---|---|---|
| **Local** | one process and Docker, on a laptop or in any CI job | anyone; no account, no cloud |
| **AWS** | what exists today, unchanged | this deployment |
| **Portable hosted** | containers, Postgres and S3-compatible storage, on any cloud | a team that wants the GitHub App and a shared dashboard off AWS. **Past 1.0** (§7) |

Written before building, 2026-10-18. Requested by Konrad on 2026-10-18,
after S1 of the CLI's track S showed how thin the AWS layer is. Chosen over
the CLI's remote scans on 2026-10-31 (P9). Phase 1 built and deployed that
day for mapping-agent (§12).

**Status, 2026-10-31.** The local and AWS runtimes are what 1.0 builds
(`docs/completion.md` phase 3). The portable hosted runtime is past 1.0
(P5): nothing of it was built, and §7 stays as the design it would start
from. The ports and the conformance suite are unchanged by that, because
the local runtime needs them too.

**Revised 2026-11-29**, for decisions taken on 2026-11-28 after a second
review (`docs/completion.md` §1). Completion phase 3 builds this runtime
path first (C14): `apply` comes before `serve`, and approves through the
core's review rules until `serve` exists (P7). Mapping becomes a lookup
with no model call (C10), so `run` needs a model only for `--fix`. Bedrock
and Vertex are past 1.0 (P8, C8). §5, §6, §11 and §12 say so.

## 1. How much is actually AWS

Less than the architecture diagram suggests. Measured on `main` on
2026-10-18: the nine components hold about 9,700 lines of Python and about
100 AWS call sites. Everything that makes CascadeSec what it is does not
touch AWS:

- running and normalising three scanners (`scan_directory` since S1)
- mapping to controls among corpus candidates, with the model's answer
  checked against the candidate set
- drafting fixes, chaining them per file, the self-check, suppression and
  deletion gates, assumptions and repository questions
- review rules: prerequisites, reopening dependents, the commit plan

What AWS provides is storage, orchestration, secrets, signing, identity and
a sandbox:

| AWS service | What CascadeSec uses it for | Port (§3) |
|---|---|---|
| S3 | snapshots, corrected files, the corpus, CDK source maps | BlobStore |
| DynamoDB | findings, review events, commit requests, PR metadata | RecordStore |
| Step Functions, Lambda invoke | scan, map, remediate per file; the commit machine | Runner |
| Secrets Manager | the Anthropic key, the webhook secret | Secrets |
| KMS | signing the two GitHub Apps' JWTs | Signer |
| Fargate (ECS) | the CDK, Pulumi and Helm sandbox | SandboxRunner |
| Cognito, API Gateway authorizers | who is calling review-api | Identity |
| EventBridge, CloudWatch | the committer's failure backstop, alarms, metrics | (hosted only) |

The four Lambda-to-Lambda calls are part of the orchestration, not the
logic: remediation-agent calls iac-scanner for the self-check (twice) and
context-agent for repository questions, and review-api hands a commit
request to github-committer.

## 2. The rule

**One core, many adapters.** The logic above becomes a Python package,
`cascadesec_core`, that imports no cloud SDK. Each runtime is a thin layer
that gives the core its ports. The AWS Lambdas become those thin layers:
each handler parses its event, builds the AWS adapters, and calls the core.

That is the same move S1 made for the scanner, applied to the rest. It is
also what keeps three runtimes from becoming three products: a rule lives
in the core once, and the runtimes cannot disagree about it, in the same
way the CLI and the dashboard cannot (cli-spec §10).

What the rule forbids: an adapter that decides anything. A store stores,
a runner runs. If a runtime needs different behaviour, that is a parameter
the core takes, not a branch in an adapter.

## 3. Ports

Small and specific to what the code does now. None is a general framework.

**BlobStore.** `get(key)`, `get_range(key, max_bytes)`, `put(key, bytes)`,
`list(prefix)`, `delete(key)`. Keys keep their current layout (`scans/<pr>/`,
`fixes/<pr>/<finding>/<file>`, `corpus/`). Adapters: S3; a directory;
anything S3-compatible (GCS's interoperability API, Azure via a gateway,
MinIO, R2), which is one adapter, not one per cloud.

**Built 2026-12-28** (`core/cascadesec_core/blobs.py`), with what the call
sites and the second store showed the sketch lacked:

- **A missing key raises `NotFound`**, from `get` and `get_range`. Only S3's
  own "no such key" becomes one. To a role that may not list the bucket, S3
  answers AccessDenied for a missing key, and that is raised as it is, so a
  call site that handles a missing file needs `s3:ListBucket` on the bucket,
  with no `s3:prefix` condition, since a read sends no prefix. Four handlers
  that catch `NoSuchKey` were found without it on 2026-12-29, and review-api
  answered 500 for a missing file. remediation-agent needs it when it moves.
- **`get_range` returns the first `max_bytes` bytes**, and nothing for an
  empty blob, which S3 calls an unsatisfiable range. A caller that refuses
  a file over a limit asks for one byte more, instead of a separate size
  request.
- **`list` takes a string prefix**, as S3 does: `scans/gh-1` also matches
  `scans/gh-12/`. It returns every page, sorted.
- **A key with an empty, `.` or `..` segment is refused by every store**, so
  none can walk out of its directory.
- **Content types are not carried.** Seven of today's writes set one, and no
  handler reads it back.
- **The directory store** (`core/cascadesec_local/`) writes `Main.tf` as
  `%4Dain.tf` and marks directory names with `+`. Windows and macOS would
  otherwise keep `Main.tf` and `main.tf` as one file, and no filesystem
  holds `a` beside `a/b`. A write is moved into place whole.

**RecordStore.** The item model stays exactly as it is: items keyed by `pk`
and `sk`, with the same attribute names and shapes, so the dashboard and
every reader are unchanged. The operations are the ones the code uses
today, made explicit instead of written as DynamoDB expression strings:

```
get(pk, sk) -> item | None
query(pk, sk_prefix) -> [item]              sorted by sk, exhausted (no pages)
put(item, unless_exists=False)              unless_exists -> Conflict
update(pk, sk, set={}, set_if_absent={}, remove=[], condition=None) -> item
    condition: StatusIs(...) | StatusIn(...) | Exists(attr) | Absent()
               | AbsentOr(StatusIn(...))      a failed condition -> Conflict
```

**Built 2026-10-31** (`core/cascadesec_core/records.py`), with what the
call sites showed the sketch lacked:

- **`Missing(attr)`**, for G2's `attribute_not_exists(no_longer_detected)`.
  `Absent()` is about the item, so the sketch had no way to say "this
  attribute".
- **An update creates the item when there is none**, as DynamoDB's does. The
  scanner's `_write_findings` relies on it. A condition on a missing item
  fails without creating it.
- **A `set` key may be a path into a map** (`proposed_fix.committed`, review-api's
  `proposed_fix.stale_reason`). A path under a missing map raises
  `PathError`, as DynamoDB refuses it.
- **`query` takes an optional `attributes` list**, because the scanner projects a
  large partition. Filters stay with the caller: DynamoDB applies them after
  reading, so filtering in Python costs the same reads.
- **Numbers are `int` or `float`** at the port. The DynamoDB adapter keeps
  `Decimal` to itself, so each call site that uses `Decimal` (review-api's
  encoder among them) is checked when it moves.
- **Each condition states its meaning as `holds(item)`.** The memory store
  evaluates that under one lock, and SQLite and Postgres will evaluate it
  inside their transaction. The DynamoDB adapter (`core/cascadesec_aws/`)
  writes the expression the condition replaced.

The 39 record call sites (`get_item`, `query`, `put_item`, `update_item`) move from boto3
expressions to this API, beside the 40 S3 call sites that move to BlobStore. The DynamoDB
adapter turns each call back into the expression it replaced, so the AWS
runtime's writes are the same writes. SQLite and Postgres hold one table,
`(pk TEXT, sk TEXT, item JSON, PRIMARY KEY (pk, sk))`, and do conditional
updates in a transaction: SQLite with `BEGIN IMMEDIATE`, Postgres with
`SELECT ... FOR UPDATE`.

**Runner.** Runs the pipeline for one scan: scan, then map, then remediate
each file. The AWS runner is the existing state machines, unchanged. The
in-process runner is a loop. Lambda's time budget, which is why mapping and
remediation yield and resume (`remaining`, `resume_from`), becomes a
parameter: unlimited in-process, so the loop never yields. The yield path
stays in the core and stays tested, because AWS still needs it.

**Secrets.** `get(name)`. Secrets Manager; an environment variable; the OS
keyring (as the CLI's session already uses, cli-spec §11.1).

**Signer.** Signs a GitHub App JWT. KMS today. A PEM file or an HSM-backed
key elsewhere. Only the hosted runtimes need it: local mode has no GitHub
App.

**SandboxRunner.** Runs a CDK, Pulumi or Helm job in its two phases (fetch
with network, execute without), as sandbox-spec defines them. Fargate
today; `docker run` locally, which is cli-spec §3.5's stage 2 and 3, so
that work is not done twice.

**Identity.** Who is calling the review API, and their groups. API
Gateway's authorizers today. The portable server verifies an OIDC JWT
itself, against any issuer (Cognito is one; so are Entra ID, Google,
Keycloak and Auth0). Local mode has one user and binds to localhost.

## 4. What must stay true in every store

DynamoDB's conditional writes carry guarantees the review process depends
on. Each one becomes a test in a **conformance suite** that every
RecordStore adapter must pass. An adapter that fails one is not an adapter.

| # | Guarantee | Where today |
|---|---|---|
| G1 | A rescan keeps review state: status, mappings, the fix and created_at are written only if absent | iac-scanner `_write_findings` (`if_not_exists`) |
| G2 | A finding is marked no-longer-detected once; a later scan cannot move the date | iac-scanner (`attribute_not_exists(no_longer_detected)`) |
| G3 | A fix is reopened only if its status is still what was read | remediation-agent `_conditional_reopen` (`status = :was`) |
| G4 | One commit request per id | review-api `_post_commit`, committer click path (`attribute_not_exists(sk)`) |
| G5 | The committer claims a request exactly once | committer `commit` (`requested` → `committing`) |
| G6 | A finished request is never overwritten by a late finisher or the failure backstop | committer `_finish`, backstop (`status = committing`, `IN (requested, committing)`) |
| G7 | A click's approval resolves only a fix that was proposed or resolved | committer click path (`status IN (...)`) |
| G8 | `committed` is recorded only on a record that has a fix | committer `record_commit` (`attribute_exists(proposed_fix)`) |
| G9 | A query returns every item under a key prefix, sorted by sk, however many | every `_query_all` |

G9 matters more than it looks: the latest review event, found by sorting on
`sk`, is what decides whether a prerequisite is satisfied
(review-api `_unmet_prerequisites`).

The suite runs in CI against SQLite and against DynamoDB Local, so the AWS
adapter is held to it too. Postgres joins it with the hosted runtime, which
is past 1.0 (§7).

## 5. The local runtime

```
cascadesec run ./infra                    scan and map: findings with cited controls
cascadesec run ./infra --fix              ...and draft self-checked fixes
cascadesec apply                          approve fixes and write them into the working tree
cascadesec serve                          the review API and dashboard on localhost
cascadesec findings / show / approve ...  the existing review commands, against it
```

- **State** lives in the user's state directory, under one folder per
  project (`$XDG_STATE_HOME/cascadesec/<project>/`, `%LOCALAPPDATA%` on
  Windows): `records.sqlite` and `blobs/`. Never in the repository, which
  would put scan results in git. `--state-dir` overrides.
- **Scanning** is the published scanner image, as cli-spec §3.2 already
  defines it: pinned by digest, `--network none`.
- **Fixes** use the user's own model key (§6), and mapping uses none: once
  it is a lookup (completion C10), a finding's controls are its rule's
  candidates. The cost prompt is `scan.py`'s, and `--fix` without a
  terminal needs `--yes`, as in cli-spec §4.5.
- **The self-check** runs the scanner image again on the corrected file,
  exactly as remediation-agent calls iac-scanner today, but through the
  container instead of a Lambda invoke.
- **Review** keeps one set of rules, in the core. `cascadesec apply` uses
  them first: it approves the fixes it is given, as review-api would,
  before it writes anything (completion C14). `cascadesec serve` follows:
  it runs the review API over the local store, bound to 127.0.0.1, with no
  sign-in, and serves the dashboard's static build. The CLI's review
  commands already speak to "a deployment" (cli-spec §10); this is one
  more, so no review command is written twice.
- **Commit** has no GitHub App locally. `cascadesec apply` writes each
  file's approved chain tip into the working tree, only after confirming
  its root diff applies to the local file, as cli-spec §4.5's `--apply`
  defines, and the person commits.

**Network, said plainly.** Detection-only local mode (`cascadesec scan`,
cli-spec §3) sends nothing anywhere, and still runs under `--network none`.
`run` alone sends nothing either, once its mapping is a lookup (C10).
`run --fix` does not have that property: it sends the finding, its
controls, and the file being fixed to the model provider. The help text
and the first-run prompt say so, and say which provider.

## 6. The model

The Anthropic SDK reaches Claude directly or through a cloud's model
service, so the model follows the runtime rather than tying it to one
cloud: the Anthropic API by default, and Amazon Bedrock or Google Vertex AI
where a team must keep traffic inside its cloud account. That choice is
configuration, read by the core's one client factory. It is not a fork in
the agents. Bedrock and Vertex are past 1.0 (P8): the Anthropic API is the
one tested provider.

The model id is configuration too, as `ANTHROPIC_MODEL` is in the Lambdas
today. Providers name models differently, so the setting is per provider.

## 7. Portable hosted

**Past 1.0, decided 2026-10-31** (P5, `docs/completion.md` §4). It would be
a second production deployment that nobody runs, and it doubles what has to
be deployed and tested. None of it was built. What follows is kept as the
design to start from if it is reopened.

The AWS deployment, rebuilt from containers anyone can run:

- **One server image**: the review API, the GitHub App endpoints, and a
  worker running the in-process Runner off a job queue. A table in Postgres
  is enough for the queue at this scale (`SELECT ... FOR UPDATE SKIP
  LOCKED`); a broker is not needed.
- **Postgres** for records, **S3-compatible storage** for blobs, **OIDC**
  for identity, a **PEM or HSM** key for the Apps, and a **container
  runtime** for the sandbox.
- **One recipe proven** on one non-AWS platform, Cloud Run or Azure
  Container Apps, chosen when this phase starts. Other platforms follow
  from the same image.

**No native adapter per cloud** (Cosmos DB, Azure Blob's own API, Durable
Functions, Workflows) unless a user needs one. Each would add a second
implementation of something the portable stack already does on that cloud,
and every one of §4's guarantees would need proving again in each.

## 8. Packaging

The change most likely to cause trouble, so it goes first and alone.

Today each zip-packaged Lambda is one file: Terraform zips `handler.py`
(`archive_file` with `source_file`). A shared `cascadesec_core` cannot ship
that way. The options:

| Option | For | Against |
|---|---|---|
| A Lambda layer holding `cascadesec_core` | one artifact; handlers stay small | a layer version to keep in step with each handler |
| **Each zip built from a directory with the core vendored in** | each function's code is self-contained; a deploy is one artifact per function | the build copies the core into every zip |
| Container images for every function | same packaging as iac-scanner | slower cold starts; a registry push per change |

**Proposed: vendor the core into each zip** (`archive_file` with
`source_dir` over a build directory), because it keeps one artifact per
function and the deploy guard's code check (`scripts/deploy.py`) can still
compare what ships against `origin/main`. iac-scanner already ships as an
image and gets the core in its `COPY`.

This is also when mapping-agent's `_unmapped_reason` gets its shared home
(cli-spec §13, S1).

**Built 2026-10-31, for mapping-agent.**

- **The core** lives in `core/cascadesec_core/`. Its first module,
  `mapping.py`, holds `candidates_for`, `unmapped_reason` and their two
  constants, moved out of mapping-agent unchanged. The handler imports them
  under its old names, so its 34 tests pass unchanged. A `conftest.py`
  puts the core on their path, where the zip puts it. iac-scanner's
  `local_main.py` keeps its copies until the scanner image ships the core.
  `corpus/test_corpus.py` now holds those copies to the core, and fails if
  mapping-agent defines its own again.
- **The zip** is built with `source_dir` from `build/mapping-agent/`,
  which `scripts/deploy.py` assembles before every plan from the files it
  compares with `origin/main`. Terraform's `source` blocks would have
  needed no build directory, but they write each entry with no file mode at
  all (a DOS entry, attributes 0), and ignore `output_file_mode`. Lambda
  documents only that it needs 644 on code and enforces the modes a zip
  gives, so what it does with no mode would have been found out in
  production. `source_dir` with `output_file_mode = "0644"` writes Unix
  entries at 0644, the same on Windows and Linux.
- **Two guards on the build directory:**
  - a precondition on the `archive_file` refuses to plan unless the
    directory holds exactly the handler and the core's files, byte for byte.
    A missing directory and a stale one were both refused.
  - the deploy guard compares the core like a handler, and names a core file
    that `origin/main` has and the working tree lacks, since Terraform's
    list of the core's files would just be shorter.

remediation-agent's zip is built the same way since 2026-12-30, when it
first imported the core, and carries `cascadesec_aws` too since its loop
runs on the ports. `VENDORED_CORE` in `scripts/deploy.py` says which
packages each zip takes. The other five stay single files until each one does
(phase 3): moving them now would change their code hashes for nothing.

## 9. What changes elsewhere

- **cli-spec, track S.** S3 (`local_main.py`, GHCR) and S4 (local scan)
  stand as written: they are this runtime's scan stage, and detection-only
  stays the fully offline mode. S5 and S6 are unaffected. **S7 (`scan-api`,
  remote scans) and phase M drop in priority**, because a CI job can run
  the full pipeline itself with its own key. They are still wanted for teams
  that keep the key and the cost on a shared deployment.
- **sandbox-spec.** The two phases, network rules and output formats are
  the SandboxRunner contract, unchanged; this spec adds a Docker
  implementation beside Fargate.
- **The deploy guard.** Unchanged. It packages directories instead of
  files after §8, and its code check moves with them.

## 10. Risks

- **The refactor's size.** About 9,700 lines move behind ports. Mitigated
  by doing it one component at a time, with each component's existing tests
  unchanged and, where they exist, side-by-side runs of old against new (as
  S1 and S2 did over the 90 eval cases).
- **A guarantee lost in translation.** A store that skips a condition
  passes every happy-path test and corrupts review state under concurrency.
  That is what §4's conformance suite is for, including DynamoDB Local, so
  the AWS adapter is checked as hard as the new ones.
- **Drift between runtimes.** Kept out by §2: decisions live in the core.
  An adapter PR that adds an `if` about findings is the warning sign.
- **Local cost.** `--fix` spends the user's money on their key. The prompt
  states the estimate, as `scan.py` does.
- **Code leaving the machine.** `run --fix` sends code to the model
  provider. §5's plain statement is a requirement, not a nicety.

## 11. Decisions

| # | Decision | Outcome |
|---|---|---|
| P1 | Local runtime before any other cloud | Proposed: it serves every user, with no hosting |
| P2 | One `cascadesec_core`, cloud SDKs only in adapters (§2) | Proposed |
| P3 | RecordStore keeps the pk/sk item model; explicit operations replace expression strings (§3) | Proposed: readers and the dashboard unchanged |
| P4 | §4's conformance suite gates every RecordStore adapter, DynamoDB's included | Proposed |
| P5 | Portable hosted on containers, Postgres and S3-compatible storage, not per-cloud native adapters (§7) | **Past 1.0**, 2026-10-31 (Konrad, `docs/completion.md` C7). The design stands if it is reopened |
| P6 | Vendor the core into each Lambda zip (§8) | Built 2026-10-31 for mapping-agent, from a build directory the deploy guard assembles, and 2026-12-30 for remediation-agent |
| P7 | Local review through `cascadesec serve` and the existing commands, not a second review path (§5) | **Revised 2026-11-28** (Konrad, `docs/completion.md` C14): `cascadesec apply` comes first and approves through the core's review rules, so no rule is written twice; `serve` and the existing commands follow it |
| P8 | Model provider is configuration: Anthropic API, Bedrock or Vertex (§6) | **Past 1.0** for Bedrock and Vertex, 2026-11-28 (Konrad, `docs/completion.md` C8): configuration only, never tested. The design stands if it is reopened |
| P9 | Lower S7 and phase M's priority (§9) | Accepted 2026-10-31 (Konrad): this runtime before the CLI's remote scans |

## 12. Build order

Each phase leaves the AWS runtime working and deployed.

1. **Packaging (§8).** Build zips from directories, with mapping-agent
   first (474 lines, the smallest agent). Its tests pass unchanged, and the
   deploy guard's plan shows only the code hash changing. **Built and
   deployed 2026-10-31.**

   Planned against the deployed state, it was identical to a plan of `main`
   except for mapping-agent's code hash: the same 9 updates, 0 destroys.
   The other 8 updates were already waiting, because nothing has been
   applied since 2026-10-17:
   - five Lambdas whose deployed code matches `main` apart from CRLF line
     endings, zipped from a Windows checkout;
   - the scanner image moving to the 2026-10-29 publish;
   - two IAM policies Terraform cannot read until those Lambdas update,
     because they list the functions' ARNs, which an update does not
     change.

   Deployed mapping-agent was also not `main`'s: it predates S4's pure
   `_unmapped_reason`, with the same behaviour.
2. **Ports and the conformance suite.** BlobStore and RecordStore, their AWS
   adapters, and §4's suite passing on DynamoDB Local. Call sites move to
   the ports one component at a time, each behind its existing tests.
   **RecordStore built 2026-10-31.**
   - **The suite:** `core/tests/test_records_conformance.py` covers G1-G9,
     each written as the operation that depends on it, plus the semantics
     those rest on. It runs on a memory store and on DynamoDB Local
     (2.6.1), 40 passing, with CI's `core` job refusing to skip DynamoDB.
     G5 races 8 clients for one claim, and G9 pages past DynamoDB's 1 MB.
   - **Checked against broken stores:** the suite failed 10 tests on a
     store that ignored conditions (memory and DynamoDB each), 2 on one
     that returned only a query's first page, and 1 on a `set_if_absent`
     that overwrote.

   **BlobStore built 2026-12-28**, on S3 and in a directory, which phase 4
   had listed.
   - **The suite:** `core/tests/test_blobs_conformance.py` runs on a memory
     store, a directory and S3, with moto standing in for S3 in process.
     `test_blob_adapters.py` holds what only one adapter does. A second CI
     job runs both files on Windows.
   - **Checked against broken stores:** each of 14 faults, among them a
     listing's first page only, a range one byte long and a write in place,
     fails at least one test.
   - **Not run against S3 itself.** moto is a copy of its behaviour, and the
     first component to move is the first real use.
   - **Next:** call sites move, component by component, starting with
     remediation (phase 3).
     mapping-agent, which already carries the core, has nothing to move:
     it loses its model call instead (`docs/completion.md` C10).
3. **The core.** Logic moves out of the handlers into `cascadesec_core`,
   component by component: remediation, then review. The handlers shrink
   to adapters. Mapping is a lookup by then and has nothing to move, and
   the scanner's write path moves with phase 5, which writes findings
   through it (completion C10, C14). Until 2026-11-28 the order was
   mapping, the write path, remediation, then review.

   **Remediation's decisions moved 2026-12-30**, the first of two parts:
   - **What moved:** 43 functions and constants, into `resources.py` (what a
     file declares), `gates.py` (suppressions, deletions, the self-check's
     verdict) and `chain.py` (order, diffs, hashes, staleness). They take
     what they need as arguments and do no I/O.
   - **Checked:** each is the same code as before but for its name, by
     comparing the two syntax trees, and the handler's 199 tests passed
     before any of them was edited. The copies github-gateway, review-api,
     github-committer and iac-scanner keep are now held to the core's.

   **The drafting loop followed**, the second part, also built 2026-12-30:
   - **What moved:** the loop over a file's findings (`remediation.py`), the
     same for a CDK app (`cdk.py`), the prompts and the answer's schema
     (`drafting.py`), and every read and write (`fixes.py`). The handler
     keeps the AWS side: its stores, the scanner and context-agent invokes,
     the Anthropic client, the metrics and the clock.
   - **What a runtime gives it:** `fixes.Runtime`, which holds the two
     stores, `draft`, `scan`, `ask` and the time left. `ask` may be absent:
     a question then stays unanswered and holds the fix. These are plain
     functions, not §3's ports yet.
   - **Checked:** the deployed handler and the new one ran side by side in
     moto over real findings, with a scripted model and scanner that
     misbehave at random, and agreed on every result, record, file, prompt,
     metric and log line. `core/tests/test_remediation.py` runs the loop on
     the memory stores with no AWS.
   - **Two differences, both meant.** Line numbers in a prompt read
     `[18, 18]`, where DynamoDB's own type had them as
     `[Decimal('18'), Decimal('18')]`. And only a missing file counts as
     missing on the CDK path, where any S3 error did, so the role may now
     list the bucket.
   - **Next:** review's rules.
4. **Local stores.** SQLite and directory adapters pass the same suite. The
   directory one was built with phase 2, 2026-12-28.
5. **`cascadesec run`.** In-process Runner, scan and map by lookup, with the
   scanner's write path moved to the core; then `--fix`, with the
   self-check through the scanner image.
6. **Local review.** `cascadesec apply`, approving through the core's
   review rules, then `cascadesec serve` (P7, as revised).
7. **Portable hosted.** Server image, Postgres adapter, OIDC, one recipe on
   one platform. **Past 1.0** (§7).
8. **Native adapters**, only when someone needs one. **Past 1.0** (§7).

Phases 1 to 4 change no behaviour anywhere and can interleave with track
S. Phase 5 is the first thing a user can run. Phases 2 to 6 are
`docs/completion.md` phase 3, which adds two ordering rules: remediation's
call sites move only after completion phase 2's fix-quality subset exists,
so the move can be measured before and after; and `serve` comes last,
after the quickstart (C14).
