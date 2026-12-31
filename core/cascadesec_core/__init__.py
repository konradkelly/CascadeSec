"""CascadeSec's core: the logic every runtime shares (portable-runtime-spec §2).

What makes CascadeSec what it is -- which controls a finding may cite, how a
fix is chained and checked, what a reviewer may approve -- lives here once,
and each runtime (the AWS Lambdas today; the local and portable-hosted ones
later) gives it what it needs. So nothing in this package imports a cloud
SDK, reads the environment, or does I/O of its own: a caller passes a
function what it needs, or, for remediation's loop, the stores, model and
scanner it works through (fixes.Runtime).

The zip-packaged Lambdas that import it carry their own copy, vendored into
the zip by Terraform (§8), so a deploy is still one artifact per function
and the deploy guard (scripts/deploy.py) compares this package with
origin/main like any handler.

  mapping   which controls a finding may be mapped to, and why it stays raw
            when none may
  resources what a file declares: the resources a fix may not silently
            delete, and the inputs a deployer has to supply
  gates     what a drafted fix must get past: suppressions, deletions, and
            the self-check's verdict on a rescan
  chain     how a file's fixes follow one another: the order, the diffs and
            hashes that tie them together, and when one is stale
  drafting  what the model is asked for a fix, and how its answer is read
  remediation  the loop over a file's findings: draft, gate, rescan, record
  cdk       the same for a CDK app, whose fix edits the source
  fixes     what both loops share: the Runtime they run in, and what they
            read and write through it
  records   the RecordStore port, its conditions, and what a guarantee
            means (§3, §4); adapters live in cascadesec_aws and, later,
            the local and portable-hosted runtimes
  blobs     the BlobStore port (§3); adapters live in cascadesec_aws and
            cascadesec_local
  memory    a RecordStore and a BlobStore in memory, the conformance
            suites' reference
"""
