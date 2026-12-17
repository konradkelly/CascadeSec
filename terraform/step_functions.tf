# The pipeline: scan -> map -> remediate, as one Step Functions execution per
# PR (spec §4.4 steps 3-5; §8.2 item 5). Until this existed no stage triggered
# the next -- scripts/scan.py made three synchronous invokes in a row, and
# remediation-agent looped over every finding in one 900s invocation.
#
# Step Functions rather than the DynamoDB stream §4.4 also allows, for three
# reasons that are all the same reason. Remediation is chained per file: each
# fix is drafted on the previous verified one, so the unit of fan-out is the
# *file*, and within a file the order matters. A stream delivers per-item
# events with no per-file ordering, no bounded concurrency, and no "this PR
# is done" -- and it would fire on every status write review-api makes, too.
# A Map state over files gives all three, plus an execution you can open in
# the console and see where a PR got to.
#
# Standard, not Express: an execution runs for as long as remediation takes,
# which is minutes per file, and Express caps at five.
#
# Input:  { "pr_id": "...", "s3_prefix": "scans/<pr_id>/", "remediate": true }
#         remediate is optional; false stops after map. There is no type
#         parameter: the scanner reports what it finds, per file.
#         A GitHub run (v3, docs/ci-integration-spec.md §2) adds a "github"
#         object -- installation, repository, PR, head sha, trigger -- and
#         with it four states around the unchanged stages: Fetch and
#         RecordPullRequest before Scan, SelectFiles before Remediate, Report
#         at the end. Without it (scripts/scan.py) the execution is what it
#         always was.
#         A GitHub run whose fetch found CDK apps the sandbox may run adds
#         Synthesize before Scan: one sandbox-run execution per app
#         (docs/sandbox-spec.md §7, Detection), whose templates land in the
#         scan prefix for Scan to read like any other file.
# Output: the input plus "scan" (finding_count, scan_errors, preserved_count,
#         no_longer_detected_count), "map"
#         (mapped_count, skipped_count, error_count, files) and "remediation" (one entry
#         per file, remediation-agent's final counts for it).

locals {
  pipeline_name = "${var.project}-${var.environment}-pipeline"

  # Errors the Lambda integration raises for reasons that have nothing to do
  # with the function's code: throttling, a transient service fault, a
  # dropped connection. Worth a retry. A function's own exception (a
  # ScannerError, a KeyError) surfaces under its own name and is not in this
  # list -- retrying it would just fail the same way, and for remediation it
  # would spend model calls doing so.
  lambda_transient_errors = [
    "Lambda.ServiceException",
    "Lambda.AWSLambdaException",
    "Lambda.SdkClientException",
    "Lambda.TooManyRequestsException",
  ]
  transient_retry = {
    ErrorEquals     = local.lambda_transient_errors
    IntervalSeconds = 5
    MaxAttempts     = 3
    BackoffRate     = 2
  }

  # terraform/sandbox's state machine, named by that root's convention
  # rather than read from its state: the two roots are applied separately,
  # and the sandbox is switched off while idle. Called only when
  # var.cdk_synthesis is on; when the sandbox is down, its dispatch answers
  # "unavailable" at once and the check run says so.
  sandbox_run_name = "${var.project}-${var.environment}-sandbox-run"
  sandbox_run_arn  = "arn:aws:states:${var.aws_region}:${data.aws_caller_identity.current.account_id}:stateMachine:${local.sandbox_run_name}"
  # Per phase: install, then synth. Measured locally on the probe app at
  # 69s and 12s; the rest is the room a real app's install needs.
  synth_phase_timeout_seconds = 600

  pipeline_definition = {
    Comment = "IaCPosture pipeline: scan an IaC snapshot, map findings to controls, remediate one file at a time; on a GitHub run, fetch the PR head first and report back to it last."
    StartAt = "FromGitHub"
    States = {
      FromGitHub = {
        Type = "Choice"
        Choices = [
          { Variable = "$.github", IsPresent = true, Next = "Fetch" },
        ]
        Default = "ManualRun"
      }

      # scan.py uploaded the snapshot itself. $.fetch exists on every path so
      # later states can read it without a Choice of their own; a null
      # changed_files tells mapping-agent to map everything, as before v3.
      ManualRun = {
        Type = "Pass"
        Result = {
          status   = "ok", changed_files = null, changed_prefixes = null,
          cdk_runs = [], cdk_skipped = [], allow_empty_scan = false,
        }
        ResultPath = "$.fetch"
        Next       = "NoSynth"
      }

      # Opens the in-progress check run and replaces scans/<pr_id>/ with the
      # PR head. Transient Lambda errors only: a GitHub error here is a
      # failed execution, and the EventBridge backstop completes the check.
      Fetch = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.github_gateway.arn
          Payload = {
            action             = "fetch"
            "pr_id.$"          = "$.pr_id"
            "github.$"         = "$.github"
            "execution_name.$" = "$$.Execution.Name"
          }
        }
        ResultSelector = {
          "status.$"        = "$.Payload.status"
          "check_run_id.$"  = "$.Payload.check_run_id"
          "kept_count.$"    = "$.Payload.kept_count"
          "changed_files.$" = "$.Payload.changed_files"
          "reason.$"        = "$.Payload.reason"
          # CDK (sandbox-spec §9 step 2): the apps to synthesize, the ones
          # not synthesized and why, where a touched app's templates will
          # be, and whether the repository has nothing else to scan.
          "cdk_runs.$"         = "$.Payload.cdk_runs"
          "cdk_skipped.$"      = "$.Payload.cdk_skipped"
          "changed_prefixes.$" = "$.Payload.changed_prefixes"
          "allow_empty_scan.$" = "$.Payload.allow_empty_scan"
        }
        ResultPath = "$.fetch"
        Retry      = [local.transient_retry]
        Next       = "RecordPullRequest"
      }

      # PullRequestMeta (write-back-spec §10): which repository and PR a
      # gh- pr_id is. Nothing else stored maps one back, and review-api has
      # to answer that without calling GitHub. Written here, by the state
      # machine, rather than by fetch: github-gateway parses attacker-shaped
      # tarballs and holds only dynamodb:Query, and giving it a table write
      # is the exposure write-back-spec §4 exists to avoid. Every GitHub run
      # rewrites it, so a renamed repository is picked up on the next push.
      RecordPullRequest = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:putItem"
        Parameters = {
          TableName = aws_dynamodb_table.findings.name
          Item = {
            pk            = { "S.$" = "States.Format('PR#{}', $.pr_id)" }
            sk            = { S = "GITHUB" }
            repository    = { "S.$" = "$.github.repository" }
            repository_id = { "N.$" = "States.Format('{}', $.github.repository_id)" }
            pr_number     = { "N.$" = "States.Format('{}', $.github.pr_number)" }
            updated_at    = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Retry = [{
          ErrorEquals = [
            "DynamoDB.InternalServerErrorException",
            "DynamoDB.ThrottlingException",
            "DynamoDB.ProvisionedThroughputExceededException",
            "DynamoDB.RequestLimitExceededException",
          ]
          IntervalSeconds = 2
          MaxAttempts     = 3
          BackoffRate     = 2
        }]
        Next = "SnapshotUsable"
      }

      # Too large or no IaC at all: say so on the check and scan nothing.
      # A partial snapshot would read as clean for everything it left out.
      SnapshotUsable = {
        Type = "Choice"
        Choices = [
          { Variable = "$.fetch.status", StringEquals = "ok", Next = "SynthWanted" },
        ]
        Default = "Report"
      }

      SynthWanted = {
        Type = "Choice"
        Choices = [
          { Variable = "$.fetch.cdk_runs[0]", IsPresent = true, Next = "Synthesize" },
        ]
        Default = "NoSynth"
      }

      # No app was synthesized. $.synth exists anyway: the Remediate Map
      # hands it to every file, and a path into a missing field fails.
      NoSynth = {
        Type       = "Pass"
        Result     = []
        ResultPath = "$.synth"
        Next       = "Scan"
      }

      # One sandbox run per CDK app. Every outcome is a result, not a
      # failure of this execution: an app that will not synthesize is
      # reported on the check run, and the rest of the repository is
      # scanned regardless. The run writes its templates into the scan
      # prefix itself (sandbox-dispatch's collect), so what comes back here
      # is only a summary, small enough for the state.
      Synthesize = {
        Type           = "Map"
        ItemsPath      = "$.fetch.cdk_runs"
        MaxConcurrency = 2
        ItemSelector = {
          "pr_id.$"       = "$.pr_id"
          "app_dir.$"     = "$$.Map.Item.Value.app_dir"
          "project_key.$" = "$$.Map.Item.Value.project_key"
        }
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "SynthesizeApp"
          States = {
            SynthesizeApp = {
              Type     = "Task"
              Resource = "arn:aws:states:::states:startExecution.sync:2"
              Parameters = {
                StateMachineArn = local.sandbox_run_arn
                Input = {
                  kind            = "cdk-synth"
                  phases          = ["fetch", "execute"]
                  timeout_seconds = local.synth_phase_timeout_seconds
                  "pr_id.$"       = "$.pr_id"
                  "app_dir.$"     = "$.app_dir"
                  "project_key.$" = "$.project_key"
                  # Links the child to this execution in the console.
                  "AWS_STEP_FUNCTIONS_STARTED_BY_EXECUTION_ID.$" = "$$.Execution.Id"
                }
              }
              # Both phases at their limit, plus the starts and Collect.
              TimeoutSeconds = 2 * local.synth_phase_timeout_seconds + 300
              OutputPath     = "$.Output.synth"
              Retry = [{
                ErrorEquals     = ["StepFunctions.ExecutionLimitExceededException", "StepFunctions.SdkClientException"]
                IntervalSeconds = 5
                MaxAttempts     = 3
                BackoffRate     = 2
              }]
              Catch = [{
                ErrorEquals = ["States.ALL"]
                ResultPath  = "$.error"
                Next        = "SynthFailed"
              }]
              End = true
            }
            SynthFailed = {
              Type = "Pass"
              Parameters = {
                "app_dir.$" = "$.app_dir"
                status      = "error"
                stage       = null
                "reason.$"  = "$.error.Error"
                templates   = []
                stacks      = []
              }
              End = true
            }
          }
        }
        ResultPath = "$.synth"
        Next       = "Scan"
      }

      Scan = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.iac_scanner.arn
          Payload = {
            "pr_id.$"     = "$.pr_id"
            "s3_prefix.$" = "$.s3_prefix"
            persist       = true
            # A repository that is only a CDK app scans nothing if its
            # synth failed, and the check run says why (github-gateway).
            "allow_empty.$" = "$.fetch.allow_empty_scan"
            # Counts only. The findings are in DynamoDB already, and the
            # ResultSelector below cannot help: a task result is checked
            # against the 256KB limit before it is selected from, and a whole
            # repository's findings exceed it (PugetScope, 2026-09-25).
            return_findings = false
          }
        }
        ResultSelector = {
          "finding_count.$"            = "$.Payload.finding_count"
          "scan_errors.$"              = "$.Payload.scan_errors"
          "preserved_count.$"          = "$.Payload.preserved_count"
          "no_longer_detected_count.$" = "$.Payload.no_longer_detected_count"
        }
        ResultPath = "$.scan"
        Retry = [
          local.transient_retry,
          # Lambda.Unknown is how a function timeout arrives. For the scanner
          # that is almost always a cold start -- checkov's import alone is
          # 50-100s -- and the retry lands on a warm container. Once: a scan
          # that times out warm is a snapshot too big for the function.
          {
            ErrorEquals     = ["Lambda.Unknown"]
            IntervalSeconds = 10
            MaxAttempts     = 1
          },
        ]
        Next = "StartMapping"
      }

      # mapping-agent makes one write per finding and yields before its
      # timeout with `remaining` > 0 (see its module docstring), carrying
      # mapped_count and files forward on the next event. The first pass
      # needs something to carry, so $.map starts at zero.
      StartMapping = {
        Type       = "Pass"
        Result     = { mapped_count = 0, files = [], remaining = 0 }
        ResultPath = "$.map"
        Next       = "MapToControls"
      }

      MapToControls = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.mapping_agent.arn
          Payload = {
            "pr_id.$"        = "$.pr_id"
            "mapped_count.$" = "$.map.mapped_count"
            "files.$"        = "$.map.files"
            # null on a manual run (map everything); the PR's changed IaC
            # files on a GitHub run (spec §6.1).
            "only_files.$" = "$.fetch.changed_files"
            # The templates of CDK apps the PR touches, by where they are:
            # they did not exist to be changed (sandbox-spec §9 step 2).
            "only_prefixes.$" = "$.fetch.changed_prefixes"
          }
        }
        ResultSelector = {
          "mapped_count.$"  = "$.Payload.mapped_count"
          "skipped_count.$" = "$.Payload.skipped_count"
          "error_count.$"   = "$.Payload.error_count"
          "files.$"         = "$.Payload.files"
          "remaining.$"     = "$.Payload.remaining"
        }
        ResultPath = "$.map"
        # Transient errors only. A timeout is not retried, for the same
        # reason as RemediateFile: the handler yields so it never happens,
        # and a retry after it did would re-run the same pass.
        Retry = [local.transient_retry]
        Next  = "MoreToMap"
      }

      MoreToMap = {
        Type = "Choice"
        Choices = [
          {
            Variable           = "$.map.remaining"
            NumericGreaterThan = 0
            Next               = "MapToControls"
          },
        ]
        Default = "ShouldRemediate"
      }

      # Remediation is the stage that costs money -- a model call and a
      # self-check scan per finding -- so the input can opt out of it, and
      # there is no point entering the Map with nothing to iterate.
      ShouldRemediate = {
        Type = "Choice"
        Choices = [
          {
            And = [
              { Variable = "$.remediate", IsPresent = true },
              { Variable = "$.remediate", BooleanEquals = false },
            ]
            Next = "SkipRemediation"
          },
          { Variable = "$.github", IsPresent = true, Next = "SelectFiles" },
        ]
        Default = "AnyFilesToRemediate"
      }

      # A Draft fixes run follows the push that mapped everything, so this
      # pass mapped nothing and $.map.files is empty. The files to remediate
      # are the changed ones still holding a finding that awaits a fix
      # (C11: mapped, or raw on a rule not triaged out); the gateway reads
      # them from the table and returns $.map with only `files` replaced.
      SelectFiles = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.github_gateway.arn
          Payload = {
            action            = "select_files"
            "pr_id.$"         = "$.pr_id"
            "changed_files.$" = "$.fetch.changed_files"
            "map.$"           = "$.map"
          }
        }
        ResultSelector = {
          "mapped_count.$"  = "$.Payload.mapped_count"
          "skipped_count.$" = "$.Payload.skipped_count"
          "error_count.$"   = "$.Payload.error_count"
          "files.$"         = "$.Payload.files"
          "remaining.$"     = "$.Payload.remaining"
        }
        ResultPath = "$.map"
        Retry      = [local.transient_retry]
        Next       = "AnyFilesToRemediate"
      }

      # Was mapped_count == 0. The same test on the manual path -- a file is
      # listed only once a finding on it awaits a fix -- and the right one
      # after SelectFiles, which lists files without mapping anything.
      AnyFilesToRemediate = {
        Type = "Choice"
        Choices = [
          { Variable = "$.map.files[0]", IsPresent = false, Next = "SkipRemediation" },
        ]
        Default = "Remediate"
      }

      SkipRemediation = {
        Type       = "Pass"
        Result     = []
        ResultPath = "$.remediation"
        Next       = "ReportIfGitHub"
      }

      # One iteration per file. Files are independent of each other -- a fix
      # only ever edits the file its finding is in -- so they can run in
      # parallel; findings within a file cannot, which is why the iteration
      # is the file and the loop over its findings stays inside the handler.
      Remediate = {
        Type           = "Map"
        ItemsPath      = "$.map.files"
        MaxConcurrency = var.remediation_concurrency
        ItemSelector = {
          "pr_id.$" = "$.pr_id"
          "file.$"  = "$$.Map.Item.Value"
          # For a CDK app's source file: which run synthesized the app, and
          # its project, so a fix can be re-synthesized on that run's
          # dependencies (docs/sandbox-spec.md §9 step 3). Unused otherwise.
          "synth.$"    = "$.synth"
          "cdk_runs.$" = "$.fetch.cdk_runs"
        }
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "RemediateFile"
          States = {
            # The whole state is the payload, and the whole reply is the next
            # state: remediation-agent's output is a continuation token. On
            # the first pass that is {pr_id, file}; after a yield it is that
            # plus the counts so far, `remaining`, and `resume_from`.
            RemediateFile = {
              Type     = "Task"
              Resource = "arn:aws:states:::lambda:invoke"
              Parameters = {
                FunctionName = aws_lambda_function.remediation_agent.arn
                "Payload.$"  = "$"
              }
              OutputPath = "$.Payload"
              # Transient errors only. A timeout (Lambda.Unknown) is not
              # retried: the handler yields before its clock runs out
              # precisely so that never happens, and a retry after it did
              # would re-run from a stale resume point.
              Retry = [local.transient_retry]
              Next  = "MoreInThisFile"
            }
            MoreInThisFile = {
              Type = "Choice"
              Choices = [
                # A CDK fix waiting on its re-synth: the handler returned the
                # sandbox request instead of waiting on it (spec §7).
                { Variable = "$.sandbox", IsPresent = true, Next = "Resynthesize" },
                {
                  Variable           = "$.remaining"
                  NumericGreaterThan = 0
                  Next               = "RemediateFile"
                },
              ]
              Default = "FileDone"
            }
            # The fix's self-check: the app synthesized again with the fixed
            # file, on the detection run's dependencies. Its templates land
            # under the fix's own prefix; RemediateFile scans them when it
            # resumes, so only the outcome comes back here.
            Resynthesize = {
              Type     = "Task"
              Resource = "arn:aws:states:::states:startExecution.sync:2"
              Parameters = {
                StateMachineArn = local.sandbox_run_arn
                "Input.$"       = "$.sandbox"
              }
              TimeoutSeconds = local.synth_phase_timeout_seconds + 300
              ResultSelector = {
                "status.$"    = "$.Output.synth.status"
                "reason.$"    = "$.Output.synth.reason"
                "templates.$" = "$.Output.synth.templates"
              }
              ResultPath = "$.sandbox_result"
              Retry = [{
                ErrorEquals     = ["StepFunctions.ExecutionLimitExceededException", "StepFunctions.SdkClientException"]
                IntervalSeconds = 5
                MaxAttempts     = 3
                BackoffRate     = 2
              }]
              # A run that could not finish is a fix that could not be
              # verified, which RemediateFile records as such.
              Catch = [{
                ErrorEquals = ["States.ALL"]
                ResultPath  = "$.sandbox_error"
                Next        = "ResynthesizeFailed"
              }]
              Next = "RemediateFile"
            }
            ResynthesizeFailed = {
              Type = "Pass"
              Parameters = {
                status     = "error"
                "reason.$" = "$.sandbox_error.Error"
                templates  = []
              }
              ResultPath = "$.sandbox_result"
              Next       = "RemediateFile"
            }
            FileDone = {
              Type = "Succeed"
            }
          }
        }
        ResultPath = "$.remediation"
        Next       = "ReportIfGitHub"
      }

      ReportIfGitHub = {
        Type = "Choice"
        Choices = [
          { Variable = "$.github", IsPresent = true, Next = "Report" },
        ]
        Default = "Done"
      }

      Done = {
        Type = "Succeed"
      }

      # The whole state goes in: which of scan, map and remediation ran
      # depends on the path, and the gateway reads what is there.
      Report = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.github_gateway.arn
          Payload = {
            action             = "report"
            "execution_name.$" = "$$.Execution.Name"
            "state.$"          = "$"
          }
        }
        ResultSelector = {
          "result.$" = "$.Payload"
        }
        ResultPath = "$.report"
        Retry      = [local.transient_retry]
        Next       = "OfferMade"
      }

      # A Draft fixes run's report returns an offer: per file, the verified
      # tip and its content hash (github-first-review-spec §3.1).
      OfferMade = {
        Type = "Choice"
        Choices = [
          { Variable = "$.report.result.offer.files[0]", IsPresent = true, Next = "RecordOffer" },
        ]
        Default = "Done"
      }

      # Stored under the check run it was shown on, because a Commit fixes
      # click on that check run commits exactly this and nothing planned
      # later. Written here rather than by the gateway, for the reason
      # RecordPullRequest is. As a JSON string: a nested list is awkward to
      # build as typed attributes in a service integration, and nothing
      # queries inside it.
      RecordOffer = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:putItem"
        Parameters = {
          TableName = aws_dynamodb_table.findings.name
          Item = {
            pk         = { "S.$" = "States.Format('PR#{}', $.pr_id)" }
            sk         = { "S.$" = "States.Format('OFFER#{}', $.report.result.offer.check_run_id)" }
            head_sha   = { "S.$" = "$.report.result.offer.head_sha" }
            offer_json = { "S.$" = "States.JsonToString($.report.result.offer)" }
            created_at = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Retry = [{
          ErrorEquals = [
            "DynamoDB.InternalServerErrorException",
            "DynamoDB.ThrottlingException",
            "DynamoDB.ProvisionedThroughputExceededException",
            "DynamoDB.RequestLimitExceededException",
          ]
          IntervalSeconds = 2
          MaxAttempts     = 3
          BackoffRate     = 2
        }]
        End = true
      }
    }
  }
}

# ---------- role ----------

data "aws_iam_policy_document" "states_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "pipeline" {
  name               = "${local.pipeline_name}-role"
  assume_role_policy = data.aws_iam_policy_document.states_assume_role.json
}

data "aws_iam_policy_document" "pipeline" {
  # The stages, and nothing else -- not review-api, and not the scanner's
  # self-check path (remediation-agent's own role holds that). github-gateway
  # for a GitHub run's Fetch, SelectFiles and Report.
  statement {
    sid     = "InvokeStages"
    actions = ["lambda:InvokeFunction"]
    resources = [
      aws_lambda_function.iac_scanner.arn,
      aws_lambda_function.mapping_agent.arn,
      aws_lambda_function.remediation_agent.arn,
      aws_lambda_function.github_gateway.arn,
    ]
  }
  # RecordPullRequest's and RecordOffer's writes. Only keys under PR#gh-, the prefix
  # webhook-receiver's make_pr_id gives every GitHub PR: the state machine
  # has no business writing a manual run's partition, or any other.
  statement {
    sid       = "RecordPullRequest"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.findings.arn]
    condition {
      test     = "ForAllValues:StringLike"
      variable = "dynamodb:LeadingKeys"
      values   = ["PR#gh-*"]
    }
  }
  # Step Functions delivers its logs through a CloudWatch Logs "log
  # delivery", which needs these account-level actions rather than a
  # PutLogEvents on one group. No resource-scoped ARNs exist for them.
  statement {
    sid = "LogDelivery"
    actions = [
      "logs:CreateLogDelivery",
      "logs:GetLogDelivery",
      "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries",
      "logs:PutResourcePolicy",
      "logs:DescribeResourcePolicies",
      "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }
  # Spec §4.1's end-to-end trace: with tracing on here, the execution is the
  # root segment and each Lambda's Active-mode segment hangs off it.
  dynamic "statement" {
    # Synthesize (sandbox-spec §7): start sandbox-run, wait on it with
    # .sync:2, and stop it if this execution is stopped.
    for_each = var.cdk_synthesis ? [1] : []
    content {
      sid       = "StartSandboxRuns"
      actions   = ["states:StartExecution"]
      resources = [local.sandbox_run_arn]
    }
  }
  dynamic "statement" {
    for_each = var.cdk_synthesis ? [1] : []
    content {
      sid     = "WatchSandboxRuns"
      actions = ["states:DescribeExecution", "states:StopExecution"]
      resources = [
        "arn:aws:states:${var.aws_region}:${data.aws_caller_identity.current.account_id}:execution:${local.sandbox_run_name}:*",
      ]
    }
  }
  dynamic "statement" {
    for_each = var.cdk_synthesis ? [1] : []
    content {
      # How .sync learns a child finished: a managed EventBridge rule.
      sid       = "SandboxRunEvents"
      actions   = ["events:PutTargets", "events:PutRule", "events:DescribeRule"]
      resources = ["arn:aws:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/StepFunctionsGetEventsForStepFunctionsExecutionRule"]
    }
  }
  statement {
    sid       = "XRayWrite"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "pipeline" {
  name   = "${local.pipeline_name}-policy"
  role   = aws_iam_role.pipeline.id
  policy = data.aws_iam_policy_document.pipeline.json
}

# ---------- state machine ----------

# /aws/vendedlogs/ is the prefix CloudWatch exempts from the resource-policy
# size limit that log deliveries otherwise eat into. Not a style choice.
resource "aws_cloudwatch_log_group" "pipeline" {
  name              = "/aws/vendedlogs/states/${local.pipeline_name}"
  retention_in_days = 14
}

resource "aws_sfn_state_machine" "pipeline" {
  name     = local.pipeline_name
  role_arn = aws_iam_role.pipeline.arn
  type     = "STANDARD"

  definition = jsonencode(local.pipeline_definition)

  tracing_configuration {
    enabled = true
  }

  # ERROR only: the execution history already records every state
  # transition for 90 days, so ALL would duplicate it into a paid log group.
  # The failures are what an alarm and a person need to find.
  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.pipeline.arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }

  depends_on = [aws_iam_role_policy.pipeline]
}

output "pipeline_state_machine_arn" {
  value = aws_sfn_state_machine.pipeline.arn
}
