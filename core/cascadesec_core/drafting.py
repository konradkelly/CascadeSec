"""What the model is asked for a fix, and the shape of its answer: the same
in every runtime. The caller makes the request with its own client and
model id (portable-runtime-spec §6).
"""

import json

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        # First, before the file. Structured output is generated in this
        # order, and with the file first the model wrote a whole corrected
        # file and then, in 27 of 154 fixes (18%, every language, Sept-Oct
        # 2026), left the explanation empty. Explaining the change before
        # writing it is the better order regardless; whether it closes the
        # gap is what the RationaleEmpty metric is for (remediation-agent).
        "rationale": {"type": "string"},
        "corrected_file_content": {"type": "string"},
        # Facts the fix depends on that couldn't be checked against the one
        # file the agent was given, AND whose falsity would break something.
        # Schema-required so the model has to answer rather than quietly fold
        # a guess into fluent prose. A non-empty list forces human review --
        # see _remediate_finding.
        #
        # The breakage test is doing real work in the prompt. Asking merely
        # for "unverifiable facts" made every fix declare four of them,
        # including provider-version notes and "SSE-S3 is transparent to
        # clients", so nothing ever passed and the list became boilerplate to
        # skim past -- which is how the one that matters gets missed.
        "assumptions": {"type": "array", "items": {"type": "string"}},
        # Assumptions the repository itself could settle. Each is answered by
        # context-agent with a citation and the fix is redrafted; the ones
        # the repository cannot settle come back as unknown and hold the fix
        # from the questions record. See _remediate_finding.
        "questions": {"type": "array", "items": {"type": "string"}},
        # Changes outside this file the fix needs in order to work once
        # applied: not a guess about what is true, which is an assumption,
        # but something nobody has done yet. The fix eval found these written
        # in the rationale as advice, where no gate reads them (a role's
        # kms:Decrypt on a new key; a diagnostic setting for audit logs).
        # A non-empty list holds the fix, like an assumption.
        "required_elsewhere": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["rationale", "corrected_file_content", "assumptions", "questions",
                 "required_elsewhere"],
    "additionalProperties": False,
}


def request(prompt):
    """The model call's arguments, for a client's messages.create, beside the
    model id."""
    return {
        # Carries a whole rewritten file -- a truncated response fails JSON
        # parsing and wastes the finding's remediation attempt.
        "max_tokens": 16000,
        "output_config": {
            "effort": "medium",
            "format": {"type": "json_schema", "schema": OUTPUT_SCHEMA},
        },
        "messages": [{"role": "user", "content": prompt}],
    }


def parse(response, finding_id):
    """The draft in a response: OUTPUT_SCHEMA's fields, as a dict."""
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise RuntimeError(f"the model returned no text block for finding {finding_id}")
    return json.loads(text)


def not_looked_up(question, why):
    """A question that was asked but never put to the repository, in the
    shape of an answer, so the questions record is the one place every
    question the draft raised can be found."""
    return {"question": question, "answer": "unknown", "explanation": why, "citations": []}


def format_answers(answers):
    lines = []
    for a in answers:
        lines.append(f"Q: {a['question']}")
        lines.append(f"A: {a['answer']} -- {a['explanation']}")
        for c in a.get("citations") or []:
            start, end = c["line_range"]
            lines.append(f"   [{c['file']}:{start}-{end}] {c['excerpt']}")
    return "\n".join(lines)


# Both prompts, Terraform-family and CDK, carry these words, so the gate on
# `required_elsewhere` means the same thing on either path. The test is what
# the fix needs and nobody has done yet, and only the quiet failures: a
# missing grant or log destination applies cleanly and then breaks. A
# missing required parameter stops the deploy first, so it is excluded --
# with it as an example, the model listed every new no-default parameter
# and held fixes the audit had judged correct (corpus/eval/README.md).
REQUIRED_ELSEWHERE_PROMPT = (
    "In `required_elsewhere`, list ONLY changes that meet BOTH tests:\n"
    "  (a) the fix needs them to work once applied, and this file does "
    "not make them, AND\n"
    "  (b) without them, applying this fix would break the running system "
    "or leave the weakness in place, however clean the rescan.\n"
    "This is not a guess about what is already true -- that is an "
    "assumption. It is work nobody has done yet. Examples that qualify: a "
    "role defined elsewhere that must be granted use of a key this fix "
    "creates; a destination that must be configured before the logging "
    "this fix enables records anything. Write each as the change to make, "
    "naming what it applies to. Do NOT list follow-ups that are only good "
    "practice, or anything the fix works without. Do NOT list anything "
    "whose absence makes the plan or deploy fail before it changes "
    "anything, such as a required parameter or variable with no default: "
    "that failure is loud and safe, and is not what this list is for. "
    "If you have written such a change in the "
    "rationale, it belongs here too. An empty list is the correct and "
    "expected answer for a fix that is complete on its own."
)


def describe_rule(finding):
    """The lines that say what the rule means, for the prompt.

    The id alone is not enough. Trivy's are numbers, and on terragoat's
    s3.tf (2026-09-21) the model, given `rule_id: AWS-0091` and nothing
    else, added versioning -- AWS-0091 is "ignore public ACLs" -- and for
    AWS-0093 (restrict public buckets) added encryption. Seven of the file's
    fixes were for a rule other than the one flagged, and the self-check
    held every one of them. The ec2 and eks rules it had guessed right; the
    S3 family it had not. So the scanner's own title and description travel
    with the finding (iac-scanner _build_finding), and the control the
    finding was mapped to says what the fix has to satisfy in the
    framework's words. A record from before those fields existed still
    works: it gets the id and whatever mapping it has.
    """
    lines = []
    if finding.get("title"):
        lines.append(f"  title: {finding['title']}")
    if finding.get("description"):
        lines.append(f"  description: {finding['description']}")
    if finding.get("resource"):
        lines.append(f"  resource: {finding['resource']}")
    for m in finding.get("control_mappings") or []:
        if m.get("framework") and m.get("control_id"):
            span = f" -- {m['citation_span']}" if m.get("citation_span") else ""
            lines.append(f"  mapped control: {m['framework']} {m['control_id']}{span}")
    return "".join(line + "\n" for line in lines)


def fix_prompt(finding, original_content, answers=None, flagged="", can_ask=True):
    """The prompt for one finding's fix. can_ask: whether something will
    answer a draft's questions about the repository."""
    prompt = (
        "Scanner finding to fix:\n"
        f"  source: {finding['source']}\n"
        f"  rule_id: {finding['rule_id']}\n"
        f"{describe_rule(finding)}"
        f"  severity: {finding['severity']}\n"
        f"  file: {finding['file']}\n"
        f"  line_range: {finding['line_range']}\n\n"
    )
    if flagged:
        prompt += (
            "The line numbers above are from the file as the scanner read it. "
            "The file below may differ: earlier fixes in this file have been "
            "applied to it, and lines may have moved. The flagged lines, as "
            "they were when scanned, with their original numbers:\n"
            f"{flagged}\n\n"
            "Locate that configuration in the file below by its content, not by "
            "line number, and fix that -- not whatever now sits at those "
            "numbers.\n\n"
        )
    prompt += (
        f"Current file contents:\n{original_content}\n\n"
        "Return the complete corrected file content with a minimal fix for "
        "this specific finding only -- do not restructure unrelated code or "
        "address other findings in the file. Return the full file, not a "
        "diff or a snippet. Also return a short rationale for the fix.\n\n"
        # Observed on demo-1: fixing aws-s3-block-public-acls added an
        # aws_s3_bucket_public_access_block with only block_public_acls set,
        # and CKV_AWS_54/55/56 fired on the three attributes left out. They
        # could not fire before, because the resource did not exist. The
        # self-check correctly held the fix -- minimality itself had created
        # the findings. See spec §8.3.
        "One exception to minimality: if the fix means adding a resource or "
        "block that did not exist, configure it completely rather than "
        "setting only the one attribute this finding names. Scanners check "
        "such a resource attribute by attribute, so a half-configured one "
        "raises a finding for every attribute left out -- attributes that "
        "were not findings before, because there was no resource to check. "
        "Completing something you are already adding is not scope creep; it "
        "is the smaller change. This does not license touching resources the "
        "fix does not need to add.\n\n"
        "Fix the underlying configuration. Never silence the scanner: do not "
        "add tfsec:ignore, trivy:ignore, checkov:skip, nosec, or any other "
        "suppression comment. If you believe the flagged configuration is "
        "intentional and correct as written, say so in the rationale and "
        "return the file unchanged -- a human will decide. Suppressing a "
        "finding is not a fix and will be rejected.\n\n"
        "Prefer constraining a resource over removing it. Deleting a rule or "
        "resource always satisfies the scanner, but may remove something the "
        "running system depends on. Only delete when the resource is "
        "genuinely unnecessary, and say so explicitly in the rationale.\n\n"
        "You are shown ONE file. You cannot see the rest of the repository, "
        "the running infrastructure, or how any of this is used. Never present "
        "a guess about any of that as established fact in the rationale.\n\n"
        "In `assumptions`, list ONLY claims that meet BOTH tests:\n"
        "  (a) you could not verify it from the file above, AND\n"
        "  (b) if it turned out to be false, applying this fix would break "
        "the running system or leave the finding unfixed.\n"
        "Examples that qualify: that a port being closed won't break "
        "certificate issuance or health checks; that no other system depends "
        "on a rule you narrowed; that traffic reaches the service by some "
        "other path.\n"
        "Do NOT list: provider or module version expectations, naming and "
        "style choices, alternative approaches the reader might prefer, "
        "generic best-practice caveats, or restatements of what the fix does. "
        "Those belong in the rationale if they are worth saying at all.\n"
        "Nor that someone will give a correct value to a parameter or "
        "variable with no default that you added, such as the CIDR range "
        "allowed to reach a port: a missing value stops the plan or deploy "
        "before anything changes, and the reviewer is shown every input the "
        "fix adds. Say in the rationale what the value decides.\n"
        "An empty list is the correct and expected answer for a "
        "self-contained fix. Every entry costs a human's attention, so a list "
        "padded with things that cannot actually break anything is worse than "
        "no list at all -- it buries the one that matters.\n\n"
        + REQUIRED_ELSEWHERE_PROMPT
    )
    if answers is not None:
        # The redraft. The answers are cited facts about the repository; the
        # model is to use them, not to re-ask.
        prompt += (
            "\n\nYou asked about the rest of the repository and it was read for "
            "you. Each answer below cites the file and lines it rests on; "
            "`unknown` means the repository does not say.\n\n"
            f"{format_answers(answers)}\n\n"
            "Draft the fix knowing this. A `yes` or `no` answer is established "
            "and must not appear in `assumptions`. A question answered "
            "`unknown` is still an assumption if the fix depends on it -- keep "
            "it there, worded as the claim you are relying on. If an answer "
            "shows the flagged configuration is required by the system as the "
            "repository describes it -- a port a certificate solver needs open, "
            "a source a caller depends on -- do not gate it off behind a new "
            "input that defaults to closed: that satisfies the scanner and "
            "breaks the deployment. Say so in the rationale and return the file "
            "unchanged; a human decides. Return an empty `questions` list: there "
            "is no second lookup."
        )
    elif can_ask:
        prompt += (
            "\n\nBefore settling an assumption, consider whether another file "
            "in this repository would answer it: a variables file, a .tfvars, "
            "the module that calls this one, a Kubernetes manifest, a bucket "
            "policy. If so, put it in `questions` instead of `assumptions` -- "
            "one specific question each, naming the identifier, answerable "
            "yes or no from the repository's text. They will be answered with "
            "citations and you will draft again. Questions that meet the "
            "assumptions test above are the only ones worth asking; the same "
            "rule about padding applies."
        )
    else:
        prompt += "\n\nReturn an empty `questions` list."
    return prompt


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def cdk_prompt(group, source, content, excerpt, answers=None, introduced=None, can_ask=True):
    """The prompt for one CDK resource's fix, in the app's source."""
    lead = group[0]
    origin = lead["origin"]
    lines = [f"CDK resource to fix: {origin.get('construct_path')}",
             f"  CloudFormation type: {origin.get('type')}",
             f"  created at: {source}:{as_int(origin.get('line'))}"]
    for a in origin.get("assignments") or []:
        lines.append(f"  its {a.get('property')} is set at: {a.get('file')}:{as_int(a.get('line'))}")
    lines.append("")
    lines.append("Scanner findings on this resource, all to be fixed by one edit:")
    for f in group:
        lines.append(f"- {f['source']} {f['rule_id']} ({f.get('severity', 'UNKNOWN')})")
        lines.append(describe_rule({k: v for k, v in f.items() if k != "resource"}).rstrip("\n"))
    prompt = "\n".join(lines) + (
        f"\n\nThe resource as CDK synthesized it (CloudFormation JSON):\n{excerpt}\n\n"
        f"Current contents of {source}:\n{content}\n\n"
        f"This is an AWS CDK app. Fix these findings by changing how {source} builds the "
        "resource -- the construct's props, or calls on it -- using aws-cdk-lib's API as a CDK "
        "author would (a Bucket's encryption, blockPublicAccess, enforceSSL and versioned props, "
        "say). Return the complete corrected file, not a diff or a snippet, and a short "
        "rationale. Edit only this file. If a fix needs another file -- a prop passed down from "
        "a stack, a shared construct -- say so in the rationale and return the file unchanged; a "
        "human will decide.\n\n"
        "Fix every finding listed and nothing else: do not restructure unrelated code or touch "
        "other resources. If the fix means adding a resource -- a KMS key, a log group, a logging "
        "bucket -- configure it completely: scanners check every resource, so a helper left on "
        "defaults raises findings of its own (a flow log's log group not encrypted with a "
        "customer key, a key without rotation).\n\n"
        "Fix the underlying configuration. Never silence the scanner: no cdk-nag "
        "NagSuppressions, no checkov or cfn_nag skip metadata (addMetadata), no suppression "
        "comments of any kind. If a finding is intentional and correct as written, or cannot "
        "be fixed in this file, say so in the rationale. Suppressing a finding is not a fix "
        "and will be rejected.\n\n"
        "Prefer constraining a resource over removing it. Removing a construct always satisfies "
        "the scanner, but may remove something the running system depends on; only remove one "
        "when it is genuinely unnecessary, and say so.\n\n"
        "You are shown ONE file. You cannot see the rest of the repository, the running "
        "infrastructure, or how any of this is used. In `assumptions`, list ONLY claims you "
        "could not verify from this file AND whose falsity would break the running system or "
        "leave a finding unfixed. An empty list is the correct and expected answer for a "
        "self-contained fix.\n\n"
        + REQUIRED_ELSEWHERE_PROMPT
    )
    if introduced:
        prompt += (
            "\n\nThe file above is your previous draft. It was synthesized and scanned: it cleared "
            "findings, but brought these new ones, on resources it created or changed:\n"
            + "\n".join(f"- {line}" for line in introduced)
            + "\n\nRevise the draft so these are fixed too, without undoing what it fixed. Return "
            "the complete file."
        )
    if answers is not None:
        prompt += (
            "\n\nYou asked about the rest of the repository and it was read for you:\n\n"
            f"{format_answers(answers)}\n\n"
            "Draft the fix knowing this. A `yes` or `no` answer is established and must not "
            "appear in `assumptions`. Return an empty `questions` list: there is no second lookup."
        )
    elif can_ask:
        prompt += (
            "\n\nIf another file in this repository would settle an assumption -- the stack that "
            "creates this construct, a config file -- put it in `questions` instead, one specific "
            "yes-or-no question each. They will be answered and you will draft again."
        )
    else:
        prompt += "\n\nReturn an empty `questions` list."
    return prompt
