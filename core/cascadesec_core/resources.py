"""What a file declares, read without a parser for most languages: its
resources, which a fix may not silently delete (gates.find_dropped_resources),
and the inputs a deployer has to supply.

Moved from remediation-agent, unchanged (portable-runtime-spec §12 phase 3).
"""

import json
import re

# `resource "<type>" "<name>" {` -- enough for counting blocks; this is a
# guard, not an HCL parser.
RESOURCE_BLOCK_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)

# The Kubernetes equivalents, and the same deal: a guard, not a YAML parser.
# There is no PyYAML in the runtime or the layer, and a parser would be the
# wrong tool anyway -- a Helm template is not valid YAML until rendered, and
# the guard has to hold on the file the agent actually edited. What it
# needs is a document's `kind` and `metadata.name`, and both are structural
# enough to read off the lines: a manifest's own `kind:` sits at column 0,
# where a RoleBinding's `subjects[].kind` or a `roleRef.kind` is indented;
# its own `metadata:` sits at column 0, where a pod template's is indented.
# Documents are split on `---`. The \r? is for manifests committed from
# Windows: the snapshot is the file as the repository holds it.
K8S_DOC_SEPARATOR_RE = re.compile(r"^---[ \t]*\r?$", re.MULTILINE)
K8S_KIND_RE = re.compile(r"^kind:[ \t]*(\S+)", re.MULTILINE)
K8S_METADATA_RE = re.compile(r"^metadata:[ \t]*\r?$", re.MULTILINE)

# Bicep. A guard, not a parser, for the same reason the Kubernetes one is:
# pycep-parser lives in the scanner image next to checkov, not in this
# function's runtime or layer.
#
# `resource <symbolicName> '<type>@<apiVersion>' = {`, with `= if (...)` and
# `= [for x in y: {` variants after the closing quote and an `existing`
# keyword before it -- none of which the match has to reach, so it stops at
# the quote and all three forms are covered without enumerating them.
# `^[ \t]*` rather than `^` so a nested child resource counts: deleting one
# is the same class of edit as deleting a top-level one. `[ \t]` rather than
# `\s` so a `\r` can never be eaten as the next line's indent.
BICEP_RESOURCE_RE = re.compile(
    r"^[ \t]*resource[ \t]+([A-Za-z_]\w*)[ \t]+'([^'@]+)@[^']*'", re.MULTILINE)
# A module deploys a whole sub-template, so deleting one is more of this
# gate's business than deleting a single resource, not less.
BICEP_MODULE_RE = re.compile(
    r"^[ \t]*module[ \t]+([A-Za-z_]\w*)[ \t]+'([^']+)'", re.MULTILINE)

# CloudFormation, which is the first language whose guard has to read two
# syntaxes for one target_type: a template is YAML or JSON, and both are
# `cloudformation` to all three scanners. So the reader sniffs the content --
# a template whose first non-space character is `{` is the JSON form -- and
# there is no file_path in a structural reader's signature to decide it from
# anyway.
#
# The JSON form is read by the stdlib, as ARM's is. The YAML form gets a
# line-based reader for the reason the Kubernetes one has, plus a second that
# is specific to CloudFormation: PyYAML is in neither this runtime nor its
# layer, AND a template using the short-form intrinsics (`!Ref`, `!GetAtt`,
# `!Sub`) is not loadable by a stock PyYAML at all -- those are unregistered
# tags and safe_load raises on them. They are idiomatic in hand-written
# templates, so a parser-based reader would raise on the ordinary case and
# the gate would be an error rather than an answer.
#
# What it needs is each entry of the top-level `Resources:` mapping and that
# entry's `Type:`. Both are structural: `Resources:` is at column 0, a logical
# id sits at its first child indent, and the resource's own `Type:` sits at
# the logical id's first child indent -- which is what keeps a nested `Type:`
# out, and there are plenty (an ELBv2 listener's `DefaultActions: - Type:
# forward`, an SSM association's, a CodePipeline stage's). Matching `Type:` at
# any depth would count those as resources.
CFN_RESOURCES_RE = re.compile(r"^Resources:[ \t]*\r?$", re.MULTILINE)
# `Resources: {A: {Type: ...}}` -- YAML's flow style, which a line-based
# reader cannot see into. Rare in a real template (it is the verbose section
# by nature) but not invalid, and the failure mode is the one that matters:
# the block form would not match, the reader would return no resources, and
# "no resources" is indistinguishable from "this fix deletes nothing". So it
# is detected and raised on rather than read -- the same call
# _cfn_json_resources makes on a file that will not parse.
CFN_RESOURCES_INLINE_RE = re.compile(r"^Resources:[ \t]*\S", re.MULTILINE)
# A logical id is alphanumeric per CloudFormation's own rule, so this does not
# have to tolerate the quoting a general YAML key would need.
CFN_LOGICAL_ID_RE = re.compile(r"^[ \t]*([A-Za-z0-9]+):[ \t]*\r?$")
CFN_TYPE_RE = re.compile(r"""^[ \t]*Type:[ \t]*['"]?([A-Za-z0-9:_-]+)""")


def hcl_resources(content):
    """(type, name) per `resource` block."""
    return RESOURCE_BLOCK_RE.findall(content)


def k8s_resources(content):
    """(kind, name) per YAML document, read structurally (see K8S_KIND_RE).

    A document with no column-0 `kind:` is not a manifest (a values file, a
    comment-only trailer after the last `---`) and is skipped; one with a
    kind but no readable name still counts, under an empty name, so deleting
    it is not free. In a Helm template the name is often `{{ .Release.Name
    }}`, which is fine -- it only has to be stable between the two versions.
    """
    found = []
    for doc in K8S_DOC_SEPARATOR_RE.split(content):
        kind = K8S_KIND_RE.search(doc)
        if not kind:
            continue
        found.append((kind.group(1), _k8s_metadata_name(doc)))
    return found


def _k8s_metadata_name(doc):
    """`metadata.name` of one document: the `name:` at the first child
    indent of the column-0 `metadata:` block, stopping at the next column-0
    line. `labels: {name: ..}` sits one indent deeper and is not it."""
    meta = K8S_METADATA_RE.search(doc)
    if not meta:
        return ""
    child_indent = None
    for line in doc[meta.end():].splitlines()[1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            break
        if child_indent is None:
            child_indent = indent
        if indent == child_indent and line.lstrip().startswith("name:"):
            return line.split(":", 1)[1].strip()
    return ""


def arm_resources(content):
    """(type, name) per ARM resource declaration, including nested children.

    A real parser rather than the line-based reader Kubernetes uses, because
    both of that reader's reasons are absent here: json is in the standard
    library where PyYAML is in neither this runtime nor its layer, and there
    is no ARM equivalent of an unrendered Helm template -- a file that is not
    valid JSON is not an ARM template at all.

    Raises rather than returning [] when it does not parse. An empty list
    here means "this fix deletes nothing", and handing that verdict to a file
    nobody could read is the gate failing open -- the thing the dispatch in
    find_dropped_resources exists to make impossible. A raise costs the one
    finding an error_count and never a scanner-verified badge. In practice
    the self-check returns on scan_errors before reaching this, because
    iac-scanner reports an admitted .json that will not parse; this is the
    backstop for when it does not.

    `resources` is a list in every ARM schema up to languageVersion 1.0 and a
    symbolic-name object from 2.0, so both are read. Child resources nest
    under their parent's own `resources` and are reported under their own
    declared type, uncomposed, which is enough for a count. A `copy` loop is
    one declaration however many resources it deploys, which is what this
    wants -- the gate counts what the file says, not what Azure would create.
    """
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"ARM template did not parse, so nothing can be proven about it: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise ValueError("ARM template is not a JSON object")
    return _arm_resource_entries(doc.get("resources"))


def _arm_resource_entries(resources):
    """The `resources` of one template or one resource, recursively.

    A name like "[parameters('storageAccountName')]" is kept verbatim, as the
    Kubernetes reader keeps `{{ include "web.fullname" . }}`: it only has to
    be stable between the two versions of the file.
    """
    found = []
    if isinstance(resources, dict):
        resources = list(resources.values())
    if not isinstance(resources, list):
        return found
    for entry in resources:
        if not isinstance(entry, dict):
            continue
        rtype = entry.get("type")
        if not isinstance(rtype, str):
            continue
        name = entry.get("name")
        found.append((rtype, name if isinstance(name, str) else ""))
        found += _arm_resource_entries(entry.get("resources"))
    return found


def bicep_resources(content):
    """(type, symbolicName) per resource, plus ("module", name) per module.

    The symbolic name rather than the deployed `name:` property, because it
    is what the rest of the file refers to, it is on the declaration line,
    and the deployed name is usually an interpolation anyway.

    An `existing` reference counts: it is a declaration, and over-reporting
    only ever holds a fix for review where under-reporting is the failure
    this gate exists to prevent. Modules count under a synthetic "module"
    type rather than under their path -- the comparison in
    find_dropped_resources is per type, and keying on the path would report
    a legitimate re-point at a different module as a deletion, the same false
    positive the rename case exists to avoid.
    """
    found = [(rtype, name) for name, rtype in BICEP_RESOURCE_RE.findall(content)]
    found += [("module", name) for name, _path in BICEP_MODULE_RE.findall(content)]
    return found


def cfn_resources(content):
    """(type, logicalId) per CloudFormation resource, from either syntax.

    A template is YAML or JSON and both are target_type `cloudformation`, so
    unlike every reader above this one has to decide which it is holding. It
    sniffs: a template whose first non-space character is `{` is JSON. The
    signature carries no file_path, and the suffix would not settle it anyway
    -- a .json template and a .yaml template are the same target.

    Only the top-level `Resources:` mapping counts. A CloudFormation template
    has no nesting to recurse into the way ARM does: a nested stack is an
    `AWS::CloudFormation::Stack` resource pointing at another file, so it
    counts once, as itself, which is what this gate wants. `Outputs`,
    `Parameters`, `Mappings` and `Conditions` are not resources and deleting
    one is not the edit this guard is looking for.

    SAM is read by the same rule, and deliberately: a `Transform:
    AWS::Serverless-2016-10-31` template declares `AWS::Serverless::Function`
    under the same `Resources:` key, so the reader needs nothing added for it.
    What it does NOT do is expand the transform -- one `AWS::Serverless::
    Function` becomes a function, a role and often an API in the deployed
    stack, and counting what CloudFormation would create rather than what the
    file says would make every SAM fix look like a deletion. The Bicep reader
    takes the same side on a `copy` loop.
    """
    if content.lstrip().startswith("{"):
        return _cfn_json_resources(content)
    return _cfn_yaml_resources(content)


def _cfn_json_resources(content):
    """The JSON syntax, read by the stdlib as ARM's is -- and it raises for
    the same reason. An empty list means "this fix deletes nothing", and
    handing that verdict to a file nobody could read is the gate failing
    open."""
    try:
        doc = json.loads(content)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            f"CloudFormation template did not parse, so nothing can be "
            f"proven about it: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise ValueError("CloudFormation template is not a JSON object")
    resources = doc.get("Resources")
    if not isinstance(resources, dict):
        return []
    found = []
    for logical_id, body in resources.items():
        rtype = body.get("Type") if isinstance(body, dict) else None
        found.append((rtype if isinstance(rtype, str) else "", logical_id))
    return found


def _cfn_yaml_resources(content):
    """The YAML syntax, read off the lines (see CFN_RESOURCES_RE).

    A resource whose `Type:` cannot be read still counts, under an empty
    type, exactly as the Kubernetes reader counts a document whose name it
    cannot read: the alternative is that deleting a malformed resource is
    free, which is this gate failing open on the one file most likely to
    deserve a look.

    Does not raise on unreadable YAML, where the JSON reader does. There is
    nothing to raise on -- this never parses, it scans lines -- and the
    Kubernetes precedent is the one that applies: iac-scanner parses what it
    admitted and reports what it cannot read, so a broken template is already
    a scan_error and the self-check returns before reaching here.
    """
    match = CFN_RESOURCES_RE.search(content)
    if not match:
        if CFN_RESOURCES_INLINE_RE.search(content):
            raise ValueError(
                "CloudFormation `Resources:` is written in YAML flow style, "
                "which this reader cannot see into; nothing can be proven "
                "about it"
            )
        return []
    # The `Resources:` block: everything up to the next column-0 line, which
    # is the next top-level section (`Outputs:`, `Parameters:`) or EOF.
    block = []
    for line in content[match.end():].splitlines()[1:]:
        if line.strip() and not line.startswith((" ", "\t")):
            break
        block.append(line)

    found, child_indent, current = [], None, None
    for line in block:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if child_indent is None:
            child_indent = indent
        if indent == child_indent:
            logical_id = CFN_LOGICAL_ID_RE.match(line)
            # A line at this indent that is not a logical id ends the
            # previous resource without starting one: the block is not the
            # shape this reader understands, and guessing would be worse.
            current = None
            if logical_id:
                current = [logical_id.group(1), "", None]
                found.append(current)
        elif current is not None and indent > child_indent:
            # The resource's own keys sit at ITS first child indent. `Type:`
            # anywhere deeper belongs to a property (an ELBv2 listener's
            # DefaultActions, a CodePipeline stage) and is not this
            # resource's type.
            if current[2] is None:
                current[2] = indent
            if indent == current[2] and not current[1]:
                rtype = CFN_TYPE_RE.match(line)
                if rtype:
                    current[1] = rtype.group(1)
    return [(rtype, logical_id) for logical_id, rtype, _ in found]


K8S_TARGET_TYPES = ("kubernetes", "helm")
# target_type -> reader. Adding a language to the scanner's admission list
# means adding it here, or find_dropped_resources refuses it.
STRUCTURAL_READERS = {
    "terraform": hcl_resources,
    "opentofu": hcl_resources,
    **{t: k8s_resources for t in K8S_TARGET_TYPES},
    "arm": arm_resources,
    "bicep": bicep_resources,
    "cloudformation": cfn_resources,
}
# How an address is written back to a reviewer, per language. Terraform's own
# form is type.name and Kubernetes' is Kind/name. ARM and Bicep both take the
# slash: an ARM type already contains dots (Microsoft.Storage/storageAccounts),
# so a dot join would read as part of the type, where a slash makes the
# address look like the resource id the reviewer already knows. CloudFormation
# takes it for the same reason and more so -- AWS::S3::Bucket is already two
# colons deep, and AWS::S3::Bucket/LogsBucket reads the way the console's
# resource list does.
TARGET_TYPE_ADDRESS_JOIN = {
    **{t: "/" for t in K8S_TARGET_TYPES},
    "arm": "/",
    "bicep": "/",
    "cloudformation": "/",
}


def required_inputs(content, file_path):
    """Names of the parameters or variables the file declares with no
    default, for the languages that have them: Terraform and OpenTofu
    variables, CloudFormation and ARM parameters, Bicep params. Empty for
    anything else, or a file that does not parse."""
    name = file_path.lower()
    try:
        if name.endswith((".tf.json", ".tofu.json")):
            variables = json.loads(content).get("variable") or {}
            if isinstance(variables, list):
                variables = {k: v for item in variables for k, v in item.items()}
            return {k for k, v in variables.items() if "default" not in (v or {})}
        if name.endswith((".tf", ".tofu")):
            return _hcl_required_variables(content)
        if name.endswith(".bicep"):
            return {m.group(1) for m in re.finditer(r"(?m)^\s*param\s+(\w+)\s+([^\n=]*)$", content)
                    if not m.group(2).rstrip().endswith("?")}
        if name.endswith((".json", ".template")) and content.lstrip().startswith("{"):
            data = json.loads(content)
            if isinstance(data.get("parameters"), dict):
                return {k for k, v in data["parameters"].items() if "defaultValue" not in (v or {})}
            if isinstance(data.get("Parameters"), dict):
                return {k for k, v in data["Parameters"].items() if "Default" not in (v or {})}
            return set()
        if name.endswith((".yaml", ".yml", ".template")):
            return _cfn_yaml_required_parameters(content)
    except (ValueError, AttributeError):
        return set()
    return set()


def _hcl_required_variables(content):
    required = set()
    for m in re.finditer(r'(?m)^\s*variable\s+"([^"]+)"\s*\{', content):
        depth, i = 1, m.end()
        while i < len(content) and depth:
            depth += {"{": 1, "}": -1}.get(content[i], 0)
            i += 1
        body = content[m.end():i - 1]
        if not re.search(r"(?m)^\s*default\s*=", body):
            required.add(m.group(1))
    return required


def _cfn_yaml_required_parameters(content):
    """A CloudFormation template's parameters with no Default, read by
    indentation: the Lambda has no YAML parser, and CloudFormation's tags
    (!Ref) would need a custom one."""
    lines = content.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if re.match(r"Parameters\s*:\s*$", l))
    except StopIteration:
        return set()
    params, current, indent = {}, None, None
    for line in lines[start + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            break
        depth = len(line) - len(line.lstrip())
        indent = depth if indent is None else indent
        key = re.match(r"\s*([\w-]+)\s*:(.*)$", line)
        if depth == indent and key:
            current = key.group(1)
            params[current] = "Default" in key.group(2)
        elif current and re.match(r"\s+Default\s*:", line):
            params[current] = True
    return {k for k, has_default in params.items() if not has_default}
