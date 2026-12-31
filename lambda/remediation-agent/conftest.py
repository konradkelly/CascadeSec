"""The core and its AWS adapters on the path, where the deployed zip has them:
Terraform vendors both beside handler.py (terraform/lambda_remediation_agent.tf),
so `import handler` finds them the same way here.

And what a DynamoDB update says, in attribute names: the adapter writes every
name and value as a placeholder (cascadesec_aws/records.py)."""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "core"))


def _named(kwargs, path):
    return ".".join(kwargs["ExpressionAttributeNames"][part] for part in path.split("."))


def values(kwargs):
    """{attribute: value} an update_item call sets."""
    sets = re.findall(r"(#[\w.#]+) = (:\w+)", kwargs["UpdateExpression"])
    return {_named(kwargs, path): kwargs["ExpressionAttributeValues"][value] for path, value in sets}


def removed(kwargs):
    _, _, names = kwargs["UpdateExpression"].partition("REMOVE ")
    return [_named(kwargs, name) for name in names.split(", ") if name]


def condition(kwargs):
    """(attribute, the value it must have), or None for an unconditional write."""
    expression = kwargs.get("ConditionExpression")
    if expression is None:
        return None
    path, value = re.fullmatch(r"(#\w+) = (:\w+)", expression).groups()
    return _named(kwargs, path), kwargs["ExpressionAttributeValues"][value]
