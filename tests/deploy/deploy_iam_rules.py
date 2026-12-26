"""Least-privilege rules for every IAM policy under `deploy/`.

Policies come from two places: `aws_iam_policy_document` data sources in Terraform and
policy documents in CloudFormation templates. Both are turned into the same `Statement`
objects, and `violations()` applies one set of rules to them. The rules are an allow
list: a statement that grants something the rules do not know is a violation.
"""

import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import deploy_testlib as lib

LOG_READ = {"s3:GetObject", "s3:ListBucket"}
INDEX_OBJECT = {"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts"}
INDEX_BUCKET = {"s3:ListBucket"}
QUEUE_CONSUME = {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility",
                 "sqs:GetQueueAttributes"}
QUEUE_REQUIRED = {"sqs:ReceiveMessage", "sqs:DeleteMessage"}
# Actions that AWS only accepts with Resource "*". None of them reads or writes data.
WILDCARD_RESOURCE_OK = {"ecr:GetAuthorizationToken"}
STARTUP = {
    "secretsmanager:GetSecretValue", "logs:CreateLogStream", "logs:PutLogEvents",
    "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
    "ecr:GetAuthorizationToken",
}
TRUSTED_SERVICES = {"ecs-tasks.amazonaws.com", "ec2.amazonaws.com"}

# How each family of resources is written, in Terraform expressions and in CloudFormation.
LOG_BUCKET = re.compile(r"log_bucket_arn|log_object_arn|LogBucketName")
INDEX = re.compile(r"aws_s3_bucket\.index|IndexBucket(?!Kms)")
LOG_KEY = re.compile(r"log_bucket_kms_key_arns|var\.kms_key_arns|LogBucketKmsKeyArns|\bKmsKeyArns")
INDEX_KEY = re.compile(r"index_bucket_kms_key_arn|IndexBucketKmsKeyArn")
QUEUE = re.compile(r"aws_sqs_queue\.events|EventsQueue")
LOG_SOURCE_ROLES = re.compile(r"log_source_role_arns|LogSourceRoleArns")
SECRETS = re.compile(r"secret_arns|SecretArn")
LOG_GROUP = re.compile(r"aws_cloudwatch_log_group|LogGroup")
REPOSITORIES = re.compile(r"ecr_repository_arns|EcrRepositoryArns")


class Statement(object):
    def __init__(self, origin: str, sid: str, effect: Optional[str], actions: Optional[List[str]],
                 resources: List[str], principals: List[Tuple[str, str]],
                 conditions: List[Tuple[str, str, str]], forbidden: Set[str]) -> None:
        self.origin = origin
        self.sid = sid
        self.effect = effect
        self.actions = actions
        self.resources = resources
        self.principals = principals
        self.conditions = conditions
        self.forbidden = forbidden

    @property
    def kind(self) -> str:
        if not self.principals:
            return "identity"
        return "resource" if self.resources else "trust"

    def condition_keys(self) -> Set[str]:
        return set(key for _, key, _ in self.conditions)

    def __repr__(self) -> str:
        return "%s[%s]" % (self.origin, self.sid or "?")


# ------------------------------------------------------------------ Terraform

def _items(expr: str) -> List[str]:
    items = lib.hcl_list_items(expr)
    if items is None:
        return [expr.strip()]
    return [lib.hcl_string(item) if lib.hcl_string(item) is not None else item for item in items]


def _terraform_statement(origin: str, block: lib.HclBlock) -> Statement:
    attrs = block.attrs()
    principals = []  # type: List[Tuple[str, str]]
    for item in block.blocks("principals"):
        inner = item.attrs()
        kind = lib.hcl_string(inner.get("type", "")) or inner.get("type", "")
        principals.extend((kind, identifier) for identifier in _items(inner.get("identifiers", "[]")))
    conditions = []  # type: List[Tuple[str, str, str]]
    condition_blocks = block.blocks("condition")
    for dynamic in block.blocks("dynamic"):
        if dynamic.labels == ["condition"]:
            condition_blocks.extend(dynamic.blocks("content"))
    for item in condition_blocks:
        inner = item.attrs()
        conditions.append((lib.hcl_string(inner.get("test", "")) or "",
                           lib.hcl_string(inner.get("variable", "")) or inner.get("variable", ""),
                           inner.get("values", "")))
    forbidden = set(attrs) & {"not_actions", "not_resources"}
    if block.blocks("not_principals"):
        forbidden.add("not_principals")
    return Statement(
        origin=origin,
        sid=lib.hcl_string(attrs.get("sid", "")) or "",
        effect=lib.hcl_string(attrs["effect"]) if "effect" in attrs else None,
        actions=lib.hcl_string_list(attrs["actions"]) if "actions" in attrs else None,
        resources=_items(attrs["resources"]) if "resources" in attrs else [],
        principals=principals, conditions=conditions, forbidden=forbidden,
    )


def terraform_statements(text: str, origin: str) -> List[Statement]:
    """Statements of every `aws_iam_policy_document` in one Terraform file."""
    found = []  # type: List[Statement]
    for block in lib.hcl_blocks(text):
        if block.kind != "data" or block.labels[0] != "aws_iam_policy_document":
            continue
        name = "%s:%s" % (origin, block.labels[1])
        statements = block.blocks("statement")
        for dynamic in block.blocks("dynamic"):
            if dynamic.labels == ["statement"]:
                statements.extend(dynamic.blocks("content"))
        found.extend(_terraform_statement(name, statement) for statement in statements)
    return found


# -------------------------------------------------------------- CloudFormation

def _text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def _unwrap_if(node: Any) -> List[Any]:
    """The branches of an `Fn::If` that are not AWS::NoValue; other nodes as they are."""
    if isinstance(node, dict) and set(node) == {"Fn::If"}:
        branches = []  # type: List[Any]
        for branch in node["Fn::If"][1:]:
            if branch != {"Ref": "AWS::NoValue"}:
                branches.extend(_unwrap_if(branch))
        return branches
    return [node]


def _cfn_statement(origin: str, raw: Dict[str, Any]) -> Statement:
    actions = raw.get("Action")
    principals = []  # type: List[Tuple[str, str]]
    principal = raw.get("Principal")
    if isinstance(principal, str):
        principals.append(("*", principal))
    elif isinstance(principal, dict):
        for kind, value in principal.items():
            principals.extend((kind, _text(item)) for item in lib.as_list(value))
    conditions = []  # type: List[Tuple[str, str, str]]
    for branch in _unwrap_if(raw.get("Condition") or {}):
        for operator, body in branch.items():
            for key, value in body.items():
                conditions.append((operator, key, _text(value)))
    resources = []  # type: List[str]
    for branch in _unwrap_if(raw.get("Resource")):
        resources.extend(_text(item) for item in lib.as_list(branch))
    literal = all(isinstance(action, str) for action in lib.as_list(actions))
    return Statement(
        origin=origin, sid=str(raw.get("Sid", "")), effect=raw.get("Effect"),
        actions=[str(action) for action in lib.as_list(actions)] if actions and literal else None,
        resources=resources, principals=principals, conditions=conditions,
        forbidden=set(raw) & {"NotAction", "NotResource", "NotPrincipal"},
    )


def cloudformation_statements(template: Dict[str, Any], origin: str) -> List[Statement]:
    found = []  # type: List[Statement]
    for path, document in lib.policy_documents(template):
        name = "%s:%s" % (origin, ".".join(str(part) for part in path[1:]))
        for item in lib.as_list(document["Statement"]):
            for raw in _unwrap_if(item):
                found.append(_cfn_statement(name, raw))
    return found


# ---------------------------------------------------------------------- rules

def _all_match(statement: Statement, pattern: "re.Pattern") -> bool:
    return bool(statement.resources) and all(pattern.search(item) for item in statement.resources)


def _check_identity(statement: Statement, problems: List[str]) -> None:
    actions = set(statement.actions or [])
    where = repr(statement)
    if not statement.resources:
        problems.append("%s: grants actions without naming resources" % where)
        return
    if "*" in statement.resources and not actions <= WILDCARD_RESOURCE_OK:
        problems.append('%s: Resource "*" for %s' % (where, sorted(actions - WILDCARD_RESOURCE_OK)))
        return
    services = set(action.split(":", 1)[0] for action in actions)
    if len(services) != 1:
        problems.append("%s: mixes services %s in one statement" % (where, sorted(services)))
        return
    service = services.pop()
    if service == "s3":
        if _all_match(statement, LOG_BUCKET):
            if not actions <= LOG_READ:
                problems.append("%s: log buckets are read-only, found %s"
                                % (where, sorted(actions - LOG_READ)))
        elif _all_match(statement, INDEX):
            if not actions <= INDEX_OBJECT | INDEX_BUCKET:
                problems.append("%s: unexpected index bucket actions %s"
                                % (where, sorted(actions - INDEX_OBJECT - INDEX_BUCKET)))
        else:
            problems.append("%s: S3 access to something other than the log buckets or the "
                            "index bucket: %s" % (where, statement.resources))
    elif service == "kms":
        allowed = None  # type: Optional[Set[str]]
        if _all_match(statement, LOG_KEY):
            allowed = {"kms:Decrypt"}
        elif _all_match(statement, INDEX_KEY):
            allowed = {"kms:Decrypt", "kms:GenerateDataKey"}
        if allowed is None:
            problems.append("%s: KMS access to unexpected keys %s" % (where, statement.resources))
        elif not actions <= allowed:
            problems.append("%s: unexpected KMS actions %s" % (where, sorted(actions - allowed)))
        if "kms:ViaService" not in statement.condition_keys():
            problems.append("%s: KMS use must be limited with kms:ViaService" % where)
    elif service == "sqs":
        if not _all_match(statement, QUEUE):
            problems.append("%s: SQS access to something other than its queue" % where)
        if not actions <= QUEUE_CONSUME:
            problems.append("%s: unexpected SQS actions %s" % (where, sorted(actions - QUEUE_CONSUME)))
    elif service == "sts":
        if actions != {"sts:AssumeRole"} or not _all_match(statement, LOG_SOURCE_ROLES):
            problems.append("%s: may only assume the listed log-source roles" % where)
    elif actions <= STARTUP:
        families = {"secretsmanager": SECRETS, "logs": LOG_GROUP, "ecr": REPOSITORIES}
        if "*" not in statement.resources and not _all_match(statement, families[service]):
            problems.append("%s: unexpected resources %s" % (where, statement.resources))
    else:
        problems.append("%s: actions outside the allow list: %s" % (where, sorted(actions)))


def _check_resource_policy(statement: Statement, problems: List[str]) -> None:
    where = repr(statement)
    actions = set(statement.actions or [])
    services = [value for kind, value in statement.principals if kind == "Service"]
    if actions != {"sqs:SendMessage"} or services != ["s3.amazonaws.com"] \
            or len(statement.principals) != 1:
        problems.append("%s: the only grant in a resource policy is sqs:SendMessage to S3" % where)
    if not {"aws:SourceArn", "aws:SourceAccount"} <= statement.condition_keys():
        problems.append("%s: needs aws:SourceArn and aws:SourceAccount conditions" % where)
    if not _all_match(statement, QUEUE):
        problems.append("%s: must name the events queue" % where)


def _check_trust(statement: Statement, problems: List[str]) -> None:
    where = repr(statement)
    actions = set(statement.actions or [])
    for kind, value in statement.principals:
        if kind == "*" or value == "*":
            problems.append("%s: anyone could assume the role" % where)
        elif kind == "Service":
            if value not in TRUSTED_SERVICES or actions != {"sts:AssumeRole"}:
                problems.append("%s: unexpected service principal %s" % (where, value))
        elif kind == "AWS":
            keys = statement.condition_keys()
            if actions != {"sts:AssumeRole"} or "sts:ExternalId" not in keys:
                problems.append("%s: a cross-account principal needs sts:ExternalId" % where)
            if ":root" in value and "aws:PrincipalArn" not in keys:
                problems.append("%s: an account principal must be narrowed with "
                                "aws:PrincipalArn" % where)
        elif kind == "Federated":
            keys = " ".join(statement.condition_keys())
            if actions != {"sts:AssumeRoleWithWebIdentity"} or ":sub" not in keys:
                problems.append("%s: a federated principal needs a :sub condition" % where)
        else:
            problems.append("%s: unknown principal type %s" % (where, kind))


def violations(statements: List[Statement]) -> List[str]:
    """Every way the statements break the least-privilege rules; empty when they pass."""
    problems = []  # type: List[str]
    for statement in statements:
        where = repr(statement)
        if statement.effect not in ("Allow", "Deny"):
            problems.append("%s: Effect must be written out as Allow or Deny" % where)
            continue
        if statement.forbidden:
            problems.append("%s: uses %s" % (where, sorted(statement.forbidden)))
        if statement.actions is None:
            problems.append("%s: actions must be a literal list of strings" % where)
            continue
        if statement.effect == "Deny":
            # The only Deny in use: refuse requests that do not use TLS.
            if "aws:SecureTransport" not in statement.condition_keys():
                problems.append("%s: unexpected Deny statement" % where)
            continue
        wild = [action for action in statement.actions if "*" in action]
        if wild:
            problems.append("%s: wildcard action %s" % (where, wild))
            continue
        if statement.kind == "identity":
            _check_identity(statement, problems)
        elif statement.kind == "resource":
            _check_resource_policy(statement, problems)
        else:
            _check_trust(statement, problems)
    return problems


def granted(statements: List[Statement], pattern: "re.Pattern") -> Set[str]:
    """Actions that Allow statements of identity policies grant on a resource family."""
    actions = set()  # type: Set[str]
    for statement in statements:
        if statement.effect == "Allow" and statement.kind == "identity" \
                and _all_match(statement, pattern):
            actions |= set(statement.actions or [])
    return actions
