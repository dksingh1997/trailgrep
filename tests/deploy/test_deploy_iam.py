"""IAM policies in Terraform and CloudFormation are extracted and checked for least privilege.

The rules live in deploy_iam_rules.py. The second half of this file feeds the rules
policies that are wrong on purpose, to show that each rule fires.
"""

import os
import re

import pytest

import deploy_iam_rules as rules
import deploy_testlib as lib

TERRAFORM = os.path.join(lib.DEPLOY, "terraform")
CLOUDFORMATION = os.path.join(lib.DEPLOY, "cloudformation")
# Examples only call the modules; policies live in the two reusable modules.
TF_FILES = [p for p in lib.walk(TERRAFORM, (".tf",))]
CFN_FILES = lib.walk(CLOUDFORMATION, (".yaml", ".yml"))


def terraform_module_statements(name):
    found = []
    folder = os.path.join(TERRAFORM, name)
    for path in lib.walk(folder, (".tf",)):
        if os.path.dirname(path) == folder:
            found.extend(rules.terraform_statements(lib.read(path), "terraform/" + name))
    return found


def cloudformation_template_statements(name):
    template = lib.cfn_load(lib.read(os.path.join(CLOUDFORMATION, name)))
    return rules.cloudformation_statements(template, "cloudformation/" + name)


SOURCES = {
    "terraform/aws": lambda: terraform_module_statements("aws"),
    "terraform/aws-log-source": lambda: terraform_module_statements("aws-log-source"),
    "cloudformation/trailgrep-stack.yaml": lambda: cloudformation_template_statements("trailgrep-stack.yaml"),
    "cloudformation/trailgrep-log-access.yaml":
        lambda: cloudformation_template_statements("trailgrep-log-access.yaml"),
}
MAIN = ("terraform/aws", "cloudformation/trailgrep-stack.yaml")
LOG_ACCESS = ("terraform/aws-log-source", "cloudformation/trailgrep-log-access.yaml")


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_policies_are_found(source):
    statements = SOURCES[source]()
    assert len(statements) >= 5, "expected several statements in %s" % source
    kinds = set(statement.kind for statement in statements)
    assert kinds == {"identity", "resource", "trust"}, kinds


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_policies_are_least_privilege(source):
    problems = rules.violations(SOURCES[source]())
    assert problems == [], "\n" + "\n".join(problems)


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_no_wildcards_in_what_is_granted(source):
    for statement in SOURCES[source]():
        if statement.effect != "Allow":
            continue
        for action in statement.actions:
            assert action != "*" and not action.endswith(":*"), "%r grants %s" % (statement, action)
        if statement.kind == "identity":
            data = [a for a in statement.actions if a.split(":")[0] in ("s3", "sqs", "kms", "sts",
                                                                       "secretsmanager", "logs")]
            if data:
                assert "*" not in statement.resources, '%r: Resource "*" for %s' % (statement, data)


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_log_buckets_get_read_actions_only(source):
    statements = SOURCES[source]()
    on_logs = rules.granted(statements, rules.LOG_BUCKET)
    assert on_logs == {"s3:GetObject", "s3:ListBucket"}, sorted(on_logs)
    for statement in statements:
        writes = [a for a in statement.actions or []
                  if re.match(r"s3:(Put|Delete|Abort|Create|Restore|Replicate)", a)]
        if writes and statement.effect == "Allow":
            assert all(rules.INDEX.search(item) for item in statement.resources), \
                "%r writes outside the index bucket" % statement


@pytest.mark.parametrize("source", MAIN)
def test_service_role_can_do_its_job_and_no_more(source):
    statements = SOURCES[source]()
    index = rules.granted(statements, rules.INDEX)
    assert index == rules.INDEX_OBJECT | rules.INDEX_BUCKET
    queue = rules.granted(statements, rules.QUEUE)
    assert rules.QUEUE_REQUIRED <= queue <= rules.QUEUE_CONSUME
    assert rules.granted(statements, rules.LOG_KEY) == {"kms:Decrypt"}
    assert rules.granted(statements, rules.LOG_SOURCE_ROLES) == {"sts:AssumeRole"}
    services = set(a.split(":")[0] for s in statements if s.effect == "Allow" and s.kind == "identity"
                   for a in s.actions)
    assert services <= {"s3", "kms", "sqs", "sts", "secretsmanager", "logs", "ecr"}, services
    assert not services & {"iam", "ec2", "lambda", "organizations", "cloudformation"}


@pytest.mark.parametrize("source", LOG_ACCESS)
def test_cross_account_role_is_read_only_and_needs_the_external_id(source):
    statements = SOURCES[source]()
    granted = set(a for s in statements if s.effect == "Allow" and s.kind == "identity"
                  for a in s.actions)
    assert granted <= rules.LOG_READ | {"kms:Decrypt"} | rules.QUEUE_CONSUME, sorted(granted)
    trust = [s for s in statements if s.kind == "trust"]
    assert len(trust) == 1
    assert [kind for kind, _ in trust[0].principals] == ["AWS"]
    assert {"sts:ExternalId", "aws:PrincipalArn"} <= trust[0].condition_keys()
    operators = dict((key, operator) for operator, key, _ in trust[0].conditions)
    assert operators["sts:ExternalId"] == "StringEquals"


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_s3_may_only_notify_the_queue_for_the_named_buckets(source):
    sends = [s for s in SOURCES[source]() if s.kind == "resource" and s.effect == "Allow"]
    assert len(sends) == 1
    statement = sends[0]
    assert statement.actions == ["sqs:SendMessage"]
    values = dict((key, value) for _, key, value in statement.conditions)
    assert rules.LOG_BUCKET.search(values["aws:SourceArn"]), values
    assert re.search(r"account_id|AWS::AccountId", values["aws:SourceAccount"]), values


@pytest.mark.parametrize("source", sorted(SOURCES))
def test_transport_must_be_encrypted(source):
    denies = [s for s in SOURCES[source]() if s.effect == "Deny"]
    assert denies, "%s needs a deny-without-TLS statement" % source
    for statement in denies:
        assert ("Bool", "aws:SecureTransport") in [(op, key) for op, key, _ in statement.conditions]


@pytest.mark.parametrize("path", TF_FILES, ids=[lib.rel(p) for p in TF_FILES])
def test_terraform_policies_all_come_from_policy_documents(path):
    for block in lib.hcl_blocks(lib.read(path)):
        if block.kind != "resource":
            continue
        attrs = block.attrs()
        for key in ("policy", "assume_role_policy"):
            if key in attrs:
                assert attrs[key].startswith("data.aws_iam_policy_document."), \
                    "%r: %s must come from an aws_iam_policy_document" % (block, key)
        assert block.labels[0] not in (
            "aws_iam_role_policy_attachment", "aws_iam_policy_attachment",
            "aws_iam_user", "aws_iam_access_key", "aws_iam_user_policy",
        ), "%r: no managed policy attachments and no IAM users" % block
        assert "managed_policy_arns" not in attrs and "inline_policy" not in block.body


@pytest.mark.parametrize("path", CFN_FILES, ids=[lib.rel(p) for p in CFN_FILES])
def test_cloudformation_uses_no_managed_policies_or_users(path):
    template = lib.cfn_load(lib.read(path))
    for name, resource in template["Resources"].items():
        assert resource["Type"] not in ("AWS::IAM::User", "AWS::IAM::AccessKey",
                                        "AWS::IAM::ManagedPolicy"), name
        assert "ManagedPolicyArns" not in (resource.get("Properties") or {}), name


# ------------------------------------------------ the rules catch bad policies

def cfn(statement):
    return rules.cloudformation_statements(
        {"Resources": {"P": {"Properties": {"PolicyDocument": {"Statement": [statement]}}}}}, "t")


def hcl(body):
    return rules.terraform_statements(
        'data "aws_iam_policy_document" "t" {\n  statement {\n%s\n  }\n}\n' % body, "t")


LOGS = {"Fn::Sub": "arn:aws:s3:::${LogBucketName}/*"}
INDEX = {"Fn::GetAtt": ["IndexBucket", "Arn"]}
QUEUE = {"Fn::GetAtt": ["EventsQueue", "Arn"]}

BAD = [
    ("wildcard action", cfn({"Effect": "Allow", "Action": "*", "Resource": LOGS}), "wildcard action"),
    ("s3:*", cfn({"Effect": "Allow", "Action": "s3:*", "Resource": LOGS}), "wildcard action"),
    ("s3:Get*", cfn({"Effect": "Allow", "Action": ["s3:Get*"], "Resource": LOGS}), "wildcard action"),
    ("star resource", cfn({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}),
     'Resource "*"'),
    ("write to logs", cfn({"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                           "Resource": LOGS}), "read-only"),
    ("delete logs", cfn({"Effect": "Allow", "Action": "s3:DeleteObject", "Resource": LOGS}),
     "read-only"),
    ("other bucket", cfn({"Effect": "Allow", "Action": "s3:GetObject",
                          "Resource": "arn:aws:s3:::somewhere-else/*"}), "something other than"),
    ("bucket admin", cfn({"Effect": "Allow", "Action": "s3:PutBucketPolicy", "Resource": INDEX}),
     "unexpected index bucket actions"),
    ("kms any key", cfn({"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}),
     'Resource "*"'),
    ("kms no via", cfn({"Effect": "Allow", "Action": "kms:Decrypt",
                        "Resource": {"Ref": "LogBucketKmsKeyArns"}}), "kms:ViaService"),
    ("kms encrypt logs", cfn({"Effect": "Allow", "Action": ["kms:Decrypt", "kms:Encrypt"],
                              "Resource": {"Ref": "LogBucketKmsKeyArns"},
                              "Condition": {"StringLike": {"kms:ViaService": "s3.*"}}}),
     "unexpected KMS actions"),
    ("queue admin", cfn({"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:PurgeQueue"],
                         "Resource": QUEUE}), "unexpected SQS actions"),
    ("any queue", cfn({"Effect": "Allow", "Action": "sqs:ReceiveMessage",
                       "Resource": "arn:aws:sqs:*:*:*"}), "other than its queue"),
    ("assume anything", cfn({"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Resource": "arn:aws:iam::*:role/*"}), "log-source roles"),
    ("iam", cfn({"Effect": "Allow", "Action": "iam:PassRole", "Resource": INDEX}),
     "outside the allow list"),
    ("not action", cfn({"Effect": "Allow", "NotAction": "iam:*", "Resource": LOGS}), "NotAction"),
    ("no effect", cfn({"Action": "s3:GetObject", "Resource": LOGS}), "Effect must be written"),
    ("open trust", cfn({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"}),
     "anyone could assume"),
    ("no external id", cfn({"Effect": "Allow", "Action": "sts:AssumeRole",
                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"}}),
     "sts:ExternalId"),
    ("unknown service", cfn({"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Principal": {"Service": "lambda.amazonaws.com"}}),
     "unexpected service principal"),
    ("open queue", cfn({"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": QUEUE,
                        "Principal": {"Service": "s3.amazonaws.com"}}), "aws:SourceArn"),
    ("public queue", cfn({"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": QUEUE,
                          "Principal": "*"}), "sqs:SendMessage to S3"),
    ("stray deny", cfn({"Effect": "Deny", "Action": "s3:GetObject", "Resource": LOGS}),
     "unexpected Deny"),
    ("hcl star", hcl('    effect = "Allow"\n    actions = ["s3:*"]\n'
                     '    resources = local.log_bucket_arns'), "wildcard action"),
    ("hcl write logs", hcl('    effect = "Allow"\n    actions = ["s3:PutObject"]\n'
                           '    resources = local.log_object_arns'), "read-only"),
    ("hcl star resource", hcl('    effect = "Allow"\n    actions = ["sqs:ReceiveMessage"]\n'
                              '    resources = ["*"]'), 'Resource "*"'),
    ("hcl computed actions", hcl('    effect = "Allow"\n    actions = var.actions\n'
                                 '    resources = local.log_object_arns'), "literal list"),
    ("hcl no effect", hcl('    actions = ["s3:GetObject"]\n'
                          '    resources = local.log_object_arns'), "Effect must be written"),
    ("hcl not_actions", hcl('    effect = "Allow"\n    not_actions = ["iam:*"]\n'
                            '    actions = ["s3:GetObject"]\n'
                            '    resources = local.log_object_arns'), "not_actions"),
]


@pytest.mark.parametrize("statements, expected", [(s, e) for _, s, e in BAD],
                         ids=[name for name, _, _ in BAD])
def test_rules_reject(statements, expected):
    problems = rules.violations(statements)
    assert problems and any(expected in problem for problem in problems), problems


GOOD = [
    cfn({"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": LOGS}),
    cfn({"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"}),
    cfn({"Fn::If": ["HasLogs", {"Effect": "Allow", "Action": "s3:ListBucket",
                                "Resource": {"Fn::Split": [",", {"Ref": "LogBucketNames"}]}},
                    {"Ref": "AWS::NoValue"}]}),
    cfn({"Effect": "Deny", "Action": "s3:*", "Resource": "*", "Principal": "*",
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}}),
    hcl('    effect = "Allow"\n    actions = ["s3:GetObject"]\n    resources = local.log_object_arns'),
]


@pytest.mark.parametrize("statements", GOOD)
def test_rules_accept(statements):
    assert statements, "the statement was not extracted"
    assert rules.violations(statements) == []
