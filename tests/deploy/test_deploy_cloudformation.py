"""CloudFormation templates: required keys, parameter constraints, references, outputs.

The templates are not deployed and cfn-lint is not available here. These tests load the
YAML with a loader that understands the short-form tags and check what can be checked
from the document alone.
"""

import os
import re

import pytest

import deploy_testlib as lib

FOLDER = os.path.join(lib.DEPLOY, "cloudformation")
NAMES = ("trailgrep-log-access.yaml", "trailgrep-stack.yaml")
TEMPLATES = {name: lib.cfn_load(lib.read(os.path.join(FOLDER, name))) for name in NAMES}
MAIN = TEMPLATES["trailgrep-stack.yaml"]
LOG_ACCESS = TEMPLATES["trailgrep-log-access.yaml"]

CONSTRAINT_KEYS = {"AllowedPattern", "AllowedValues", "MinValue", "MaxValue", "MinLength",
                   "MaxLength"}
RESOURCE_KEYS = {"Type", "Properties", "Condition", "DependsOn", "DeletionPolicy",
                 "UpdateReplacePolicy", "Metadata"}
INTRINSICS = {"Ref", "Condition", "Fn::Sub", "Fn::GetAtt", "Fn::Join", "Fn::If", "Fn::Equals",
              "Fn::Not", "Fn::And", "Fn::Or", "Fn::Select", "Fn::Split"}


def test_both_templates_exist_and_no_others_are_unchecked():
    found = set(os.path.basename(p) for p in lib.walk(FOLDER, (".yaml", ".yml", ".json")))
    assert found == set(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_required_top_level_keys(name):
    template = TEMPLATES[name]
    assert template["AWSTemplateFormatVersion"] == "2010-09-09"
    for key in ("Description", "Parameters", "Resources", "Outputs"):
        assert template.get(key), "%s has no %s" % (name, key)
    allowed = {"AWSTemplateFormatVersion", "Description", "Metadata", "Parameters", "Rules",
               "Mappings", "Conditions", "Resources", "Outputs"}
    assert set(template) <= allowed, sorted(set(template) - allowed)
    description = template["Description"]
    assert 40 < len(description) <= 1024, "a description may be at most 1024 bytes"
    assert "24 December 2026" in description and "not yet deployed" in description


@pytest.mark.parametrize("name", NAMES)
def test_parameters_are_described_and_constrained(name):
    for key, parameter in TEMPLATES[name]["Parameters"].items():
        assert parameter["Type"] in ("String", "Number"), key
        assert len(parameter.get("Description", "")) > 20, "%s needs a description" % key
        assert CONSTRAINT_KEYS & set(parameter), "%s has no constraint" % key
        if "AllowedPattern" in parameter:
            pattern = re.compile(parameter["AllowedPattern"])
            assert parameter["AllowedPattern"].startswith("^"), key
            assert parameter["AllowedPattern"].endswith("$"), key
            assert parameter.get("ConstraintDescription"), "%s needs a ConstraintDescription" % key
            if "Default" in parameter:
                assert pattern.match(str(parameter["Default"])), \
                    "the default of %s does not match its own pattern" % key
        if "AllowedValues" in parameter and "Default" in parameter:
            assert parameter["Default"] in parameter["AllowedValues"], key
        if "MinValue" in parameter and "Default" in parameter:
            assert parameter["MinValue"] <= parameter["Default"] <= parameter["MaxValue"], key


PATTERN_CASES = [
    ("trailgrep-stack.yaml", "LogBucketNames", ["", "example-logs", "a-b.c,example-logs-2"],
     ["arn:aws:s3:::example-logs", "s3://example-logs", "a, b", "UPPER", "a,"]),
    ("trailgrep-stack.yaml", "LogBucketKmsKeyArns",
     ["", "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"],
     ["alias/aws/s3", "arn:aws:kms:us-east-1:111122223333:alias/logs", "*"]),
    ("trailgrep-stack.yaml", "LogSourceRoleArns",
     ["", "arn:aws:iam::111122223333:role/trailgrep-log-access",
      "arn:aws:iam::111122223333:role/a,arn:aws-us-gov:iam::444455556666:role/b"],
     ["arn:aws:iam::111122223333:user/alice", "trailgrep-log-access", "*"]),
    ("trailgrep-stack.yaml", "AllowedCidr", ["", "10.0.0.0/16", "198.51.100.0/24"],
     ["0.0.0.0/0", "10.0.0.0", "10.0.0.0/33", "everyone"]),
    ("trailgrep-stack.yaml", "TrailgrepImage",
     ["", "111122223333.dkr.ecr.us-east-1.amazonaws.com/trailgrep:0.1.0",
      "registry.example.com:5000/trailgrep:0.1.0", "trailgrep@sha256:" + "a" * 64],
     ["trailgrep", "registry.example.com:5000/trailgrep", "trailgrep:"]),
    ("trailgrep-stack.yaml", "SecretKeySecretArn",
     ["", "arn:aws:secretsmanager:us-east-1:111122223333:secret:trailgrep/secret-key-AbCdEf"],
     ["trailgrep/secret-key", "plain-text-secret"]),
    ("trailgrep-stack.yaml", "VpcId", ["", "vpc-0123456789abcdef0"], ["subnet-0123", "vpc-XYZ"]),
    ("trailgrep-log-access.yaml", "TrailgrepRoleArn",
     ["arn:aws:iam::111122223333:role/trailgrep-service"],
     ["", "arn:aws:iam::111122223333:root", "arn:aws:iam::1111:role/x", "*"]),
    ("trailgrep-log-access.yaml", "ExternalId", ["0123456789abcdef", "a" * 128],
     ["has space in it 123", "quote\"0123456789abc"]),
    ("trailgrep-log-access.yaml", "LogBucketName", ["example-org-cloudtrail-logs"],
     ["", "arn:aws:s3:::x", "s3://bucket", "Bucket_Name"]),
    ("trailgrep-log-access.yaml", "LogBucketPrefix", ["", "AWSLogs/", "AWSLogs/o-abc123/"],
     ["/AWSLogs", "AWSLogs/*", "logs?"]),
]


@pytest.mark.parametrize("name, key, good, bad", PATTERN_CASES,
                         ids=["%s:%s" % (case[0], case[1]) for case in PATTERN_CASES])
def test_parameter_patterns_accept_and_reject(name, key, good, bad):
    pattern = re.compile(TEMPLATES[name]["Parameters"][key]["AllowedPattern"])
    for value in good:
        assert pattern.fullmatch(value), "%s should accept %r" % (key, value)
    for value in bad:
        assert not pattern.fullmatch(value), "%s should reject %r" % (key, value)


def test_external_id_length_is_enforced():
    parameter = LOG_ACCESS["Parameters"]["ExternalId"]
    assert parameter["MinLength"] >= 16 and parameter["MaxLength"] <= 1224
    assert parameter.get("NoEcho") is True
    assert "Default" not in parameter, "the external id must never have a default"


@pytest.mark.parametrize("name", NAMES)
def test_every_reference_has_a_target(name):
    template = TEMPLATES[name]
    parameters = set(template["Parameters"])
    resources = set(template["Resources"])
    conditions = set(template.get("Conditions", {}))
    for kind, target, path in lib.cfn_references(template):
        where = ".".join(str(part) for part in path)
        if kind == "ref":
            assert target in parameters | resources | lib.PSEUDO_PARAMETERS, \
                "%s: !Ref %s has no target" % (where, target)
        elif kind == "att":
            assert target in resources, "%s: %s is not a resource" % (where, target)
        else:
            assert target in conditions, "%s: condition %s is not defined" % (where, target)


@pytest.mark.parametrize("name", NAMES)
def test_every_parameter_and_condition_is_used(name):
    template = TEMPLATES[name]
    references = lib.cfn_references(template)
    refs = set(target for kind, target, _ in references if kind == "ref")
    used_conditions = set(target for kind, target, _ in references if kind == "condition")
    assert set(template["Parameters"]) - refs == set()
    assert set(template.get("Conditions", {})) - used_conditions == set()
    grouped = [key for group in template["Metadata"]["AWS::CloudFormation::Interface"]
               ["ParameterGroups"] for key in group["Parameters"]]
    assert sorted(grouped) == sorted(template["Parameters"]), \
        "the console grouping must list every parameter once"


@pytest.mark.parametrize("name", NAMES)
def test_references_respect_conditions(name):
    """A resource without a condition must not depend on a conditional resource."""
    template = TEMPLATES[name]
    resources = template["Resources"]
    conditional = set(key for key, value in resources.items() if "Condition" in value)
    for key, resource in resources.items():
        if key in conditional:
            continue
        for kind, target, path in lib.cfn_references({"Resources": {key: resource}}):
            if kind == "condition" or target not in conditional:
                continue
            # Allowed only inside an Fn::If branch.
            node = resource
            guarded = False
            for part in path[2:]:
                if isinstance(node, dict) and "Fn::If" in node:
                    guarded = True
                node = node[part]
            assert guarded, "%s refers to conditional resource %s without Fn::If" % (key, target)


@pytest.mark.parametrize("name", NAMES)
def test_resources_and_outputs_are_well_formed(name):
    template = TEMPLATES[name]
    for key, resource in template["Resources"].items():
        assert re.match(r"^[A-Za-z0-9]+$", key), "logical ids are alphanumeric: %s" % key
        assert re.match(r"^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$", resource["Type"]), key
        assert set(resource) <= RESOURCE_KEYS, "%s: %s" % (key, sorted(set(resource) - RESOURCE_KEYS))
        assert isinstance(resource.get("Properties"), dict), key
    for key, output in template["Outputs"].items():
        assert len(output.get("Description", "")) > 15, "output %s needs a description" % key
        assert "Value" in output
        assert set(output) <= {"Description", "Value", "Condition", "Export"}
    assert len(template["Outputs"]) >= 4


@pytest.mark.parametrize("name", NAMES)
def test_only_known_intrinsic_functions_are_used(name):
    for path, node in lib.walk_nodes(TEMPLATES[name]):
        if isinstance(node, dict):
            for key in node:
                if isinstance(key, str) and key.startswith("Fn::"):
                    assert key in INTRINSICS, "%s at %s" % (key, path)
        if isinstance(node, dict) and "Fn::If" in node:
            assert len(node["Fn::If"]) == 3, path
        if isinstance(node, dict) and "Fn::GetAtt" in node:
            assert len(node["Fn::GetAtt"]) == 2, path


def test_main_stack_has_the_resources_the_brief_lists():
    types = dict((key, value["Type"]) for key, value in MAIN["Resources"].items())
    for key, kind in (("IndexBucket", "AWS::S3::Bucket"), ("ServiceRole", "AWS::IAM::Role"),
                      ("EventsQueue", "AWS::SQS::Queue"), ("DeadLetterQueue", "AWS::SQS::Queue"),
                      ("EventsQueuePolicy", "AWS::SQS::QueuePolicy"),
                      ("TaskDefinition", "AWS::ECS::TaskDefinition"),
                      ("Service", "AWS::ECS::Service")):
        assert types.get(key) == kind, key
    assert set(MAIN["Outputs"]) >= {"IndexBucketName", "ServiceRoleArn", "QueueUrl", "QueueArn",
                                    "DeadLetterQueueUrl"}


def test_index_bucket_is_private_encrypted_unversioned_and_retained():
    bucket = MAIN["Resources"]["IndexBucket"]
    assert bucket["DeletionPolicy"] == "Retain" and bucket["UpdateReplacePolicy"] == "Retain"
    properties = bucket["Properties"]
    assert properties["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True, "BlockPublicPolicy": True,
        "IgnorePublicAcls": True, "RestrictPublicBuckets": True,
    }
    rule = properties["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]
    assert rule["ServerSideEncryptionByDefault"]["SSEAlgorithm"] == {
        "Fn::If": ["HasIndexKey", "aws:kms", "AES256"]}
    assert "VersioningConfiguration" not in properties, "versioning must stay off"
    lifecycle = properties["LifecycleConfiguration"]["Rules"]
    assert lifecycle[0]["Status"] == "Enabled"
    assert lifecycle[0]["AbortIncompleteMultipartUpload"] == {
        "DaysAfterInitiation": {"Ref": "IncompleteUploadDays"}}
    assert properties["OwnershipControls"]["Rules"] == [{"ObjectOwnership": "BucketOwnerEnforced"}]


@pytest.mark.parametrize("name", NAMES)
def test_queue_has_a_dead_letter_queue_and_encryption(name):
    resources = TEMPLATES[name]["Resources"]
    events = resources["EventsQueue"]["Properties"]
    assert events["RedrivePolicy"]["deadLetterTargetArn"] == {
        "Fn::GetAtt": ["DeadLetterQueue", "Arn"]}
    assert events["SqsManagedSseEnabled"] is True
    assert resources["DeadLetterQueue"]["Properties"]["SqsManagedSseEnabled"] is True
    assert events["ReceiveMessageWaitTimeSeconds"] == 20
    assert resources["EventsQueuePolicy"]["Properties"]["Queues"] == [{"Ref": "EventsQueue"}]


def test_fargate_task_matches_the_specs_and_never_runs_twice():
    task = MAIN["Resources"]["TaskDefinition"]["Properties"]
    containers = dict((c["Name"], c) for c in task["ContainerDefinitions"])
    assert list(containers) == ["quickwit", "trailgrep"]
    trailgrep = containers["trailgrep"]
    assert trailgrep["Command"] == ["serve"] and "serve" in lib.cli_commands()
    api_port = lib.spec_default_port("LISTEN")
    engine_port = lib.spec_default_port("ENGINE_URL")
    assert trailgrep["PortMappings"] == [{"ContainerPort": api_port, "Protocol": "tcp"}]
    env = dict((item["Name"], item["Value"]) for item in trailgrep["Environment"])
    assert env["TRAILGREP_LISTEN"] == "0.0.0.0:%d" % api_port
    assert env["TRAILGREP_ENGINE_URL"] == "http://127.0.0.1:%d" % engine_port
    names = set(env) | set(item["Name"] for item in trailgrep["Secrets"])
    assert set(n for n in names if n.startswith("TRAILGREP_")) <= lib.spec_variables()
    assert {"TRAILGREP_SECRET_KEY", "TRAILGREP_ADMIN_API_KEY"} == set(i["Name"] for i in trailgrep["Secrets"])
    assert trailgrep["DependsOn"] == [{"ContainerName": "quickwit", "Condition": "HEALTHY"}]
    quickwit = containers["quickwit"]
    assert {"Name": "QW_LISTEN_ADDRESS", "Value": "127.0.0.1"} in quickwit["Environment"], \
        "the engine has no authentication and must stay on the loopback address"
    assert "PortMappings" not in quickwit
    assert MAIN["Parameters"]["QuickwitImage"]["Default"] == "quickwit/quickwit:0.9.3"
    for container in containers.values():
        assert 1 <= container["HealthCheck"]["Retries"] <= 10, "ECS allows at most 10 retries"
    service = MAIN["Resources"]["Service"]["Properties"]
    assert service["DesiredCount"] == 1
    assert service["DeploymentConfiguration"] == {"MinimumHealthyPercent": 0, "MaximumPercent": 100}
    ingress = MAIN["Resources"]["ServiceSecurityGroup"]["Properties"]["SecurityGroupIngress"]
    rule = ingress["Fn::If"][1][0]
    assert rule["FromPort"] == rule["ToPort"] == api_port
    assert rule["CidrIp"] == {"Ref": "AllowedCidr"}


def test_log_access_template_wires_role_and_queue():
    resources = LOG_ACCESS["Resources"]
    assert resources["LogAccessRole"]["Type"] == "AWS::IAM::Role"
    assert resources["LogAccessRole"]["Properties"]["MaxSessionDuration"] == 3600
    for key in ("EventsQueue", "DeadLetterQueue", "EventsQueuePolicy"):
        assert resources[key]["Condition"] == "ShouldCreateQueue"
    assert set(LOG_ACCESS["Outputs"]) >= {"RoleArn", "QueueUrl", "QueueArn"}
    for key in ("QueueUrl", "QueueArn", "DeadLetterQueueUrl"):
        assert LOG_ACCESS["Outputs"][key]["Condition"] == "ShouldCreateQueue"
