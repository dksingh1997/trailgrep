"""Every YAML and JSON file under `deploy/` parses, and the helper parsers behave."""

import json
import os

import pytest
import yaml

import deploy_testlib as lib

YAML_FILES = [
    path for path in lib.walk(lib.DEPLOY, (".yaml", ".yml"))
    # Helm templates are Go templates that produce YAML; they are checked in
    # test_deploy_helm.py instead.
    if os.sep + "templates" + os.sep not in path
]
JSON_FILES = lib.walk(lib.DEPLOY, (".json",))

EXPECTED = (
    "docker/Dockerfile",
    "docker/docker-compose.yml",
    "docker/docker-compose.tls.yml",
    "docker/env.example",
    "docker/quickwit.yaml",
    "docker/README.md",
    "local/install.sh",
    "local/README.md",
    "terraform/aws/README.md",
    "terraform/aws/variables.tf",
    "terraform/aws/outputs.tf",
    "terraform/aws/examples",
    "terraform/aws-log-source/README.md",
    "terraform/aws-log-source/main.tf",
    "cloudformation/trailgrep-log-access.yaml",
    "cloudformation/trailgrep-stack.yaml",
    "cloudformation/README.md",
    "helm/trailgrep/Chart.yaml",
    "helm/trailgrep/values.yaml",
    "helm/trailgrep/templates/deployment.yaml",
    "helm/trailgrep/templates/service.yaml",
    "helm/trailgrep/templates/configmap.yaml",
    "helm/trailgrep/templates/serviceaccount.yaml",
    "systemd/trailgrep.service",
    "systemd/trailgrep-quickwit.service",
    "systemd/trailgrep.env.example",
    "systemd/trailgrep-backup.service",
    "systemd/trailgrep-backup.timer",
    "systemd/README.md",
)


@pytest.mark.parametrize("name", EXPECTED)
def test_expected_file_exists(name):
    assert os.path.exists(os.path.join(lib.DEPLOY, name)), "deploy/%s is missing" % name


def test_there_are_yaml_files():
    assert YAML_FILES, "no YAML files found under deploy/"


@pytest.mark.parametrize("path", YAML_FILES, ids=[lib.rel(p) for p in YAML_FILES])
def test_yaml_parses(path):
    text = lib.read(path)
    assert "\t" not in text, "%s contains a tab character" % lib.rel(path)
    if lib.is_cloudformation(path):
        documents = [lib.cfn_load(text)]
    else:
        documents = list(yaml.safe_load_all(text))
    assert documents and all(document is not None for document in documents), \
        "%s is empty" % lib.rel(path)


@pytest.mark.parametrize("path", JSON_FILES, ids=[lib.rel(p) for p in JSON_FILES])
def test_json_parses(path):
    json.loads(lib.read(path))


def test_env_example_is_not_a_dotfile():
    names = [os.path.basename(path) for path in lib.walk(lib.DEPLOY)]
    assert "env.example" in names
    assert not [name for name in names if name.startswith(".env")], \
        "no file under deploy/ may be named .env*"


# ------------------------------------------------------------ the helper parsers


def test_cfn_loader_turns_short_tags_into_long_form():
    template = lib.cfn_load(
        "A: !Ref Thing\n"
        "B: !GetAtt Role.Arn\n"
        "C: !Sub 'arn:${AWS::Partition}:s3:::${Bucket}/*'\n"
        "D: !If [HasKey, !Ref Key, !Ref 'AWS::NoValue']\n"
        "E: !Join [',', [a, b]]\n"
    )
    assert template["A"] == {"Ref": "Thing"}
    assert template["B"] == {"Fn::GetAtt": ["Role", "Arn"]}
    assert template["C"] == {"Fn::Sub": "arn:${AWS::Partition}:s3:::${Bucket}/*"}
    assert template["D"] == {"Fn::If": ["HasKey", {"Ref": "Key"}, {"Ref": "AWS::NoValue"}]}
    assert template["E"] == {"Fn::Join": [",", ["a", "b"]]}


def test_cfn_loader_is_safe():
    with pytest.raises(yaml.YAMLError):
        lib.cfn_load("A: !!python/object/apply:os.system ['true']\n")


def test_cfn_references_finds_every_kind():
    template = lib.cfn_load(
        "Conditions:\n"
        "  HasKey: !Not [!Equals [!Ref KeyArn, '']]\n"
        "  Both: !And [!Condition HasKey, !Condition Other]\n"
        "Resources:\n"
        "  Queue:\n"
        "    Type: AWS::SQS::Queue\n"
        "    Condition: HasKey\n"
        "    DependsOn: Role\n"
        "    Properties:\n"
        "      Name: !Sub '${AWS::StackName}-${Prefix}-${Role.Arn}-${!Literal}'\n"
        "      Other: !Sub ['${Local}-${Bucket}', {Local: x}]\n"
        "      Arn: !GetAtt Dead.Arn\n"
        "      Pick: !If [Both, a, b]\n"
    )
    found = set((kind, target) for kind, target, _ in lib.cfn_references(template))
    assert found == {
        ("ref", "KeyArn"), ("condition", "HasKey"), ("condition", "Other"),
        ("att", "Role"), ("ref", "AWS::StackName"), ("ref", "Prefix"), ("ref", "Bucket"),
        ("att", "Dead"), ("condition", "Both"),
    }


HCL_SAMPLE = '''
# a comment with a brace {
variable "names" {
  type    = list(string)
  default = []  // trailing comment }
}

locals {
  arns = [for name in var.names : "arn:aws:s3:::${name}/*"]
  note = "a } inside a string, and an escaped $${literal}"
}

data "aws_iam_policy_document" "read" {
  statement {
    sid     = "Read"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
    ]
    resources = concat(local.arns, ["arn:aws:s3:::fixed"])
  }

  dynamic "statement" {
    for_each = length(var.names) > 0 ? [1] : []
    content {
      actions   = ["kms:Decrypt"]
      resources = var.names
    }
  }
}

resource "aws_instance" "x" {
  user_data = <<-EOT
    #!/bin/bash
    echo "{ not a block"
  EOT
}
'''


def test_hcl_scanner_finds_blocks_and_attributes():
    lib.hcl_check_balanced(HCL_SAMPLE)
    blocks = lib.hcl_blocks(HCL_SAMPLE)
    assert [(b.kind, b.labels) for b in blocks] == [
        ("variable", ["names"]),
        ("locals", []),
        ("data", ["aws_iam_policy_document", "read"]),
        ("resource", ["aws_instance", "x"]),
    ]
    assert blocks[0].attrs() == {"type": "list(string)", "default": "[]"}
    document = blocks[2]
    statement = document.blocks("statement")[0]
    attrs = statement.attrs()
    assert lib.hcl_string(attrs["sid"]) == "Read"
    assert lib.hcl_string_list(attrs["actions"]) == ["s3:GetObject", "s3:ListBucket"]
    assert lib.hcl_string_list(attrs["resources"]) is None
    dynamic = document.blocks("dynamic")[0]
    assert dynamic.labels == ["statement"]
    content = dynamic.blocks("content")[0]
    assert lib.hcl_string_list(content.attrs()["actions"]) == ["kms:Decrypt"]
    assert "user_data" in blocks[3].attrs()


@pytest.mark.parametrize("text", [
    "resource \"a\" \"b\" {\n  x = [1, 2\n}\n",
    "locals {\n  a = (1 + 2\n",
    "locals {\n}\n}\n",
    "locals {\n  a = \"unterminated\n}\n",
])
def test_hcl_scanner_rejects_unbalanced_text(text):
    with pytest.raises(lib.HclError):
        lib.hcl_check_balanced(text)


def test_spec_readers_see_the_documented_names():
    names = lib.spec_variables()
    assert {"TRAILGREP_DATA_DIR", "TRAILGREP_ENGINE_URL", "TRAILGREP_LISTEN", "TRAILGREP_SECRET_KEY",
            "TRAILGREP_ADMIN_API_KEY", "TRAILGREP_OBJSTORE_URL", "TRAILGREP_API_URL",
            "TRAILGREP_API_KEY"} <= names
    assert "serve" in lib.cli_commands() and "demo" in lib.cli_commands()
    assert "/healthz" in lib.api_paths()
    assert lib.spec_default_port("LISTEN") == 8280
    assert lib.spec_default_port("ENGINE_URL") == 7280
    assert "validate" in lib.cli_subcommands()["rules"]
