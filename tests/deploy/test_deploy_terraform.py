"""Terraform modules: structure, variables, references and the required resources.

Terraform itself is not run. These tests read the HCL with the scanner in
deploy_testlib, which is enough to catch unbalanced brackets, undeclared or unused
variables, references to things that do not exist and missing safety settings.
"""

import os
import re
import subprocess

import pytest

import deploy_testlib as lib

TERRAFORM = os.path.join(lib.DEPLOY, "terraform")
TF_FILES = lib.walk(TERRAFORM, (".tf",))
MODULE_DIRS = sorted(set(os.path.dirname(path) for path in TF_FILES))
REUSABLE = [os.path.join(TERRAFORM, "aws"), os.path.join(TERRAFORM, "aws-log-source")]
EXAMPLES = [path for path in MODULE_DIRS if os.sep + "examples" + os.sep in path]

META_ARGUMENTS = {"source", "version", "providers", "count", "for_each", "depends_on"}


class Module(object):
    """Everything declared in the .tf files of one directory."""

    def __init__(self, folder):
        self.folder = folder
        self.files = [p for p in lib.walk(folder, (".tf",)) if os.path.dirname(p) == folder]
        self.blocks = []
        self.structure = ""
        for path in self.files:
            text = lib.read(path)
            self.blocks.extend(lib.hcl_blocks(text))
            self.structure += lib.hcl_scan(text)[1] + "\n"

    def kind(self, kind):
        return [block for block in self.blocks if block.kind == kind]

    @property
    def variables(self):
        return {block.labels[0]: block for block in self.kind("variable")}

    @property
    def outputs(self):
        return {block.labels[0]: block for block in self.kind("output")}

    @property
    def locals(self):
        names = set()
        for block in self.kind("locals"):
            names |= set(block.attrs())
        return names

    @property
    def resources(self):
        return set((block.labels[0], block.labels[1]) for block in self.kind("resource"))

    @property
    def data(self):
        return set((block.labels[0], block.labels[1]) for block in self.kind("data"))

    @property
    def modules(self):
        return {block.labels[0]: block for block in self.kind("module")}

    def resource(self, kind, name=None):
        found = [b for b in self.kind("resource")
                 if b.labels[0] == kind and (name is None or b.labels[1] == name)]
        assert found, "no resource %s %s in %s" % (kind, name or "", lib.rel(self.folder))
        return found


MODULES = {folder: Module(folder) for folder in MODULE_DIRS}
AWS = MODULES[REUSABLE[0]]
LOG_SOURCE = MODULES[REUSABLE[1]]


def ids(paths):
    return [lib.rel(path) for path in paths]


def test_modules_exist():
    assert set(REUSABLE) <= set(MODULE_DIRS)
    assert len(EXAMPLES) >= 3, "the aws module needs an examples/ folder with several examples"


@pytest.mark.parametrize("path", TF_FILES, ids=ids(TF_FILES))
def test_brackets_are_balanced(path):
    lib.hcl_check_balanced(lib.read(path))


@pytest.mark.parametrize("path", TF_FILES, ids=ids(TF_FILES))
def test_only_known_top_level_blocks(path):
    known = {"terraform", "provider", "variable", "locals", "data", "resource", "module",
             "output", "check", "moved", "import"}
    blocks = lib.hcl_blocks(lib.read(path))
    assert blocks, "%s has no blocks" % lib.rel(path)
    assert set(block.kind for block in blocks) <= known
    for block in blocks:
        expected = {"variable": 1, "output": 1, "module": 1, "provider": 1,
                    "resource": 2, "data": 2}.get(block.kind)
        if expected is not None:
            assert len(block.labels) == expected, "%s: %r" % (lib.rel(path), block)


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_every_variable_reference_is_declared_and_every_variable_is_used(folder):
    module = MODULES[folder]
    used = set(re.findall(r"\bvar\.([A-Za-z_][A-Za-z0-9_]*)", module.structure))
    declared = set(module.variables)
    assert used - declared == set(), "undeclared: %s" % sorted(used - declared)
    assert declared - used == set(), "declared but never used: %s" % sorted(declared - used)


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_every_local_reference_is_defined_and_every_local_is_used(folder):
    module = MODULES[folder]
    used = set(re.findall(r"\blocal\.([A-Za-z_][A-Za-z0-9_]*)", module.structure))
    assert used - module.locals == set(), "undefined: %s" % sorted(used - module.locals)
    assert module.locals - used == set(), "never used: %s" % sorted(module.locals - used)


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_every_resource_data_and_module_reference_exists(folder):
    module = MODULES[folder]
    text = module.structure
    for kind, name in re.findall(r"\bdata\.(aws_[a-z0-9_]+)\.([A-Za-z0-9_]+)", text):
        assert (kind, name) in module.data, "data.%s.%s is not declared" % (kind, name)
    without_data = re.sub(r"\bdata\.aws_[a-z0-9_]+\.[A-Za-z0-9_]+", "", text)
    for kind, name in re.findall(r"(?<![\w.\"])(aws_[a-z0-9_]+)\.([A-Za-z0-9_]+)", without_data):
        assert (kind, name) in module.resources, "%s.%s is not declared" % (kind, name)
    for name in re.findall(r"\bmodule\.([A-Za-z0-9_]+)\.", text):
        assert name in module.modules, "module.%s is not declared" % name


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_declarations_are_unique(folder):
    module = MODULES[folder]
    for kind in ("variable", "output", "resource", "data", "module"):
        labels = [tuple(block.labels) for block in module.kind(kind)]
        assert len(labels) == len(set(labels)), "duplicate %s in %s" % (kind, lib.rel(folder))


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_variables_and_outputs_are_described(folder):
    module = MODULES[folder]
    for name, block in module.variables.items():
        attrs = block.attrs()
        description = lib.hcl_string(attrs.get("description", ""))
        assert description and len(description) > 15, "variable %s needs a description" % name
        assert "type" in attrs, "variable %s needs a type" % name
    for name, block in module.outputs.items():
        attrs = block.attrs()
        assert lib.hcl_string(attrs.get("description", "")), "output %s needs a description" % name
        assert "value" in attrs


@pytest.mark.parametrize("folder", REUSABLE, ids=ids(REUSABLE))
def test_reusable_module_variables_are_validated(folder):
    module = MODULES[folder]
    assert module.variables and module.outputs
    for name, block in module.variables.items():
        kind = block.attrs()["type"]
        if kind == "bool" or kind.startswith("map("):
            continue
        validations = block.blocks("validation")
        assert validations, "variable %s (%s) has no validation block" % (name, kind)
        for validation in validations:
            attrs = validation.attrs()
            assert "condition" in attrs and lib.hcl_string(attrs.get("error_message", "")), name
            # Terraform before 1.9 only lets a validation refer to its own variable.
            others = set(re.findall(r"\bvar\.([A-Za-z_][A-Za-z0-9_]*)", attrs["condition"]))
            assert others == {name}, "validation of %s refers to %s" % (name, sorted(others))


@pytest.mark.parametrize("folder", MODULE_DIRS, ids=ids(MODULE_DIRS))
def test_terraform_and_provider_versions_are_constrained(folder):
    module = MODULES[folder]
    settings = module.kind("terraform")
    assert len(settings) == 1, "%s needs one terraform block" % lib.rel(folder)
    assert "required_version" in settings[0].attrs()
    providers = settings[0].blocks("required_providers")
    assert providers and "aws" in providers[0].attrs()
    assert re.search(r'version\s*=\s*">= \d', providers[0].attrs()["aws"])


@pytest.mark.parametrize("folder", REUSABLE, ids=ids(REUSABLE))
def test_reusable_modules_do_not_configure_a_provider(folder):
    assert MODULES[folder].kind("provider") == []


@pytest.mark.parametrize("folder", EXAMPLES, ids=ids(EXAMPLES))
def test_examples_call_modules_correctly(folder):
    example = MODULES[folder]
    assert example.kind("provider"), "an example must configure the aws provider"
    assert example.modules, "an example must call a module"
    for name, call in example.modules.items():
        attrs = call.attrs()
        source = lib.hcl_string(attrs["source"])
        target_dir = os.path.normpath(os.path.join(folder, source))
        assert target_dir in MODULES, "module %s: source %s does not exist" % (name, source)
        target = MODULES[target_dir]
        passed = set(attrs) - META_ARGUMENTS
        assert passed - set(target.variables) == set(), \
            "module %s passes unknown arguments %s" % (name, sorted(passed - set(target.variables)))
        required = set(n for n, b in target.variables.items() if "default" not in b.attrs())
        assert required - passed == set(), \
            "module %s misses required arguments %s" % (name, sorted(required - passed))
        for output in re.findall(r"\bmodule\.%s\.([A-Za-z0-9_]+)" % name, example.structure):
            assert output in target.outputs, "module.%s.%s is not an output" % (name, output)


def test_examples_cover_every_compute_option():
    seen = set()
    for folder in EXAMPLES:
        for call in MODULES[folder].modules.values():
            value = lib.hcl_string(call.attrs().get("compute", ""))
            if value:
                seen.add(value)
    assert seen == {"ecs", "ec2", "none"}


def test_no_file_needs_reformatting_by_tabs_or_trailing_space():
    for path in TF_FILES:
        for number, line in enumerate(lib.read(path).split("\n"), 1):
            assert "\t" not in line, "%s:%d has a tab" % (lib.rel(path), number)
            assert line == line.rstrip(), "%s:%d has trailing space" % (lib.rel(path), number)


# ----------------------------------------------------------- required resources


def attrs_of(module, kind, name=None):
    return module.resource(kind, name)[0].attrs()


def test_index_bucket_is_private_encrypted_unversioned_with_upload_cleanup():
    block = AWS.resource("aws_s3_bucket_public_access_block", "index")[0].attrs()
    for key in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                "restrict_public_buckets"):
        assert block[key] == "true", key

    encryption = AWS.resource("aws_s3_bucket_server_side_encryption_configuration", "index")[0]
    default = encryption.blocks("rule")[0].blocks("apply_server_side_encryption_by_default")[0]
    assert "AES256" in default.attrs()["sse_algorithm"] and "aws:kms" in default.attrs()["sse_algorithm"]

    versioning = AWS.resource("aws_s3_bucket_versioning", "index")[0]
    status = versioning.blocks("versioning_configuration")[0].attrs()["status"]
    assert lib.hcl_string(status) == "Disabled"

    lifecycle = AWS.resource("aws_s3_bucket_lifecycle_configuration", "index")[0]
    rule = lifecycle.blocks("rule")[0]
    assert lib.hcl_string(rule.attrs()["status"]) == "Enabled"
    abort = rule.blocks("abort_incomplete_multipart_upload")[0].attrs()
    assert abort["days_after_initiation"] == "var.incomplete_upload_days"

    ownership = AWS.resource("aws_s3_bucket_ownership_controls", "index")[0]
    assert lib.hcl_string(ownership.blocks("rule")[0].attrs()["object_ownership"]) == \
        "BucketOwnerEnforced"
    assert lib.hcl_string(attrs_of(AWS, "aws_s3_bucket", "index")["force_destroy"]) is None
    assert AWS.variables["index_bucket_force_destroy"].attrs()["default"] == "false"


@pytest.mark.parametrize("module", [AWS, LOG_SOURCE], ids=["aws", "aws-log-source"])
def test_queue_has_a_dead_letter_queue_and_encryption(module):
    events = attrs_of(module, "aws_sqs_queue", "events")
    dead = attrs_of(module, "aws_sqs_queue", "dead_letter")
    assert "aws_sqs_queue.dead_letter" in events["redrive_policy"]
    assert "maxReceiveCount" in events["redrive_policy"]
    assert events["sqs_managed_sse_enabled"] == "true"
    assert dead["sqs_managed_sse_enabled"] == "true"
    assert events["receive_wait_time_seconds"] == "20", "long polling keeps request cost down"
    allow = attrs_of(module, "aws_sqs_queue_redrive_allow_policy", "dead_letter")
    assert "byQueue" in allow["redrive_allow_policy"]
    policy = attrs_of(module, "aws_sqs_queue_policy", "events")["policy"]
    assert policy.startswith("data.aws_iam_policy_document.queue")


@pytest.mark.parametrize("module", [AWS, LOG_SOURCE], ids=["aws", "aws-log-source"])
def test_bucket_notifications_are_opt_in_and_only_for_created_objects(module):
    block = module.resource("aws_s3_bucket_notification", "log")[0]
    attrs = block.attrs()
    gate = attrs.get("for_each") or attrs.get("count")
    assert re.search(r"var\.manage_bucket_notifications?\b", gate)
    variable = [b for n, b in module.variables.items() if n.startswith("manage_bucket_notification")]
    assert variable[0].attrs()["default"] == "false"
    queue = block.blocks("queue")[0].attrs()
    assert lib.hcl_string_list(queue["events"]) == ["s3:ObjectCreated:*"]
    assert "aws_sqs_queue_policy.events" in attrs["depends_on"]


def test_compute_options_are_behind_one_variable():
    condition = AWS.variables["compute"].blocks("validation")[0].attrs()["condition"]
    assert lib.hcl_string_list(re.search(r"\[[^\]]*\]", condition).group(0)) == ["ecs", "ec2", "none"]
    assert AWS.variables["compute"].attrs()["default"] == '"none"'
    gates = {"aws_ecs_service": "local.create_ecs", "aws_ecs_task_definition": "local.create_ecs",
             "aws_ecs_cluster": "local.create_ecs", "aws_instance": "local.create_ec2",
             "aws_ebs_volume": "local.create_ec2", "aws_security_group": None}
    for kind, gate in gates.items():
        for block in AWS.resource(kind):
            count = block.attrs().get("count", "")
            assert count.endswith("? 1 : 0"), "%r must be optional" % block
            if gate:
                assert count.startswith(gate), "%r must depend on %s" % (block, gate)


def test_fargate_task_has_two_containers_and_never_runs_twice():
    task = AWS.resource("aws_ecs_task_definition", "trailgrep")[0]
    definitions = task.attrs()["container_definitions"]
    names = re.findall(r'(?m)^\s*name\s*=\s*"([a-z]+)"\s*$', definitions)
    assert names == ["quickwit", "trailgrep"]
    assert lib.hcl_string_list(task.attrs()["requires_compatibilities"]) == ["FARGATE"]
    assert 'condition = "HEALTHY"' in definitions
    assert '"QW_LISTEN_ADDRESS", value = "127.0.0.1"' in definitions, \
        "the engine has no authentication and must stay on the loopback address"
    assert "/opt/trailgrep/healthcheck.py" in definitions
    for secret in ("TRAILGREP_SECRET_KEY", "TRAILGREP_ADMIN_API_KEY"):
        assert re.search(r'name = "%s", valueFrom = var\.' % secret, definitions), \
            "%s must come from Secrets Manager, not from a plain variable" % secret
    service = attrs_of(AWS, "aws_ecs_service", "trailgrep")
    assert service["desired_count"] == "1"
    assert service["deployment_maximum_percent"] == "100"
    assert service["deployment_minimum_healthy_percent"] == "0"


def test_container_ports_and_paths_match_the_specs():
    locals_block = AWS.kind("locals")[0].attrs()
    assert int(locals_block["api_port"]) == lib.spec_default_port("LISTEN")
    assert int(locals_block["engine_port"]) == lib.spec_default_port("ENGINE_URL")
    dockerfile = lib.read(os.path.join(lib.DEPLOY, "docker", "Dockerfile"))
    assert "USER %s:" % locals_block["container_uid"] in dockerfile
    assert "TRAILGREP_DATA_DIR=%s" % lib.hcl_string(locals_block["trailgrep_data_dir"]) in dockerfile
    assert lib.hcl_string(AWS.variables["quickwit_image"].attrs()["default"]) == \
        "quickwit/quickwit:0.9.3"


def test_network_is_closed_by_default():
    assert AWS.variables["allowed_cidr_blocks"].attrs()["default"] == "[]"
    condition = AWS.variables["allowed_cidr_blocks"].blocks("validation")[0].attrs()["condition"]
    assert '!= "0.0.0.0/0"' in condition
    assert AWS.variables["assign_public_ip"].attrs()["default"] == "false"
    for block in AWS.resource("aws_vpc_security_group_ingress_rule"):
        attrs = block.attrs()
        assert attrs.get("cidr_ipv4") in (None, "each.value"), "no fixed inbound range"
    # The engine port is never opened.
    for block in AWS.resource("aws_vpc_security_group_ingress_rule"):
        assert "engine_port" not in block.body and "7280" not in block.body


def test_instance_is_hardened():
    instance = AWS.resource("aws_instance", "trailgrep")[0]
    metadata = instance.blocks("metadata_options")[0].attrs()
    assert lib.hcl_string(metadata["http_tokens"]) == "required"
    assert instance.blocks("root_block_device")[0].attrs()["encrypted"] == "true"
    assert attrs_of(AWS, "aws_ebs_volume", "data")["encrypted"] == "true"
    assert attrs_of(AWS, "aws_efs_file_system", "data")["encrypted"] == "true"
    assert "key_name" not in instance.attrs(), "no SSH key: use Session Manager if you need a shell"


# ------------------------------------------------------- user-data template

TEMPLATE = os.path.join(TERRAFORM, "aws", "templates", "user-data.sh.tftpl")
_DIRECTIVE = re.compile(r"%\{\s*(.*?)\s*~?\}\n?")


def template_expressions(text):
    """Source text of every `${...}` in a Terraform template (not `$${...}`)."""
    found = []
    index = 0
    while True:
        index = text.find("${", index)
        if index < 0:
            return found
        if text[index - 1:index] == "$":
            index += 2
            continue
        depth = 0
        end = index + 1
        while end < len(text):
            if text[end] == "{":
                depth += 1
            elif text[end] == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        found.append((index, end + 1, text[index + 2:end]))
        index = end + 1


def identifiers(expression):
    expression = re.sub(r'"[^"]*"', "", expression)
    names = set()
    for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", expression):
        if expression[match.end():match.end() + 1] != "(":
            names.add(match.group(0))
    return names - {"if", "else", "endif", "for", "in", "endfor", "true", "false", "null"}


def test_user_data_template_variables_match_the_templatefile_call():
    text = lib.read(TEMPLATE)
    used = set()
    loop_variables = set()
    for directive in _DIRECTIVE.findall(text):
        loop = re.match(r"for\s+([a-z_]+)\s+in\s+(.*)$", directive)
        if loop:
            loop_variables.add(loop.group(1))
            used |= identifiers(loop.group(2))
        else:
            used |= identifiers(directive)
    for _, _, expression in template_expressions(text):
        used |= identifiers(expression)
    used -= loop_variables

    call = attrs_of(AWS, "aws_instance", "trailgrep")["user_data"]
    assert call.startswith('templatefile("${path.module}/templates/user-data.sh.tftpl"')
    passed = set(re.findall(r"(?m)^\s*([a-z_]+)\s*=", call))
    assert used == passed, "template uses %s, templatefile passes %s" % (
        sorted(used), sorted(passed))


def render_template(text):
    """Stand-in rendering: drop directives, replace every interpolation by a word."""
    text = _DIRECTIVE.sub("", text)
    pieces = []
    last = 0
    for start, end, _ in template_expressions(text):
        pieces.append(text[last:start])
        pieces.append("rendered")
        last = end
    pieces.append(text[last:])
    return "".join(pieces).replace("$${", "${")


def test_user_data_template_is_valid_bash_after_rendering(tmp_path):
    rendered = render_template(lib.read(TEMPLATE))
    assert "${" not in rendered and "%{" not in rendered
    script = tmp_path / "user-data.sh"
    script.write_text(rendered)
    result = subprocess.run(["bash", "-n", str(script)], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True)
    assert result.returncode == 0, result.stderr


def test_user_data_keeps_secrets_out_of_terraform_and_world_readable_files():
    text = lib.read(TEMPLATE)
    assert text.startswith("#!/bin/bash\n") and "set -euo pipefail" in text
    assert "secretsmanager get-secret-value" in text
    assert text.index("umask 077") < text.index("/etc/trailgrep/trailgrep.env")
    assert "chmod 600 /etc/trailgrep/quickwit.env /etc/trailgrep/trailgrep.env" in text
    assert 'echo "QW_LISTEN_ADDRESS=127.0.0.1"' in text
    assert "mkfs" in text and text.index("if ! blkid") < text.index("mkfs"), \
        "the data volume must only be formatted when it is blank"
    assert lib.used_variables(text) <= lib.spec_variables()


def local_expressions():
    found = {}
    for block in AWS.kind("locals"):
        found.update(block.attrs())
    return found


def evaluate(expression, values):
    """Evaluate a boolean Terraform expression made of locals, `!`, `&&`, `||` and brackets."""
    python = re.sub(r"local\.([a-z0-9_]+)", lambda m: repr(bool(values[m.group(1)])), expression)
    python = python.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
    assert re.match(r"^[\sA-Za-z()]+$", python), python
    return eval(python, {"__builtins__": {}})  # only True, False, and, or, not and brackets


@pytest.mark.parametrize("compute, irsa, expected", [
    ("ecs", False, {"EcsTasks"}),
    ("ecs", True, {"EcsTasks", "EksServiceAccount"}),
    ("ec2", False, {"Ec2Instance"}),
    ("ec2", True, {"Ec2Instance", "EksServiceAccount"}),
    ("none", True, {"EksServiceAccount"}),
    ("none", False, {"Ec2Instance"}),
])
def test_something_can_always_assume_the_service_role(compute, irsa, expected):
    """Whatever the compute option, the trust policy has at least one statement."""
    locals_ = local_expressions()
    values = {"create_ecs": compute == "ecs", "create_ec2": compute == "ec2", "create_irsa": irsa}
    values["create_compute"] = evaluate(locals_["create_compute"], values)
    values["create_instance_profile"] = evaluate(locals_["create_instance_profile"], values)
    assume = [b for b in AWS.kind("data") if b.labels == ["aws_iam_policy_document", "service_assume"]][0]
    assert assume.blocks("statement") == [], "every trust statement is conditional"
    present = set()
    for dynamic in assume.blocks("dynamic"):
        gate = re.match(r"^(local\.[a-z0-9_]+) \? \[1\] : \[\]$", dynamic.attrs()["for_each"]).group(1)
        if evaluate(gate, values):
            present.add(lib.hcl_string(dynamic.blocks("content")[0].attrs()["sid"]))
    assert present == expected
    profile = AWS.resource("aws_iam_instance_profile", "service")[0].attrs()["count"]
    assert profile == "local.create_instance_profile ? 1 : 0"
    assert values["create_instance_profile"] == ("Ec2Instance" in expected)


def test_instance_profile_is_an_output_like_in_cloudformation():
    output = AWS.outputs["instance_profile_name"].attrs()["value"]
    assert output.startswith("local.create_instance_profile ? aws_iam_instance_profile.service[0].name")
    template = lib.cfn_load(lib.read(os.path.join(lib.DEPLOY, "cloudformation", "trailgrep-stack.yaml")))
    assert "InstanceProfileName" in template["Outputs"]
    assert template["Resources"]["InstanceProfile"]["Condition"] == "NoCompute"
