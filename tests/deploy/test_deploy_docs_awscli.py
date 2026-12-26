"""The page that creates the AWS resources by hand: `aws-manual-cli.md`.

The commands cannot be run here, so the tests check what can be checked offline: each
here-document is valid JSON once the shell has filled in the variables, the IAM
statements are as narrow as the ones in the templates, every variable and file is
defined before it is used, and the two jq filters do what the page says.
"""

import json
import os
import re
import shutil
import subprocess

import pytest

import deploy_doclib as doc
import deploy_iam_rules as rules
import deploy_testlib as lib

PAGE = doc.Page(doc.page("aws-manual-cli.md"))
COMMANDS, HEREDOCS = doc.shell_of(PAGE)
VALUES = {
    "ACCOUNT_ID": "111122223333", "AWS_REGION": "us-east-1", "NAME": "trailgrep",
    "LOG_BUCKET": "example-cloudtrail-logs",
    "INDEX_BUCKET": "trailgrep-index-111122223333-us-east-1",
    "DLQ_ARN": "arn:aws:sqs:us-east-1:111122223333:trailgrep-log-events-dlq",
    "QUEUE_ARN": "arn:aws:sqs:us-east-1:111122223333:trailgrep-log-events",
    "LOG_KMS_KEY_ARN": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    "SERVICE_ACCOUNT_ID": "111122223333",
    "SERVICE_ROLE_ARN": "arn:aws:iam::111122223333:role/trailgrep-service",
    "EXTERNAL_ID": "example-external-id-0001",
}
DOCUMENTS = dict((h.target, json.loads(doc.render_heredoc(h.body, VALUES))) for h in HEREDOCS)
POLICIES = dict((name, body) for name, body in DOCUMENTS.items() if "Statement" in body)


def statements(name):
    return lib.as_list(POLICIES[name]["Statement"])


def test_the_page_writes_the_expected_documents():
    assert all(not h.quoted for h in HEREDOCS), "here-documents must let the shell fill in variables"
    assert set(DOCUMENTS) == {
        "lifecycle.json", "index-bucket-policy.json", "queue-attributes.json", "queue-policy.json",
        "trust-policy.json", "service-policy.json", "decrypt-policy.json", "log-access-trust.json",
        "log-access-policy.json", "assume-policy.json"}
    for name, body in POLICIES.items():
        assert body["Version"] == "2012-10-17", name


def test_every_variable_is_set_before_it_is_used():
    known = {"AWS_REGION", "PWD", "HOME"}
    for block in PAGE.of("bash"):
        commands, heredocs = doc.shell_parts(block.text)
        bodies = dict((h.command, h.body) for h in heredocs)
        for command in commands:
            text = command + "\n" + bodies.get(command, "")
            assigned = re.match(r"([A-Z][A-Z0-9_]*)=", command)
            value = command.split("=", 1)[1] if assigned else text
            # jq's own variables ($arn, $policy) are lower case and not shell variables.
            used = set(re.findall(r"\$\{?([A-Z][A-Z0-9_]*)", value))
            assert used <= known, "line %d: %s used before it is set: %s" % (
                block.line, sorted(used - known), command[:60])
            if assigned:
                known.add(assigned.group(1))
    assert {"ACCOUNT_ID", "INDEX_BUCKET", "QUEUE_URL", "QUEUE_ARN", "DLQ_ARN", "EXTERNAL_ID"} <= known
    assert set(VALUES) <= known


def test_every_file_is_written_before_it_is_read():
    written = set()
    for command in COMMANDS:
        for name in re.findall(r"file://([A-Za-z0-9._-]+)", command):
            assert name in written, "%s is read before it is written: %s" % (name, command[:70])
        for name in re.findall(r">\s*([A-Za-z0-9._-]+\.json)", command):
            written.add(name)
    assert {"notification.json", "queue-policy-attributes.json", "existing-notification.json"} <= written


def test_allow_statements_are_least_privilege():
    for name in POLICIES:
        for statement in statements(name):
            actions = lib.as_list(statement["Action"])
            resources = lib.as_list(statement.get("Resource", []))
            where = "%s[%s]" % (name, statement.get("Sid", "?"))
            assert "NotAction" not in statement and "NotResource" not in statement, where
            if statement["Effect"] == "Deny":
                assert statement["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}, where
                continue
            assert statement["Effect"] == "Allow", where
            assert all("*" not in action for action in actions), "%s: wildcard action" % where
            assert all(resource != "*" for resource in resources), "%s: wildcard resource" % where
            for resource in resources:
                if VALUES["LOG_BUCKET"] in resource or "example-org-cloudtrail" in resource:
                    assert set(actions) <= rules.LOG_READ, "%s: log buckets are read-only" % where
                if VALUES["INDEX_BUCKET"] in resource:
                    expected = rules.INDEX_OBJECT if resource.endswith("/*") else rules.INDEX_BUCKET
                    assert set(actions) <= expected, where
                if resource.startswith("arn:aws:sqs:") and "Principal" not in statement:
                    assert set(actions) <= rules.QUEUE_CONSUME, where
                if resource.startswith("arn:aws:s3:::"):
                    object_level = set(actions) - {"s3:ListBucket"}
                    assert resource.endswith("/*") == bool(object_level), (
                        "%s: bucket and object ARNs are mixed up" % where)


def test_log_buckets_get_exactly_list_and_get():
    for name in ("service-policy.json", "log-access-policy.json"):
        granted = set()
        for statement in statements(name):
            if any("cloudtrail" in r for r in lib.as_list(statement["Resource"])):
                granted |= set(lib.as_list(statement["Action"]))
        assert granted == rules.LOG_READ, name


def test_service_policy_matches_the_terraform_module():
    """Same statement ids and the same actions as deploy/terraform/aws/iam.tf."""
    text = lib.read(os.path.join(lib.DEPLOY, "terraform", "aws", "iam.tf"))
    terraform = dict((s.sid, set(s.actions or [])) for s in rules.terraform_statements(text, "iam.tf"))
    page = {}
    for name in ("service-policy.json", "decrypt-policy.json", "assume-policy.json"):
        for statement in statements(name):
            page[statement["Sid"]] = set(lib.as_list(statement["Action"]))
    assert set(page) == {"ListLogBuckets", "ReadLogObjects", "ListIndexBucket", "ReadWriteIndexObjects",
                         "ConsumeLogEventsQueue", "DecryptLogObjects", "AssumeLogSourceRoles"}
    for sid, actions in page.items():
        assert terraform[sid] == actions, "%s: page %s, module %s" % (
            sid, sorted(actions), sorted(terraform[sid]))


def test_trust_policies():
    service = statements("trust-policy.json")
    assert [s["Principal"] for s in service] == [{"Service": "ec2.amazonaws.com"}]
    assert "ecs-tasks.amazonaws.com" in PAGE.text
    cross = statements("log-access-trust.json")
    assert len(cross) == 1 and cross[0]["Action"] == "sts:AssumeRole"
    assert cross[0]["Principal"] == {"AWS": "arn:aws:iam::111122223333:root"}
    assert cross[0]["Condition"] == {
        "ArnEquals": {"aws:PrincipalArn": VALUES["SERVICE_ROLE_ARN"]},
        "StringEquals": {"sts:ExternalId": VALUES["EXTERNAL_ID"]}}
    assume = statements("assume-policy.json")[0]
    assert assume["Action"] == "sts:AssumeRole"
    assert re.match(r"^arn:aws:iam::444455556666:role/[a-z-]+$", assume["Resource"])


def test_decrypt_is_limited_to_s3():
    statement = statements("decrypt-policy.json")[0]
    assert statement["Action"] == "kms:Decrypt" and statement["Resource"] == VALUES["LOG_KMS_KEY_ARN"]
    assert statement["Condition"] == {"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}}


def test_queue_policy_and_attributes_match_the_templates():
    allow, deny = statements("queue-policy.json")
    assert allow["Principal"] == {"Service": "s3.amazonaws.com"} and allow["Action"] == "sqs:SendMessage"
    assert allow["Resource"] == VALUES["QUEUE_ARN"]
    assert allow["Condition"] == {
        "ArnEquals": {"aws:SourceArn": "arn:aws:s3:::example-cloudtrail-logs"},
        "StringEquals": {"aws:SourceAccount": "111122223333"}}
    assert deny["Effect"] == "Deny" and deny["Action"] == "sqs:*"
    attributes = DOCUMENTS["queue-attributes.json"]
    assert all(isinstance(value, str) for value in attributes.values())
    redrive = json.loads(attributes["RedrivePolicy"])
    assert redrive == {"deadLetterTargetArn": VALUES["DLQ_ARN"], "maxReceiveCount": "5"}
    template = lib.cfn_load(lib.read(os.path.join(lib.DEPLOY, "cloudformation", "trailgrep-stack.yaml")))
    parameters = template["Parameters"]
    assert attributes["VisibilityTimeout"] == str(parameters["QueueVisibilityTimeoutSeconds"]["Default"])
    assert redrive["maxReceiveCount"] == str(parameters["DlqMaxReceiveCount"]["Default"])
    queue = template["Resources"]["EventsQueue"]["Properties"]
    dead = template["Resources"]["DeadLetterQueue"]["Properties"]
    assert attributes["MessageRetentionPeriod"] == str(queue["MessageRetentionPeriod"])
    assert attributes["ReceiveMessageWaitTimeSeconds"] == str(queue["ReceiveMessageWaitTimeSeconds"])
    assert "MessageRetentionPeriod=%s" % dead["MessageRetentionPeriod"] in PAGE.text
    assert '"${NAME}-log-events"' in PAGE.text and '"${NAME}-log-events-dlq"' in PAGE.text
    assert "${Name}-log-events" in json.dumps(queue["QueueName"])


def test_index_bucket_settings_match_the_templates():
    lifecycle = DOCUMENTS["lifecycle.json"]["Rules"]
    assert len(lifecycle) == 1 and lifecycle[0]["Status"] == "Enabled"
    template = lib.cfn_load(lib.read(os.path.join(lib.DEPLOY, "cloudformation", "trailgrep-stack.yaml")))
    days = template["Parameters"]["IncompleteUploadDays"]["Default"]
    assert lifecycle[0]["AbortIncompleteMultipartUpload"] == {"DaysAfterInitiation": int(days)}
    policy = statements("index-bucket-policy.json")
    assert len(policy) == 1 and policy[0]["Effect"] == "Deny" and policy[0]["Action"] == "s3:*"
    text = " ".join(COMMANDS)
    for needle in ("BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                   "ObjectOwnership=BucketOwnerEnforced", '"SSEAlgorithm":"AES256"',
                   'INDEX_BUCKET="${NAME}-index-${ACCOUNT_ID}-${AWS_REGION}"'):
        assert needle in text, needle
    assert "put-bucket-versioning" not in text, "versioning stays off"


REQUIRED_OPTIONS = {
    "s3api create-bucket": ["--bucket"],
    "s3api put-public-access-block": ["--bucket", "--public-access-block-configuration"],
    "s3api put-bucket-ownership-controls": ["--bucket", "--ownership-controls"],
    "s3api put-bucket-encryption": ["--bucket", "--server-side-encryption-configuration"],
    "s3api put-bucket-lifecycle-configuration": ["--bucket", "--lifecycle-configuration"],
    "s3api put-bucket-policy": ["--bucket", "--policy"],
    "s3api get-bucket-notification-configuration": ["--bucket"],
    "s3api put-bucket-notification-configuration": ["--bucket", "--notification-configuration"],
    "s3api delete-bucket": ["--bucket"],
    "sqs create-queue": ["--queue-name", "--attributes"],
    "sqs get-queue-attributes": ["--queue-url", "--attribute-names"],
    "sqs set-queue-attributes": ["--queue-url", "--attributes"],
    "sqs delete-queue": ["--queue-url"],
    "iam create-role": ["--role-name", "--assume-role-policy-document"],
    "iam put-role-policy": ["--role-name", "--policy-name", "--policy-document"],
    "iam delete-role-policy": ["--role-name", "--policy-name"],
    "iam delete-role": ["--role-name"],
    "iam create-instance-profile": ["--instance-profile-name"],
    "iam add-role-to-instance-profile": ["--instance-profile-name", "--role-name"],
    "iam remove-role-from-instance-profile": ["--instance-profile-name", "--role-name"],
    "iam delete-instance-profile": ["--instance-profile-name"],
    "iam simulate-principal-policy": ["--policy-source-arn", "--action-names", "--resource-arns"],
}


def aws_calls():
    found = []
    for command in COMMANDS:
        for match in re.finditer(r"\baws ([a-z0-9]+) ([a-z][a-z0-9-]*)([^|;)]*)", command.replace("\n", " ")):
            found.append(("%s %s" % (match.group(1), match.group(2)), match.group(3)))
    return found


def test_aws_commands_have_their_required_options():
    calls = aws_calls()
    assert len(calls) >= 30
    seen = set()
    for operation, rest in calls:
        seen.add(operation)
        if operation in REQUIRED_OPTIONS:
            for option in REQUIRED_OPTIONS[operation]:
                assert option in rest, "aws %s needs %s" % (operation, option)
        else:
            assert operation in {"sts get-caller-identity", "s3api get-public-access-block",
                                 "s3api get-bucket-encryption", "s3api get-bucket-versioning",
                                 "s3api get-bucket-lifecycle-configuration", "s3 rm"}, operation
    assert set(REQUIRED_OPTIONS) <= seen, sorted(set(REQUIRED_OPTIONS) - seen)


def jq_programs():
    return [re.search(r"'(.*)'", command, re.S).group(1) for command in COMMANDS
            if re.search(r"\bjq\b", command) and "QueueConfigurations" in command]


FIXTURES = {
    "empty": {},
    "others": {"TopicConfigurations": [{"Id": "t", "TopicArn": "arn:aws:sns:us-east-1:111122223333:t",
                                        "Events": ["s3:ObjectRemoved:*"]}],
               "QueueConfigurations": [{"Id": "keep", "QueueArn": "arn:aws:sqs:us-east-1:111122223333:o",
                                        "Events": ["s3:ObjectRemoved:*"]}]},
    "ours": {"QueueConfigurations": [{"Id": "trailgrep-object-created", "Events": ["s3:ObjectCreated:Put"],
                                      "QueueArn": "arn:aws:sqs:us-east-1:111122223333:old"}]},
}


@pytest.mark.parametrize("fixture", sorted(FIXTURES))
def test_jq_filters_keep_other_notifications(fixture, tmp_path):
    programs = jq_programs()
    assert len(programs) == 2, "one filter adds the entry, one removes it"
    jq = shutil.which("jq")
    if jq is None:
        pytest.skip("jq is not installed")
    source = tmp_path / "existing.json"
    source.write_text(json.dumps(FIXTURES[fixture]), encoding="utf-8")
    add, remove = programs

    def run(program, path):
        out = subprocess.run([jq, "--arg", "arn", VALUES["QUEUE_ARN"], program, str(path)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout)

    added = run(add, source)
    ours = [q for q in added["QueueConfigurations"] if q["Id"] == "trailgrep-object-created"]
    assert ours == [{"Id": "trailgrep-object-created", "QueueArn": VALUES["QUEUE_ARN"],
                     "Events": ["s3:ObjectCreated:*"],
                     "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": "AWSLogs/"}]}}}]
    others = [q for q in FIXTURES[fixture].get("QueueConfigurations", []) if q["Id"] != ours[0]["Id"]]
    assert [q for q in added["QueueConfigurations"] if q["Id"] != ours[0]["Id"]] == others
    assert added.get("TopicConfigurations") == FIXTURES[fixture].get("TopicConfigurations")
    merged = tmp_path / "merged.json"
    merged.write_text(json.dumps(added), encoding="utf-8")
    removed = run(remove, merged)
    assert removed["QueueConfigurations"] == others
    assert removed.get("TopicConfigurations") == FIXTURES[fixture].get("TopicConfigurations")


def test_json_blocks_on_every_page_are_valid():
    count = 0
    for target in doc.pages():
        for block in target.of("json"):
            json.loads(block.text)
            count += 1
    assert count >= 1
