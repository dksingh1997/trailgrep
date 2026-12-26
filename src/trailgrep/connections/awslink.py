"""Linking an AWS account: the external id and three ways to create the read-only role.

A customer lets Trailgrep read a log bucket by creating one IAM role in the bucket's
account (`deploy/cloudformation/trailgrep-log-access.yaml`, or the Terraform module
`deploy/terraform/aws-log-source`). The role trusts the Trailgrep service role and only
when the call carries the external id.

`link_instructions` is the single place that decides the values (external id, role
name, bucket, prefix, queue) and renders all three forms from them: the CloudFormation
quick-create link, the Terraform snippet and the AWS CLI commands. They cannot
disagree, because each is printed from the same `parameters` dict.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import shlex
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .errors import bad

TEMPLATE_FILE = "deploy/cloudformation/trailgrep-log-access.yaml"
TERRAFORM_MODULE = "./deploy/terraform/aws-log-source"
ROLE_PLACEHOLDER = "<TRAILGREP_SERVICE_ROLE_ARN>"

# The same patterns the template and the module enforce, so a bad value is refused here
# with a sentence instead of by CloudFormation with a regex.
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_PREFIX = re.compile(r"^$|^[^/*?][^*?]*$")
_EXTERNAL_ID = re.compile(r"^[A-Za-z0-9+=,.@:/_-]{16,128}$")
_ROLE_NAME = re.compile(r"^[a-z][a-z0-9-]{1,38}[a-z0-9]$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$")
_KMS_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$")
_ACCOUNT = re.compile(r"^[0-9]{12}$")
# CloudFormation's quick-create page only takes a template that is stored in S3.
_TEMPLATE_URL = re.compile(
    r"^https://[A-Za-z0-9.-]*s3[A-Za-z0-9.-]*\.amazonaws\.com(\.cn)?/\S+$")
TEST_PATH = "/v1/storage-accounts/test"
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


def new_external_id() -> str:
    """A fresh external id: 32 hex characters from the operating system's generator."""
    return secrets.token_hex(16)


def check_external_id(value: Any) -> str:
    if not isinstance(value, str) or not _EXTERNAL_ID.match(value):
        raise bad("`external_id` must be 16 to 128 characters from letters, digits and "
                  "+ = , . @ : / _ -. Leave it out and Trailgrep generates one.",
                  field="external_id")
    return value


def check_role_arn(value: Any, field: str = "role_arn") -> str:
    if not isinstance(value, str) or not _ROLE_ARN.match(value.strip()):
        raise bad("`%s` must be an IAM role ARN such as "
                  "arn:aws:iam::111122223333:role/trailgrep-log-access. Copy the RoleArn "
                  "output of the stack you created." % (field,), field=field)
    return value.strip()


def check_bucket(value: Any) -> str:
    if not isinstance(value, str) or not _BUCKET.match(value):
        raise bad("`bucket` must be the bucket's name, for example example-org-cloudtrail, "
                  "not an ARN and not an s3:// URL.", field="bucket")
    return value


def check_prefix(value: Any) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or not _PREFIX.match(value):
        raise bad("`prefix` must not start with / and must not contain * or ?. Use a plain "
                  "key prefix such as AWSLogs/, or leave it empty for the whole bucket.",
                  field="prefix")
    return value


def check_template_url(value: Any) -> str:
    if not isinstance(value, str) or not _TEMPLATE_URL.match(value.strip()):
        raise bad("`template_url` must be the https address of %s in an S3 bucket, for "
                  "example https://example-templates.s3.amazonaws.com/trailgrep-log-access."
                  "yaml. CloudFormation only opens a quick-create link for a template "
                  "in S3." % (TEMPLATE_FILE,), field="template_url")
    return value.strip()


def default_role_name(bucket: str) -> str:
    """A role name that is unique per bucket, so two buckets in one account do not clash."""
    slug = re.sub(r"[^a-z0-9]+", "-", bucket.lower()).strip("-")[:26].strip("-") or "logs"
    return "trailgrep-%s-%s" % (slug, hashlib.sha256(bucket.encode("utf-8")).hexdigest()[:4])


def _hcl(value: str) -> str:
    """A string as an HCL literal."""
    escaped = (value.replace("\\", "\\\\").replace('"', '\\"')
               .replace("${", "$${").replace("%{", "%%{"))
    return '"%s"' % (escaped,)


def _cloudformation_url(template_url: str, stack_name: str, region: Optional[str],
                        parameters: Dict[str, str], skip: List[str]) -> str:
    base = "https://console.aws.amazon.com/cloudformation/home"
    if region:
        base += "?region=%s" % (quote(region, safe=""),)
    parts = ["templateURL=%s" % (quote(template_url, safe=""),),
             "stackName=%s" % (quote(stack_name, safe=""),)]
    for name, value in parameters.items():
        if name not in skip:
            parts.append("param_%s=%s" % (name, quote(value, safe="")))
    return "%s#/stacks/quickcreate?%s" % (base, "&".join(parts))


def _terraform(parameters: Dict[str, str]) -> str:
    keys = [arn for arn in parameters["KmsKeyArns"].split(",") if arn]
    lines = [
        'module "trailgrep_log_access" {',
        "  source = %s" % (_hcl(TERRAFORM_MODULE),),
        "",
        "  name              = %s" % (_hcl(parameters["RoleName"]),),
        "  trailgrep_role_arn   = %s" % (_hcl(parameters["TrailgrepRoleArn"]),),
        "  external_id       = %s" % (_hcl(parameters["ExternalId"]),),
        "  log_bucket_name   = %s" % (_hcl(parameters["LogBucketName"]),),
        "  log_bucket_prefix = %s" % (_hcl(parameters["LogBucketPrefix"]),),
        "  kms_key_arns      = [%s]" % (", ".join(_hcl(arn) for arn in keys),),
        "  create_queue      = %s" % (parameters["CreateQueue"],),
        "}",
        "",
        'output "trailgrep_role_arn" {',
        "  value = module.trailgrep_log_access.role_arn",
        "}",
    ]
    if parameters["CreateQueue"] == "true":
        lines += ["", 'output "trailgrep_queue_url" {',
                  "  value = module.trailgrep_log_access.queue_url", "}"]
    return "\n".join(lines) + "\n"


def _cli(stack_name: str, region: Optional[str], parameters: Dict[str, str]) -> List[str]:
    where = " --region %s" % (shlex.quote(region),) if region else ""
    overrides = " ".join(shlex.quote("%s=%s" % (name, value))
                         for name, value in parameters.items()
                         if value != "" or name == "LogBucketPrefix")
    commands = [
        "aws cloudformation deploy%s --stack-name %s --template-file %s "
        "--capabilities CAPABILITY_NAMED_IAM --parameter-overrides %s"
        % (where, shlex.quote(stack_name), TEMPLATE_FILE, overrides),
        "aws cloudformation describe-stacks%s --stack-name %s "
        "--query 'Stacks[0].Outputs' --output table" % (where, shlex.quote(stack_name)),
    ]
    if parameters["CreateQueue"] == "true":
        notification = ('{"QueueConfigurations":[{"QueueArn":"<QueueArn output>",'
                        '"Events":["s3:ObjectCreated:*"]}]}')
        commands.append(
            "aws s3api put-bucket-notification-configuration%s --bucket %s "
            "--notification-configuration %s"
            % (where, shlex.quote(parameters["LogBucketName"]), shlex.quote(notification)))
    return commands


def link_instructions(bucket: Any, prefix: Any = "", external_id: Any = None,
                      trailgrep_role_arn: Optional[str] = None,
                      template_url: Optional[str] = None, region: Optional[str] = None,
                      create_queue: bool = True, kms_key_arns: Any = None,
                      role_name: Optional[str] = None,
                      account_id: Optional[str] = None) -> Dict[str, Any]:
    """Everything the Authorize step shows for linking one bucket.

    bucket, prefix: what the role may read. external_id: the id to use; a new one is
    generated when omitted, and the caller sends it back when it saves the account.
    trailgrep_role_arn: the role Trailgrep runs as (`TRAILGREP_SERVICE_ROLE_ARN`).
    template_url: where the template is hosted in S3 (`TRAILGREP_LOG_ACCESS_TEMPLATE_URL`);
    CloudFormation's quick-create page only accepts a template in S3.
    account_id: the AWS account that owns the bucket; with it the role ARN is known
    before the role exists.

    Returns `external_id`, `role_name`, `role_arn` (None without `account_id`),
    `queue_url` (None without `account_id` and `region`), `stack_name`, `parameters`
    (the CloudFormation parameters, the one source of every rendering),
    `cloudformation` (the quick-create `url` or None, `ready` when nothing in it is
    left to fill in, the `parameters` as a list, `capabilities`, a `note`),
    `terraform`, `cli`, `test` (the request that verifies the role and the external ID
    once the stack exists), `missing` (settings an operator still has to provide) and
    `next` (what to do after).
    """
    bucket = check_bucket(bucket)
    prefix = check_prefix(prefix)
    external_id = check_external_id(external_id) if external_id else new_external_id()
    role_name = role_name or default_role_name(bucket)
    if not _ROLE_NAME.match(role_name):
        raise bad("`role_name` must be 3 to 40 lowercase letters, digits and hyphens, and "
                  "start with a letter.", field="role_name")
    if region is not None and not _REGION.match(str(region)):
        raise bad("`region` must be an AWS region such as us-east-1: the region of the "
                  "bucket.", field="region")
    if account_id is not None and not _ACCOUNT.match(str(account_id)):
        raise bad("`account_id` must be the 12-digit id of the AWS account that owns the "
                  "bucket.", field="account_id")
    if isinstance(kms_key_arns, str):
        kms_key_arns = [part.strip() for part in kms_key_arns.split(",") if part.strip()]
    keys = list(kms_key_arns or [])
    for arn in keys:
        if not isinstance(arn, str) or not _KMS_ARN.match(arn):
            raise bad("Every entry of `kms_key_arns` must be a KMS key ARN such as "
                      "arn:aws:kms:us-east-1:111122223333:key/<key id>, not an alias.",
                      field="kms_key_arns")
    missing: List[Dict[str, str]] = []
    if trailgrep_role_arn:
        check_role_arn(trailgrep_role_arn, "trailgrep_role_arn")
    else:
        missing.append({
            "setting": "TRAILGREP_SERVICE_ROLE_ARN",
            "fix": "Set TRAILGREP_SERVICE_ROLE_ARN to the ARN of the role Trailgrep runs as "
                   "(output ServiceRoleArn of deploy/cloudformation/trailgrep-stack.yaml) and "
                   "restart, or replace %s by hand in the commands below."
                   % (ROLE_PLACEHOLDER,)})
    parameters = {
        "TrailgrepRoleArn": trailgrep_role_arn or ROLE_PLACEHOLDER,
        "ExternalId": external_id,
        "LogBucketName": bucket,
        "LogBucketPrefix": prefix,
        "KmsKeyArns": ",".join(keys),
        "CreateQueue": "true" if create_queue else "false",
        "RoleName": role_name,
    }
    stack_name = role_name
    # The same parameters in the shape `aws cloudformation create-stack --parameters`
    # and the console's "upload a parameters file" take.
    listed = [{"ParameterKey": name, "ParameterValue": value}
              for name, value in parameters.items()]
    ready = bool(template_url) and bool(trailgrep_role_arn)
    if template_url:
        template_url = check_template_url(template_url)
        skip = [] if trailgrep_role_arn else ["TrailgrepRoleArn"]
        cloudformation: Dict[str, Any] = {
            "url": _cloudformation_url(template_url, stack_name, region, parameters, skip),
            "template_url": template_url,
            "note": "Opens the AWS console with every parameter filled in. Sign in to the "
                    "account that owns the bucket, tick the IAM acknowledgement and "
                    "create the stack."
                    + ("" if trailgrep_role_arn else " TrailgrepRoleArn is left empty in the "
                       "link, because this server does not know its own role yet: paste "
                       "it on the page."),
        }
    else:
        cloudformation = {
            "url": None, "template_url": None,
            "note": "A one-click link needs the template in S3. Upload %s to a bucket and "
                    "set TRAILGREP_LOG_ACCESS_TEMPLATE_URL to its https URL (or send it as "
                    "`template_url`), or use the AWS CLI commands, which deploy the file "
                    "directly." % (TEMPLATE_FILE,)}
        missing.append({"setting": "TRAILGREP_LOG_ACCESS_TEMPLATE_URL",
                        "fix": cloudformation["note"]})
    cloudformation.update(ready=ready, stack_name=stack_name, parameters=listed,
                          capabilities=["CAPABILITY_NAMED_IAM"])
    # What the stack will output, when the account (and the region, for the queue) is
    # known: then nothing has to be copied back from the AWS console.
    role_arn = "arn:aws:iam::%s:role/%s" % (account_id, role_name) if account_id else None
    queue_url = ("https://sqs.%s.amazonaws.com/%s/%s-events" % (region, account_id, role_name)
                 if account_id and region and create_queue else None)
    account: Dict[str, Any] = {
        "bucket": bucket, "role_arn": role_arn or "<RoleArn output of the stack>",
        "external_id": external_id}
    if region:
        account["region"] = region
    if create_queue:
        account["queue_url"] = queue_url or "<QueueUrl output of the stack>"
    fill = ["storage_account." + name for name, value in account.items()
            if isinstance(value, str) and value.startswith("<")]
    test = {
        "method": "POST", "path": TEST_PATH,
        "body": {"storage_account": account, "prefix": prefix},
        "fill_in": fill,
        "note": "Run this when the stack is complete. It assumes the role with the "
                "external ID, checks that AWS refuses the role without it, lists the "
                "prefix, reads one object and reads the queue, and says what to change "
                "when a step fails."
                + (" Replace %s with the stack's outputs first." % (" and ".join(
                    "`%s`" % name for name in fill),) if fill else
                   " Every value is already filled in."),
    }
    after = ("When the stack is complete, copy its RoleArn output into the role ARN field"
             + (" and its QueueUrl output into the queue URL field" if create_queue else "")
             + ", then choose Check access.")
    if create_queue:
        after += (" To get new files within seconds, also add an event notification for "
                  "object-created events from the bucket to the queue (the last CLI "
                  "command; it replaces the bucket's existing notification settings).")
    return {
        "external_id": external_id,
        "role_name": role_name,
        "role_arn": role_arn,
        "queue_url": queue_url,
        "stack_name": stack_name,
        "region": region,
        "parameters": parameters,
        "cloudformation": cloudformation,
        "terraform": _terraform(parameters),
        "cli": _cli(stack_name, region, parameters),
        "test": test,
        "missing": missing,
        "next": after,
    }


__all__ = ["TEST_PATH", "check_bucket", "check_external_id", "check_prefix",
           "check_role_arn", "check_template_url", "default_role_name", "link_instructions",
           "new_external_id"]
