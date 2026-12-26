"""AWS CloudTrail management, data and service events (`aws:cloudtrail`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, as_list, dig, ecs, email, first, ip, safe, text

# Request parameters that name the object an API call acts on, with its resource type.
# Used only when the record carries no `resources` list.
_RESOURCE_KEYS = (
    ("bucketName", "AWS::S3::Bucket"),
    ("roleArn", "AWS::IAM::Role"),
    ("roleName", "AWS::IAM::Role"),
    ("userName", "AWS::IAM::User"),
    ("groupName", "AWS::IAM::Group"),
    ("policyArn", "AWS::IAM::Policy"),
    ("functionName", "AWS::Lambda::Function"),
    ("instanceId", "AWS::EC2::Instance"),
    ("keyId", "AWS::KMS::Key"),
    ("secretId", "AWS::SecretsManager::Secret"),
    ("tableName", "AWS::DynamoDB::Table"),
)


def _tail(value: Optional[str]) -> Optional[str]:
    """Last segment of an ARN (`.../name`) or of a `prefix:name` principal id."""
    if not value:
        return None
    for separator in ("/", ":"):
        if separator in value:
            return value.rsplit(separator, 1)[1] or None
    return value


def _principal(identity: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return `(name, id)` of the caller for every `userIdentity.type`."""
    kind = text(identity.get("type"))
    arn = text(identity.get("arn"))
    principal_id = text(identity.get("principalId"))
    user_name = text(identity.get("userName"))
    issuer = text(dig(identity, "sessionContext", "sessionIssuer", "userName"))
    invoked_by = text(identity.get("invokedBy"))
    on_behalf_of = text(dig(identity, "onBehalfOf", "userId"))

    name = None
    if kind == "Root":
        name = user_name or "root"
    elif kind in ("AssumedRole", "FederatedUser"):
        # arn:aws:sts::<account>:assumed-role/<role>/<session> and `<id>:<session>`.
        # The session (or federated user) name is the lowest-level name there is.
        name = first(
            _tail(arn) if arn and "/" in arn else None,
            _tail(principal_id) if principal_id and ":" in principal_id else None,
            issuer,
        )
    elif kind == "AWSService":
        name = invoked_by
    elif kind == "AWSAccount":
        name = first(principal_id, identity.get("accountId"))
    elif kind == "IdentityCenterUser":
        name = first(user_name, on_behalf_of)
    else:  # IAMUser, SAMLUser, WebIdentityUser, Directory, Role, Unknown
        name = user_name
    if name is None:
        name = first(user_name, issuer, _tail(arn), principal_id, invoked_by, on_behalf_of)
    return name, first(arn, principal_id, on_behalf_of)


def _resource(event: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    for item in as_list(event.get("resources")):
        name = first(dig(item, "ARN"), dig(item, "arn"))
        if name:
            return name, text(dig(item, "type"))
    params = as_dict(event.get("requestParameters"))
    for key, kind in _RESOURCE_KEYS:
        name = text(params.get(key))
        if name:
            return name, kind
    # A call that makes or changes an access key and names nothing else acts on that
    # key. It is kept apart from the key the call was signed with
    # (`user.access_key.id`). When the call names a user, the user stays the resource
    # (rules read it as "created for") and the key is in the raw record.
    made = first(dig(event, "responseElements", "accessKey", "accessKeyId"),
                 params.get("accessKeyId"))
    if made:
        return made, "AccessKey"
    return None, None


def _failed(event: Dict[str, Any]) -> bool:
    # A failed console sign-in has no errorCode, only an errorMessage and this marker.
    return bool(
        text(event.get("errorCode"))
        or text(event.get("errorMessage"))
        or dig(event, "responseElements", "ConsoleLogin") == "Failure"
    )


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one CloudTrail record to the `ecs` object."""
    identity = as_dict(event.get("userIdentity"))
    name, principal = _principal(identity)
    resource_name, resource_type = _resource(event)
    return ecs({
        "event.action": text(event.get("eventName")),
        "event.outcome": FAILURE if _failed(event) else SUCCESS,
        "event.provider": text(event.get("eventSource")),
        "user.name": name,
        "user.id": principal,
        "user.email": email(name),
        # The key the call was signed with: long-term (AKIA...) or temporary (ASIA...).
        "user.access_key.id": text(identity.get("accessKeyId")),
        "user.target.name": text(dig(event, "requestParameters", "userName")),
        # Calls made by AWS services carry a host name here, which is not a client IP.
        "source.ip": ip(event.get("sourceIPAddress")),
        "user_agent.original": text(event.get("userAgent")),
        "cloud.provider": "aws",
        "cloud.account.id": first(event.get("recipientAccountId"), identity.get("accountId")),
        "cloud.region": text(event.get("awsRegion")),
        "resource.name": resource_name,
        "resource.type": resource_type,
        "error.code": text(event.get("errorCode")),
        "error.message": text(event.get("errorMessage")),
    })


SETUP = """\
1. In the AWS console open **CloudTrail > Trails** and create a trail that covers all
   regions. Use an organization trail if the account belongs to AWS Organizations, so
   every member account lands in one bucket.
2. Choose an S3 bucket for delivery. Management events are enough to start; add S3 or
   Lambda data events later if you need them.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject` on
   that bucket, and `kms:Decrypt` on the key if the trail encrypts with KMS.
4. In Trailgrep add an S3 source of type `aws:cloudtrail` with the bucket and the prefix
   that contains `AWSLogs/`. Digest and Insights files are skipped by the key pattern.
5. CloudTrail writes a file about every five minutes. Run a search for a recent
   `eventName` to confirm that events arrive.
"""

_KMS_KEY = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDACKCEVSQ6C2EXAMPLE",
            "arn": "arn:aws:iam::111122223333:user/alice",
            "accountId": "111122223333",
            "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "userName": "alice",
        },
        "eventTime": "2026-12-20T10:00:01Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.24",
        "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64",
        "requestParameters": {"userName": "deploy-bot"},
        "responseElements": {
            "accessKey": {
                "accessKeyId": "AKIAI44QH8DHBEXAMPLE",
                "status": "Active",
                "userName": "deploy-bot",
                "createDate": "Dec 20, 2026 10:00:01 AM",
            }
        },
        "requestID": "0d6f2c1e-7a4b-4e1f-9c3d-5b8a2e1f0c11",
        "eventID": "5e1c9a70-3b2d-4f6a-8e9b-1c2d3e4f5a61",
        "readOnly": False,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "111122223333",
        "eventCategory": "Management",
    },
    {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": "AROACKCEVSQ6C2EXAMPLE:bob@example.com",
            "arn": "arn:aws:sts::111122223333:assumed-role/Developer/bob@example.com",
            "accountId": "111122223333",
            "accessKeyId": "ASIAIOSFODNN7EXAMPLE",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROACKCEVSQ6C2EXAMPLE",
                    "arn": "arn:aws:iam::111122223333:role/Developer",
                    "accountId": "111122223333",
                    "userName": "Developer",
                },
                "attributes": {
                    "creationDate": "2026-12-20T09:41:10Z",
                    "mfaAuthenticated": "false",
                },
            },
        },
        "eventTime": "2026-12-20T10:03:44Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "DeleteBucket",
        "awsRegion": "eu-west-1",
        "sourceIPAddress": "203.0.113.80",
        "userAgent": "Boto3/1.34.69 Python/3.12.2 Darwin/23.4.0 Botocore/1.34.69",
        "errorCode": "AccessDenied",
        "errorMessage": "User: arn:aws:sts::111122223333:assumed-role/Developer/"
                        "bob@example.com is not authorized to perform: s3:DeleteBucket",
        "requestParameters": {"bucketName": "example-audit-archive", "Host": "s3.amazonaws.com"},
        "responseElements": None,
        "requestID": "8F2D1B6C4A7E9053",
        "eventID": "b7a0c1d2-e3f4-4a5b-9c6d-7e8f9a0b1c22",
        "readOnly": False,
        "resources": [
            {
                "accountId": "111122223333",
                "type": "AWS::S3::Bucket",
                "ARN": "arn:aws:s3:::example-audit-archive",
            }
        ],
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "111122223333",
        "eventCategory": "Management",
    },
    {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "Root",
            "principalId": "111122223333",
            "arn": "arn:aws:iam::111122223333:root",
            "accountId": "111122223333",
        },
        "eventTime": "2026-12-20T10:06:19Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "2001:db8:85a3::8a2e:370:7334",
        "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                     "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "errorMessage": "Failed authentication",
        "requestParameters": None,
        "responseElements": {"ConsoleLogin": "Failure"},
        "additionalEventData": {
            "LoginTo": "https://console.aws.amazon.com/console/home",
            "MobileVersion": "No",
            "MFAUsed": "No",
        },
        "eventID": "c3d4e5f6-a7b8-4c9d-8e0f-1a2b3c4d5e33",
        "readOnly": False,
        "eventType": "AwsConsoleSignIn",
        "managementEvent": True,
        "recipientAccountId": "111122223333",
        "eventCategory": "Management",
    },
    {
        "eventVersion": "1.09",
        "userIdentity": {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"},
        "eventTime": "2026-12-20T10:07:02Z",
        "eventSource": "kms.amazonaws.com",
        "eventName": "GenerateDataKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "cloudtrail.amazonaws.com",
        "userAgent": "cloudtrail.amazonaws.com",
        "requestParameters": {"keyId": _KMS_KEY, "keySpec": "AES_256"},
        "responseElements": None,
        "requestID": "d4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f44",
        "eventID": "e5f6a7b8-c9d0-4e1f-8a2b-3c4d5e6f7a55",
        "readOnly": True,
        "resources": [
            {"accountId": "111122223333", "type": "AWS::KMS::Key", "ARN": _KMS_KEY}
        ],
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "111122223333",
        "sharedEventID": "f6a7b8c9-d0e1-4f2a-9b3c-4d5e6f7a8b66",
        "eventCategory": "Management",
    },
    {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "FederatedUser",
            "principalId": "111122223333:carol",
            "arn": "arn:aws:sts::111122223333:federated-user/carol",
            "accountId": "111122223333",
            "accessKeyId": "ASIAI44QH8DHBEXAMPLE",
            "sessionContext": {
                "sessionIssuer": {
                    "type": "IAMUser",
                    "principalId": "AIDAI44QH8DHBEXAMPLE",
                    "arn": "arn:aws:iam::111122223333:user/federation-broker",
                    "accountId": "111122223333",
                    "userName": "federation-broker",
                },
                "attributes": {
                    "creationDate": "2026-12-20T09:55:00Z",
                    "mfaAuthenticated": "false",
                },
            },
        },
        "eventTime": "2026-12-20T10:09:30Z",
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "awsRegion": "ap-southeast-2",
        "sourceIPAddress": "192.0.2.61",
        "userAgent": "aws-sdk-go-v2/1.26.1 os/linux lang/go#1.22.1",
        "requestParameters": {"instancesSet": {}, "filterSet": {}},
        "responseElements": None,
        "requestID": "a7b8c9d0-e1f2-4a3b-8c4d-5e6f7a8b9c77",
        "eventID": "b8c9d0e1-f2a3-4b4c-9d5e-6f7a8b9c0d88",
        "readOnly": True,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": "111122223333",
        "eventCategory": "Management",
    },
)

SOURCE = register(SourceType(
    id="aws:cloudtrail",
    title="AWS CloudTrail",
    category="cloud",
    connection=("s3",),
    default_format="cloudtrail",
    default_compression="gzip",
    # AWSLogs/[o-org/]<account>/CloudTrail/<region>/YYYY/MM/DD/<file>.json.gz. The fixed
    # `CloudTrail/` segment leaves out CloudTrail-Digest and CloudTrail-Insight objects.
    key_regex=(r"(^|/)AWSLogs/(o-[a-z0-9]+/)?\d{12}/CloudTrail/[^/]+/"
               r"\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$"),
    timestamp_paths=("eventTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    # The `cloudtrail` format already streams the array out of `{"Records": [...]}`. This
    # covers the same wrapper when it arrives another way: a push, or a rule set to
    # `jsonl`, `json_concat` or `auto`.
    unwrap=("Records",),
))
