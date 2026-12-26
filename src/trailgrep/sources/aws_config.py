"""AWS Config configuration items (`aws:config`).

AWS Config delivers configuration history and snapshot files to S3. Each file is one
JSON document, `{"fileVersion": "1.0", "configurationItems": [...]}`; `unwrap` turns
every configuration item into one event. The same items arrive inside change
notifications (`configurationItem` with a `configurationItemDiff`) when a delivery
channel's SNS topic or an EventBridge rule is forwarded to Trailgrep, and normalize reads
that shape too.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, dig, ecs, first, safe, text

# What a change type or an item status says happened to the resource.
_ACTIONS = {"CREATE": "CREATE", "UPDATE": "UPDATE", "DELETE": "DELETE",
            "ResourceDiscovered": "CREATE", "ResourceDeleted": "DELETE",
            "ResourceDeletedNotRecorded": "DELETE", "OK": "UPDATE"}


def _item(event: Dict[str, Any]) -> Dict[str, Any]:
    """The configuration item of a record, a notification or an EventBridge event."""
    for holder in (event, as_dict(event.get("detail")), as_dict(event.get("Message"))):
        item = holder.get("configurationItem")
        if isinstance(item, list):  # early notifications wrapped the item in a list
            item = dig(item, 0)
        if isinstance(item, dict):
            return item
    return event


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one configuration item to the `ecs` object."""
    item = _item(event)
    diff = (as_dict(event.get("configurationItemDiff"))
            or as_dict(dig(event, "detail", "configurationItemDiff"))
            or as_dict(dig(event, "Message", "configurationItemDiff")))
    status = text(item.get("configurationItemStatus"))
    kind = text(item.get("resourceType"))
    if status is None and kind is None:
        return {}
    change = text(diff.get("changeType"))
    # CloudTrail events that led to this state name the caller; Config itself does not.
    return ecs({
        "event.action": _ACTIONS.get(change or "", None) or _ACTIONS.get(status or "", status),
        "event.provider": "config.amazonaws.com",
        "cloud.provider": "aws",
        "cloud.account.id": text(item.get("awsAccountId")),
        "cloud.region": text(item.get("awsRegion")),
        "resource.name": first(item.get("ARN"), item.get("arn"), item.get("resourceName"),
                               item.get("resourceId")),
        "resource.type": kind,
    })


SETUP = """\
1. In the AWS Config console choose **Settings > Edit**, turn recording on for the
   resource types you want and set the delivery method to an S3 bucket. In AWS
   Organizations, point every account's delivery channel at one central bucket.
2. AWS Config needs a bucket policy that lets the service principal
   `config.amazonaws.com` call `s3:GetBucketAcl`, `s3:ListBucket` and `s3:PutObject`
   under `AWSLogs/<account>/Config/`. The console offers to add it.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `aws:config` with the bucket and the prefix that
   contains `AWSLogs/`. The key pattern takes configuration history and snapshot
   files and skips the `ConfigWritabilityCheckFile`.
5. History files arrive every six hours for resources that changed. Each item says
   what a resource looked like, not who changed it; join on `relatedEvents` or the
   resource ARN with `aws:cloudtrail` to find the caller.
"""

_INSTANCE = "arn:aws:ec2:us-east-2:111122223333:instance/i-007d374c8912e3e90"

# The first sample is the configuration item of the "Example configuration item change
# notification" in the AWS Config guide, as a history file holds it (account id replaced):
# https://docs.aws.amazon.com/config/latest/developerguide/example-sns-notification.html
# The others use the same documented item fields for a discovered and a deleted resource.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "relatedEvents": [],
        "relationships": [
            {"resourceId": "i-344c463d", "resourceType": "AWS::EC2::Instance",
             "name": "Attached to Instance"}
        ],
        "configuration": {
            "volumeId": "vol-ce676ccc", "size": 1, "snapshotId": "",
            "availabilityZone": "us-west-2b", "state": "in-use",
            "createTime": "2014-02-27T21:43:53.0885+0000",
            "attachments": [
                {"volumeId": "vol-ce676ccc", "instanceId": "i-344c463d", "device": "/dev/sdf",
                 "state": "attached", "attachTime": "2014-03-07T23:46:28.0000+0000",
                 "deleteOnTermination": False}
            ],
            "tags": [], "volumeType": "standard",
        },
        "supplementaryConfiguration": {},
        "tags": {},
        "configurationItemVersion": "1.0",
        "configurationItemCaptureTime": "2014-03-07T23:47:08.918Z",
        "configurationStateId": 1394236028918,
        "awsAccountId": "111122223333",
        "configurationItemStatus": "OK",
        "resourceType": "AWS::EC2::Volume",
        "resourceId": "vol-ce676ccc",
        "ARN": "arn:aws:ec2:us-west-2:111122223333:volume/vol-ce676ccc",
        "awsRegion": "us-west-2",
        "availabilityZone": "us-west-2b",
        "resourceCreationTime": "2014-02-27T21:43:53.885Z",
    },
    {
        "relatedEvents": [],
        "relationships": [
            {"resourceId": "vpc-0a1b2c3d4e5f60718", "resourceType": "AWS::EC2::VPC",
             "name": "Is contained in Vpc"}
        ],
        "configuration": {
            "groupId": "sg-0a1b2c3d4e5f60718", "groupName": "bastion-ssh",
            "description": "SSH to the bastion host", "vpcId": "vpc-0a1b2c3d4e5f60718",
            "ipPermissions": [
                {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                 "ipv4Ranges": [{"cidrIp": "0.0.0.0/0"}]}
            ],
        },
        "supplementaryConfiguration": {},
        "tags": {"team": "platform"},
        "configurationItemVersion": "1.3",
        "configurationItemCaptureTime": "2026-12-20T11:00:12.417Z",
        "configurationStateId": 1797764412417,
        "awsAccountId": "111122223333",
        "configurationItemStatus": "ResourceDiscovered",
        "resourceType": "AWS::EC2::SecurityGroup",
        "resourceId": "sg-0a1b2c3d4e5f60718",
        "resourceName": "bastion-ssh",
        "ARN": "arn:aws:ec2:us-east-2:111122223333:security-group/sg-0a1b2c3d4e5f60718",
        "awsRegion": "us-east-2",
        "availabilityZone": "Not Applicable",
        "resourceCreationTime": None,
    },
    {
        "relatedEvents": [],
        "relationships": [],
        "configuration": None,
        "supplementaryConfiguration": {},
        "tags": {},
        "configurationItemVersion": "1.3",
        "configurationItemCaptureTime": "2026-12-20T11:02:40.118Z",
        "configurationStateId": 1797764560118,
        "awsAccountId": "111122223333",
        "configurationItemStatus": "ResourceDeleted",
        "resourceType": "AWS::EC2::Instance",
        "resourceId": "i-007d374c8912e3e90",
        "ARN": _INSTANCE,
        "awsRegion": "us-east-2",
        "availabilityZone": "us-east-2a",
        "resourceCreationTime": "2026-11-02T08:15:00.000Z",
    },
)

SOURCE = register(SourceType(
    id="aws:config",
    title="AWS Config",
    category="cloud",
    connection=("s3",),
    default_format="json_concat",
    default_compression="gzip",
    # AWSLogs/<account>/Config/<region>/YYYY/M/D/ConfigHistory/<file>.json.gz and
    # .../ConfigSnapshot/<file>.json.gz. Month and day are not zero-padded.
    key_regex=(r"(^|/)AWSLogs/(o-[a-z0-9]+/)?\d{12}/Config/[^/]+/\d{4}/\d{1,2}/\d{1,2}/"
               r"Config(History|Snapshot)/[^/]+\.json\.gz$"),
    timestamp_paths=("configurationItemCaptureTime",
                     "configurationItem.configurationItemCaptureTime", "time"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    unwrap=("configurationItems",),
))
