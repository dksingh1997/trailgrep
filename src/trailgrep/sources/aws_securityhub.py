"""AWS Security Hub findings (`aws:securityhub`).

Security Hub sends each finding to EventBridge as a `Security Hub Findings - Imported`
event whose `detail.findings` array holds the finding in the AWS Security Finding
Format (ASFF). An EventBridge rule forwards the events through Firehose to S3. A bare
ASFF finding (from a `GetFindings` export, say) is accepted too.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, dig, ecs, first, safe, text

_OUTCOMES = {"PASSED": SUCCESS, "FAILED": FAILURE}


def _finding(event: Dict[str, Any]) -> Dict[str, Any]:
    found = dig(event, "detail", "findings", 0)
    return found if isinstance(found, dict) else event


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one finding to the `ecs` object."""
    finding = _finding(event)
    title = text(finding.get("Title"))
    if title is None and text(finding.get("Id")) is None:
        return {}
    compliance = (text(dig(finding, "Compliance", "Status")) or "").upper()
    resource = as_dict(dig(finding, "Resources", 0))
    failed = compliance == "FAILED"
    return ecs({
        "event.action": title,
        # A control check passes or fails; a threat finding has no outcome of its own.
        "event.outcome": _OUTCOMES.get(compliance, UNKNOWN),
        "event.provider": first(finding.get("ProductName"),
                                dig(finding, "ProductFields", "aws/securityhub/ProductName"),
                                finding.get("GeneratorId")),
        "cloud.provider": "aws",
        "cloud.account.id": first(finding.get("AwsAccountId"), event.get("account")),
        "cloud.region": first(finding.get("Region"), resource.get("Region"),
                              event.get("region")),
        "resource.name": text(resource.get("Id")),
        "resource.type": text(resource.get("Type")),
        "error.code": first(dig(finding, "Compliance", "StatusReasons", 0, "ReasonCode"),
                            compliance) if failed else None,
        "error.message": text(dig(finding, "Compliance", "StatusReasons", 0, "Description"))
                         if failed else None,
    })


SETUP = """\
1. Turn on Security Hub in every account and Region you use, and choose an aggregation
   Region so that findings from all Regions are copied to one place.
2. Create an Amazon Data Firehose stream with **Direct PUT** as its source and your S3
   bucket as its destination, with a prefix such as `securityhub/`. Turn on **New line
   delimiter** so that each event is on its own line.
3. In EventBridge, in the aggregation Region, create a rule with the event pattern
   `{"source": ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"]}`
   and the Firehose stream as its target.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
5. In Trailgrep add an S3 source of type `aws:securityhub` with the bucket and the prefix.
6. Security Hub sends a finding again whenever it is updated, so one finding `Id`
   appears many times. Use `dedup detail.findings.Id` to keep the newest of each.
"""

_HUB = "arn:aws:securityhub:us-west-2::product/aws/securityhub"

# The event envelope is the "Security Hub Findings - Imported" example of
# https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-cwe-event-formats.html
# (it shows the finding as a placeholder); the findings use the required and common ASFF
# attributes of https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings-format.html
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "version": "0",
        "id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "detail-type": "Security Hub Findings - Imported",
        "source": "aws.securityhub",
        "account": "111122223333",
        "time": "2019-04-11T21:52:17Z",
        "region": "us-west-2",
        "resources": [
            _HUB + "/arn:aws:securityhub:us-west-2:111122223333:subscription/"
            "aws-foundational-security-best-practices/v/1.0.0/S3.8/finding/"
            "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"
        ],
        "detail": {"findings": [{
            "SchemaVersion": "2018-10-08",
            "Id": "arn:aws:securityhub:us-west-2:111122223333:subscription/"
                  "aws-foundational-security-best-practices/v/1.0.0/S3.8/finding/"
                  "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
            "ProductArn": _HUB,
            "ProductName": "Security Hub",
            "CompanyName": "AWS",
            "Region": "us-west-2",
            "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.8",
            "AwsAccountId": "111122223333",
            "Types": ["Software and Configuration Checks/Industry and Regulatory Standards/"
                      "AWS-Foundational-Security-Best-Practices"],
            "FirstObservedAt": "2019-04-10T08:12:44.000Z",
            "LastObservedAt": "2019-04-11T21:52:12.000Z",
            "CreatedAt": "2019-04-10T08:12:44.000Z",
            "UpdatedAt": "2019-04-11T21:52:12.000Z",
            "Severity": {"Label": "HIGH", "Normalized": 70},
            "Title": "S3.8 S3 general purpose buckets should block public access",
            "Description": "This control checks whether an Amazon S3 general purpose "
                           "bucket blocks public access at the bucket level.",
            "Resources": [{
                "Type": "AwsS3Bucket",
                "Id": "arn:aws:s3:::example-public-assets",
                "Partition": "aws",
                "Region": "us-west-2",
            }],
            "Compliance": {
                "Status": "FAILED",
                "SecurityControlId": "S3.8",
            },
            "WorkflowState": "NEW",
            "Workflow": {"Status": "NEW"},
            "RecordState": "ACTIVE",
        }]},
    },
    {
        "version": "0",
        "id": "2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f",
        "detail-type": "Security Hub Findings - Imported",
        "source": "aws.securityhub",
        "account": "111122223333",
        "time": "2019-04-11T22:03:40Z",
        "region": "us-west-2",
        "resources": [
            "arn:aws:securityhub:us-west-2::product/aws/guardduty/arn:aws:guardduty:us-west-2:"
            "111122223333:detector/12abc34d567e8fa901bc2d34e56789f0/finding/"
            "3d4e5f60718293a4b5c6d7e8f9a0b1c2"
        ],
        "detail": {"findings": [{
            "SchemaVersion": "2018-10-08",
            "Id": "arn:aws:guardduty:us-west-2:111122223333:detector/"
                  "12abc34d567e8fa901bc2d34e56789f0/finding/3d4e5f60718293a4b5c6d7e8f9a0b1c2",
            "ProductArn": "arn:aws:securityhub:us-west-2::product/aws/guardduty",
            "ProductName": "GuardDuty",
            "CompanyName": "Amazon",
            "Region": "us-west-2",
            "GeneratorId": "arn:aws:guardduty:us-west-2:111122223333:detector/"
                           "12abc34d567e8fa901bc2d34e56789f0",
            "AwsAccountId": "111122223333",
            "Types": ["TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce"],
            "FirstObservedAt": "2019-04-11T21:40:02.000Z",
            "LastObservedAt": "2019-04-11T22:01:55.000Z",
            "CreatedAt": "2019-04-11T21:45:10.000Z",
            "UpdatedAt": "2019-04-11T22:03:31.000Z",
            "Severity": {"Label": "LOW", "Normalized": 20},
            "Title": "203.0.113.80 is performing SSH brute force attacks against "
                     "i-007d374c8912e3e90.",
            "Description": "203.0.113.80 is performing SSH brute force attacks against "
                           "i-007d374c8912e3e90. Brute force attacks are used to gain "
                           "unauthorized access to your instance by guessing the SSH password.",
            "Resources": [{
                "Type": "AwsEc2Instance",
                "Id": "arn:aws:ec2:us-west-2:111122223333:instance/i-007d374c8912e3e90",
                "Partition": "aws",
                "Region": "us-west-2",
            }],
            "WorkflowState": "NEW",
            "Workflow": {"Status": "NEW"},
            "RecordState": "ACTIVE",
        }]},
    },
)

SOURCE = register(SourceType(
    id="aws:securityhub",
    title="AWS Security Hub findings",
    category="cloud",
    connection=("s3", "push"),
    default_format="json_concat",
    default_compression="auto",
    timestamp_paths=("time", "UpdatedAt", "CreatedAt"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
