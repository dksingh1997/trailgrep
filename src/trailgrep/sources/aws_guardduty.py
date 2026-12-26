"""Amazon GuardDuty findings exported to S3 (`aws:guardduty`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, country, dig, ecs, first, ip, safe, text

# `service.action` holds one of these objects, depending on `actionType`.
_ACTION_KEYS = ("awsApiCallAction", "networkConnectionAction", "portProbeAction",
                "dnsRequestAction", "kubernetesApiCallAction", "rdsLoginAttemptAction")


def _remote(action: Dict[str, Any]) -> Dict[str, Any]:
    """The `remoteIpDetails` object of whichever action the finding describes."""
    for key in _ACTION_KEYS:
        detail = as_dict(action.get(key))
        remote = detail.get("remoteIpDetails")
        if isinstance(remote, dict):
            return remote
        probe = dig(detail, "portProbeDetails", 0, "remoteIpDetails")
        if isinstance(probe, dict):
            return probe
    return {}


def _outcome(action: Dict[str, Any]) -> Optional[str]:
    """Outcome of the observed activity, when the finding says: a failed API call or a
    blocked connection is a failure. Findings that do not say are left without one."""
    api = action.get("awsApiCallAction")
    if isinstance(api, dict):
        return FAILURE if text(api.get("errorCode")) else SUCCESS
    for key in ("networkConnectionAction", "portProbeAction", "dnsRequestAction"):
        blocked = dig(action, key, "blocked")
        if isinstance(blocked, bool):
            return FAILURE if blocked else SUCCESS
    return None


def _resource(resource: Dict[str, Any]) -> Optional[str]:
    return first(
        dig(resource, "instanceDetails", "instanceId"),
        dig(resource, "accessKeyDetails", "accessKeyId"),
        dig(resource, "s3BucketDetails", 0, "name"),
        dig(resource, "eksClusterDetails", "name"),
        dig(resource, "rdsDbInstanceDetails", "dbInstanceIdentifier"),
        dig(resource, "lambdaDetails", "functionName"),
    )


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one GuardDuty finding to the `ecs` object."""
    resource = as_dict(event.get("resource"))
    action = as_dict(dig(event, "service", "action"))
    remote = _remote(action)
    key = as_dict(resource.get("accessKeyDetails"))
    return ecs({
        "event.action": text(event.get("type")),
        "event.outcome": _outcome(action),
        "event.provider": "guardduty.amazonaws.com",
        "user.name": text(key.get("userName")),
        "user.id": text(key.get("principalId")),
        # The credential the finding is about is also the one that was used.
        "user.access_key.id": text(key.get("accessKeyId")),
        "source.ip": ip(remote.get("ipAddressV4")) or ip(remote.get("ipAddressV6")),
        "source.geo.country_iso_code": country(dig(remote, "country", "countryCode")),
        "cloud.provider": "aws",
        "cloud.account.id": text(event.get("accountId")),
        "cloud.region": text(event.get("region")),
        "resource.name": _resource(resource),
        "resource.type": text(resource.get("resourceType")),
        "error.code": text(dig(action, "awsApiCallAction", "errorCode")),
    })


SETUP = """\
1. In the GuardDuty console of the administrator account open **Settings > Findings
   export options** and configure an S3 bucket and a KMS key. GuardDuty requires the
   key; its policy must let the `guardduty.amazonaws.com` service use it.
2. Set the export frequency for updated findings to 15 minutes so repeat activity shows
   up quickly.
3. Export is per region. Repeat the setting in every region where GuardDuty runs, all
   pointing at the same bucket.
4. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket and `kms:Decrypt` on the key.
5. In Trailgrep add an S3 source of type `aws:guardduty` with the bucket and prefix.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "schemaVersion": "2.0",
        "accountId": "111122223333",
        "region": "us-east-1",
        "partition": "aws",
        "id": "1ab2c3d4e5f60718293a4b5c6d7e8f90",
        "arn": "arn:aws:guardduty:us-east-1:111122223333:detector/12abc34d567e8fa901bc2d34e56789f0/"
               "finding/1ab2c3d4e5f60718293a4b5c6d7e8f90",
        "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
        "resource": {
            "resourceType": "AccessKey",
            "accessKeyDetails": {
                "accessKeyId": "ASIAIOSFODNN7EXAMPLE",
                "principalId": "AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718",
                "userType": "AssumedRole",
                "userName": "web-server-role",
            },
        },
        "service": {
            "serviceName": "guardduty",
            "detectorId": "12abc34d567e8fa901bc2d34e56789f0",
            "action": {
                "actionType": "AWS_API_CALL",
                "awsApiCallAction": {
                    "api": "ListBuckets",
                    "serviceName": "s3.amazonaws.com",
                    "callerType": "Remote IP",
                    "errorCode": "AccessDenied",
                    "remoteIpDetails": {
                        "ipAddressV4": "203.0.113.80",
                        "organization": {"asn": "64500", "asnOrg": "example hosting",
                                         "isp": "example hosting", "org": "example hosting"},
                        "country": {"countryName": "Netherlands", "countryCode": "NL"},
                        "city": {"cityName": "Amsterdam"},
                        "geoLocation": {"lat": 52.3824, "lon": 4.8995},
                    },
                    "affectedResources": {},
                },
            },
            "resourceRole": "TARGET",
            "additionalInfo": {"value": "{}", "type": "default"},
            "eventFirstSeen": "2026-12-20T09:58:12.000Z",
            "eventLastSeen": "2026-12-20T10:10:47.000Z",
            "archived": False,
            "count": 4,
        },
        "severity": 8,
        "createdAt": "2026-12-20T10:02:31.512Z",
        "updatedAt": "2026-12-20T10:14:02.880Z",
        "title": "Credentials for the EC2 instance role web-server-role were used from an "
                 "external IP address.",
        "description": "Credentials created for an EC2 instance through its launch role "
                       "were used from an address outside AWS.",
    },
    {
        "schemaVersion": "2.0",
        "accountId": "111122223333",
        "region": "eu-west-1",
        "partition": "aws",
        "id": "2bc3d4e5f60718293a4b5c6d7e8f90a1",
        "arn": "arn:aws:guardduty:eu-west-1:111122223333:detector/34cde56f789a0bc123de4f56a78901b2/"
               "finding/2bc3d4e5f60718293a4b5c6d7e8f90a1",
        "type": "Recon:EC2/PortProbeUnprotectedPort",
        "resource": {
            "resourceType": "Instance",
            "instanceDetails": {
                "instanceId": "i-0a1b2c3d4e5f60718",
                "instanceType": "t3.medium",
                "launchTime": "2026-11-02T08:15:00.000Z",
                "platform": None,
                "availabilityZone": "eu-west-1a",
                "imageId": "ami-0abcdef1234567890",
                "instanceState": "running",
                "networkInterfaces": [
                    {
                        "networkInterfaceId": "eni-0a1b2c3d4e5f60718",
                        "privateIpAddress": "10.0.1.25",
                        "publicIp": "192.0.2.61",
                        "subnetId": "subnet-0a1b2c3d4e5f60718",
                        "vpcId": "vpc-0a1b2c3d4e5f60718",
                        "securityGroups": [{"groupName": "web", "groupId": "sg-0a1b2c3d4e5f60718"}],
                    }
                ],
                "tags": [{"key": "Name", "value": "web-01"}],
            },
        },
        "service": {
            "serviceName": "guardduty",
            "detectorId": "34cde56f789a0bc123de4f56a78901b2",
            "action": {
                "actionType": "PORT_PROBE",
                "portProbeAction": {
                    "portProbeDetails": [
                        {
                            "localPortDetails": {"port": 22, "portName": "SSH"},
                            "remoteIpDetails": {
                                "ipAddressV4": "198.51.100.200",
                                "organization": {
                                    "asn": "64511", "asnOrg": "example transit",
                                    "isp": "example transit", "org": "example transit"},
                                "country": {"countryName": "Brazil"},
                                "city": {"cityName": "Sao Paulo"},
                                "geoLocation": {"lat": -23.5475, "lon": -46.6361},
                            },
                        }
                    ],
                    "blocked": False,
                },
            },
            "resourceRole": "TARGET",
            "eventFirstSeen": "2026-12-20T10:01:00.000Z",
            "eventLastSeen": "2026-12-20T10:16:20.000Z",
            "archived": False,
            "count": 12,
        },
        "severity": 2,
        "createdAt": "2026-12-20T10:05:44.031Z",
        "updatedAt": "2026-12-20T10:20:11.407Z",
        "title": "Unprotected port on EC2 instance i-0a1b2c3d4e5f60718 is being probed.",
        "description": "An unprotected port on the instance is being probed by a known "
                       "scanning host.",
    },
)

SOURCE = register(SourceType(
    id="aws:guardduty",
    title="Amazon GuardDuty findings",
    category="cloud",
    connection=("s3",),
    default_format="jsonl",
    default_compression="gzip",
    # AWSLogs/<account>/GuardDuty/<region>/YYYY/MM/DD/<id>.jsonl.gz
    key_regex=r"(^|/)AWSLogs/\d{12}/GuardDuty/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.jsonl\.gz$",
    timestamp_paths=("updatedAt", "service.eventLastSeen", "createdAt"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
