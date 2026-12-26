---
title: "Amazon GuardDuty findings"
description: "Connect Amazon GuardDuty findings to Trailgrep as source type aws:guardduty, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Amazon GuardDuty findings

Amazon GuardDuty findings exported to S3 (`aws:guardduty`).

Events of this source type are stored with `_type` set to `aws:guardduty`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `gzip`: files are gzip-compressed.
- **Event time**: the first of `updatedAt`, `service.eventLastSeen` and `createdAt` that holds a time.
- **Default key pattern**: `(^|/)AWSLogs/\d{12}/GuardDuty/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.jsonl\.gz$`. Object keys that do not match are skipped.

## Set up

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

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "schemaVersion": "2.0",
  "accountId": "111122223333",
  "region": "us-east-1",
  "partition": "aws",
  "id": "1ab2c3d4e5f60718293a4b5c6d7e8f90",
  "arn": "arn:aws:guardduty:us-east-1:111122223333:detector/12abc34d567e8fa901bc2d34e56789f0/finding/1ab2c3d4e5f60718293a4b5c6d7e8f90",
  "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
  "resource": {
    "resourceType": "AccessKey",
    "accessKeyDetails": {
      "accessKeyId": "ASIAIOSFODNN7EXAMPLE",
      "principalId": "AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718",
      "userType": "AssumedRole",
      "userName": "web-server-role"
    }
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
          "organization": {
            "asn": "64500",
            "asnOrg": "example hosting",
            "isp": "example hosting",
            "org": "example hosting"
          },
          "country": {
            "countryName": "Netherlands",
            "countryCode": "NL"
          },
          "city": {
            "cityName": "Amsterdam"
          },
          "geoLocation": {
            "lat": 52.3824,
            "lon": 4.8995
          }
        },
        "affectedResources": {}
      }
    },
    "resourceRole": "TARGET",
    "additionalInfo": {
      "value": "{}",
      "type": "default"
    },
    "eventFirstSeen": "2026-12-20T09:58:12.000Z",
    "eventLastSeen": "2026-12-20T10:10:47.000Z",
    "archived": false,
    "count": 4
  },
  "severity": 8,
  "createdAt": "2026-12-20T10:02:31.512Z",
  "updatedAt": "2026-12-20T10:14:02.880Z",
  "title": "Credentials for the EC2 instance role web-server-role were used from an external IP address.",
  "description": "Credentials created for an EC2 instance through its launch role were used from an address outside AWS."
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 2 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333` |
| `ecs.cloud.provider` | `aws` |
| `ecs.cloud.region` | `us-east-1`, `eu-west-1` |
| `ecs.error.code` | `AccessDenied` |
| `ecs.event.action` | `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration...`, `Recon:EC2/PortProbeUnprotectedPort` |
| `ecs.event.outcome` | `failure`, `success` |
| `ecs.event.provider` | `guardduty.amazonaws.com` |
| `ecs.resource.name` | `ASIAIOSFODNN7EXAMPLE`, `i-0a1b2c3d4e5f60718` |
| `ecs.resource.type` | `AccessKey`, `Instance` |
| `ecs.source.geo.country_iso_code` | `NL` |
| `ecs.source.ip` | `203.0.113.80`, `198.51.100.200` |
| `ecs.user.access_key.id` | `ASIAIOSFODNN7EXAMPLE` |
| `ecs.user.id` | `AROACKCEVSQ6C2EXAMPLE:i-0a1b2c3d4e5f60718` |
| `ecs.user.name` | `web-server-role` |

## Example queries

Count `Recon:EC2/PortProbeUnprotectedPort` events by `ecs.source.ip`.

```query
_type=aws:guardduty type="Recon:EC2/PortProbeUnprotectedPort" | stats count() by ecs.source.ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=aws:guardduty ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=aws:guardduty ecs.user.name=web-server-role | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
