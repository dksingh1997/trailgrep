---
title: "How to audit an S3 bucket for public access"
description: "Evaluate S3 Block Public Access, policies and ACLs for a specific object, then check whether an anonymous request returned data."
order: 880
---

# How to audit an S3 bucket for public access

An alert says a bucket policy is public. The bucket owner points to a checked box labeled `BlockPublicPolicy`. Can anyone still download the files?

Possibly. That setting rejects new public policies covered by the control. It leaves an existing policy in place. To decide whether the alert represents exposure, pick a specific object and ask whether an anonymous request could read it during the interval in question.

## Identify the exact access path

Record the account, bucket, Region, object key or prefix and time of the alert. Check whether the request would have gone directly to S3, through an access point or through a separate website or content delivery service. A private S3 origin can supply a public website.

Review the relevant IAM Access Analyzer finding. If you use IAM Access Analyzer for S3, confirm that an account-level external access analyzer covers the bucket's Region. Distinguish access by anyone from access granted to a named external account. Check which action and resources the policy covers. A caller who lacks `s3:ListBucket` might still read a known key with `s3:GetObject`.

## Read all four Block Public Access settings

S3 applies the most restrictive combination of applicable settings. Check the account, including any organization policy, the bucket and the access point involved. A setting turned off on the bucket may still be enforced above it.

| Setting | Effect that matters in an audit |
| --- | --- |
| `BlockPublicAcls` | Rejects attempts to set public access control lists (ACLs). Existing grants can remain. |
| `IgnorePublicAcls` | Disregards public ACL grants when evaluating access. The stored ACL can still contain them. |
| `BlockPublicPolicy` | Rejects new public policies within its scope. Check policies already in place. |
| `RestrictPublicBuckets` | Restricts access under a public policy to authorized identities in the owner account and AWS service principals for a direct bucket request. This can also interrupt legitimate cross-account access. |

Check Object Ownership. With **Bucket owner enforced**, ACLs are disabled. Otherwise inspect relevant object ACLs as well as the bucket ACL. Review policy conditions and explicit denies before judging a wildcard principal on its own.

Consider a bucket with a public read grant on `catalog/*`. Its owner turns on `BlockPublicPolicy` at 10:00 and removes the grant at 10:40. Unless another restriction applied, the files remained public throughout those 40 minutes. To find the start of the exposure, look for the earlier change that introduced the grant.

## Look for actual reads

For direct REST requests, search [S3 server access logs](../ingestion/sources/aws-s3access.md) over the exposure window. Substitute the real bucket and prefix. Check website and distribution logs separately for other paths.

```query
_type=aws:s3access bucket=example-catalog operation=REST.GET.OBJECT key=catalog/* http_status=(200 206)
| table _time, key, request_id, remote_ip, requester, authentication_type, http_status, bytes_sent
```

S3 records a dash for an unauthenticated requester and authentication type. Trailgrep omits those placeholder fields. Check the original line before classifying a blank as anonymous. A signed request using a presigned URL can appear as `QueryString` even on a private bucket. Treat the URL as sensitive. If GuardDuty also flagged the signing role's EC2 credentials, [match the temporary key to the requests](guardduty-agent-credentials.md) before attributing them to the workload.

A `206` response covers a range. Use the reported bytes and request IDs when [assessing downloads](aws-siem-cloudtrail.md). Server access logging is best effort, so an empty result can't rule out access.

After removing the grant, try an unsigned GET for a harmless object covered by the same policy. Use its exact key. A failed bucket listing tells you little about that GET. Repeat the read through the approved application to catch any disruption to legitimate access. In the incident record, give the interval when reads were possible and list the requests you could verify.
