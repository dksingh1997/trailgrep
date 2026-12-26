---
title: AWS troubleshooting
description: Find the cause and the fix for each common AWS error during setup, from access denied on a log bucket to an external id that does not match.
order: 34
---

# AWS troubleshooting

When a step of the [AWS setup](aws-setup.md) is refused, AWS usually tells you which
action on which resource was denied, but not why. This page lists the errors you are
most likely to meet. Each entry has the message, the possible causes with the most
common first, and the fix.

> **Note** Status on 24 December 2026. These errors were not reproduced for this page,
> because that needs an AWS account. The messages are quoted as the AWS services word
> them; AWS changes the wording from time to time, so match on the error code and the
> action name. The causes and fixes follow from how the templates in `deploy/` are
> built.

## First, find out who is calling

Most access errors come down to "the caller is not who you think". Run this where
Trailgrep runs, with the same credentials:

```bash
aws sts get-caller-identity
```

The `Arn` must be the service role, for example
`arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0`. If it is
your own user or a different role, fix that first: attach the instance profile, set the
task role, or annotate the Kubernetes service account.

Then run `trailgrep doctor`, which checks access to the engine, the data directory and
object storage, and prints a fix for each failed check.

## Access denied on GetObject

```text
An error occurred (AccessDenied) when calling the GetObject operation: User:
arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0 is not
authorized to perform: s3:GetObject on resource:
"arn:aws:s3:::example-cloudtrail-logs/AWSLogs/..." because no identity-based policy
allows the s3:GetObject action
```

| Cause | How to tell | Fix |
|---|---|---|
| The bucket is not in the role's policy | The message ends with "no identity-based policy allows" | Add the bucket to `LogBucketNames` (CloudFormation) or `log_bucket_names` (Terraform) and deploy again |
| The policy has the bucket ARN but not the object ARN | The policy lists `arn:aws:s3:::bucket` without `/*` for `s3:GetObject` | Object actions need `arn:aws:s3:::bucket/*`. The templates write both forms; check a policy you wrote by hand |
| A prefix limit excludes the key | You set `LogBucketPrefix` or `log_bucket_prefix`, and the key is outside it | Widen or remove the prefix |
| The bucket policy denies it | The message ends with "with an explicit deny in a resource-based policy" | Read the bucket policy. A common one allows only a VPC endpoint or an address range. Add an exception for the service role |
| An organization policy denies it | The message mentions a service control policy | Ask the owner of the organization's policies |
| The object belongs to another account | The bucket has ACLs enabled and the writer kept ownership of the object | Set the bucket's object ownership to "bucket owner enforced" |

If the message says `kms:Decrypt` instead of `s3:GetObject`, go to "KMS decrypt
denied".

## Access denied on ListBucket

```text
An error occurred (AccessDenied) when calling the ListObjectsV2 operation: User:
arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0 is not
authorized to perform: s3:ListBucket on resource: "arn:aws:s3:::example-cloudtrail-logs"
because no identity-based policy allows the s3:ListBucket action
```

| Cause | How to tell | Fix |
|---|---|---|
| `s3:ListBucket` is granted on the object ARN | The policy has `s3:ListBucket` with `arn:aws:s3:::bucket/*` | `s3:ListBucket` applies to the bucket: use `arn:aws:s3:::bucket` without `/*` |
| The bucket is not in the role's policy | No statement names the bucket | Add it, as for GetObject |
| A prefix condition does not match | The cross-account role was created with a prefix, and Trailgrep lists a different one | Connect the source with a prefix inside the allowed one, for example `AWSLogs/` |
| The bucket name is wrong | The same call fails for an administrator, with `NoSuchBucket` | Correct the name |

A related surprise: without `s3:ListBucket`, asking for an object that does not exist
returns access denied instead of "no such key". If reads fail only for some keys, check
that the keys exist.

## KMS decrypt denied

```text
An error occurred (AccessDenied) when calling the GetObject operation: User:
arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0 is not
authorized to perform: kms:Decrypt on resource:
arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab because no
identity-based policy allows the kms:Decrypt action
```

The bucket encrypts objects with a KMS key, and reading an object means decrypting it.
S3 makes the KMS call on behalf of the caller.

| Cause | How to tell | Fix |
|---|---|---|
| The key is not in the role's policy | "no identity-based policy allows" | Add the key ARN to `LogBucketKmsKeyArns` or `log_bucket_kms_key_arns` |
| An alias was used | The parameter holds `alias/...` | Use the key ARN. The templates reject aliases |
| The key policy does not allow the role | "no resource-based policy allows", typical for a key in another account or a key policy without the account statement | Add a statement to the key policy that allows `kms:Decrypt` for the role |
| The key is in another region than the role's condition expects | The policy's `kms:ViaService` value names a different region than the bucket's | Deploy in the bucket's region, so that the value is `s3.<bucket region>.amazonaws.com` |
| The bucket uses the AWS managed key `aws/s3` and the reader is in another account | The key ARN belongs to an AWS managed key | AWS managed keys cannot be shared across accounts. Re-encrypt with a customer managed key, or read from the same account |

A key policy statement for a role in another account looks like this:

```json
{
  "Sid": "AllowTrailgrepToDecryptLogs",
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::444455556666:role/trailgrep-log-access"},
  "Action": "kms:Decrypt",
  "Resource": "*",
  "Condition": {
    "StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}
  }
}
```

In a key policy, `"Resource": "*"` means "this key"; it is the form AWS requires there.

## Bucket notification conflicts

```text
An error occurred (InvalidArgument) when calling the PutBucketNotificationConfiguration
operation: Configuration is ambiguous. Configurations overlap. Configurations on the
same bucket cannot share a common event type.
```

**Cause.** The bucket already sends the same event type for an overlapping prefix to
another destination. S3 allows one destination per event type and key range.

**Fix.** Choose one:

- Give the new entry a prefix that does not overlap the existing one.
- Fan out. Keep the existing notification, point it at an SNS topic, and subscribe
  both destinations to the topic. Trailgrep reads S3 notifications that arrive wrapped in
  an SNS message. The queue policy must then allow the topic to send, with
  `sns.amazonaws.com` as the service and the topic ARN as `aws:SourceArn`; the
  templates do not create that statement.

A second, quieter conflict has no error message at all:

**Symptom.** An existing integration stops receiving events after you applied Terraform
with `manage_bucket_notifications = true`.

**Cause.** Terraform's bucket notification resource owns the whole configuration of a
bucket and removed the entries it did not know about.

**Fix.** Set the variable to `false`, apply, and add all notifications in one place:
either by hand as in [AWS setup with the AWS CLI](aws-manual-cli.md), or in the
Terraform configuration that already manages the bucket.

## Queue policy

```text
An error occurred (InvalidArgument) when calling the PutBucketNotificationConfiguration
operation: Unable to validate the following destination configurations
```

S3 sends a test message when you save a notification. This error means the test
message was refused.

| Cause | How to tell | Fix |
|---|---|---|
| The queue policy does not allow this bucket | `aws:SourceArn` in the policy names another bucket, or has a typing mistake | List the bucket in `LogBucketNames` or `log_bucket_names` and deploy again. By hand, repeat step 3 of the CLI page |
| The bucket is in another account | `aws:SourceAccount` in the policy is the queue's account | Create the queue in the bucket's account with the log-access template or module |
| The queue is encrypted with the AWS managed key `alias/aws/sqs` | The queue's `KmsMasterKeyId` is set | S3 cannot use that key. The templates use SQS-managed encryption, which works. For your own queue, switch to it or use a customer managed key that allows `s3.amazonaws.com` |
| The queue policy was never applied | `aws sqs get-queue-attributes --attribute-names Policy` shows none | Apply it |

If the notification saves but Trailgrep cannot read the queue:

```text
An error occurred (AccessDenied) when calling the ReceiveMessage operation: User:
arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0 is not
authorized to perform: sqs:receivemessage on resource:
arn:aws:sqs:us-east-1:111122223333:trailgrep-log-events
```

The role's policy does not name this queue. That happens when the queue was created
separately from the role. Use the queue that the template created, or add the four
`sqs:` actions for your queue to the role.

Messages that pile up in the dead-letter queue mean that the same files failed five
times. Read one to see which object it names:

```bash
aws sqs receive-message --queue-url "$DLQ_URL" --max-number-of-messages 1
```

## Wrong region

| Message | Cause | Fix |
|---|---|---|
| `The notification destination service region is not valid for the bucket location constraint` | The queue is in a different region than the bucket | Create the stack or module in the bucket's region. For buckets in several regions, deploy the log-access template once per region |
| `AuthorizationHeaderMalformed: ... the region 'us-east-1' is wrong; expecting 'eu-west-1'` | A client signed a request for the wrong region | Set `AWS_REGION` to the bucket's region for the Quickwit container. Trailgrep's own S3 client corrects the region from the reply |
| `PermanentRedirect: The bucket you are attempting to access must be addressed using the specified endpoint` | Same cause, older form of the message | Same fix |
| `AWS.SimpleQueueService.NonExistentQueue` | The queue URL names a region where the queue does not exist | Use the queue URL from the stack outputs unchanged |
| `IllegalLocationConstraintException` on `create-bucket` | The location constraint does not match the region of the request | Pass `LocationConstraint` equal to `AWS_REGION`, and none in `us-east-1` |

## External id mismatch

```text
An error occurred (AccessDenied) when calling the AssumeRole operation: User:
arn:aws:sts::111122223333:assumed-role/trailgrep-service/i-0123456789abcdef0 is not
authorized to perform: sts:AssumeRole on resource:
arn:aws:iam::444455556666:role/trailgrep-log-access
```

AWS gives the same message for every reason an assume-role call fails, on purpose. Work
through the three conditions of the trust policy and the one permission on the caller's
side:

| Cause | How to tell | Fix |
|---|---|---|
| The external id differs | The value entered in Trailgrep is not the one the role was created with. Watch for a trailing space or line break from copy and paste | Enter the same value on both sides. In CloudFormation the parameter is not echoed; if you lost it, update the stack with a new one |
| No external id was sent | The source was connected without one | Enter it. The role refuses calls without it |
| The caller is not the expected role | The trust policy's `aws:PrincipalArn` names a role with another name or path than the one in `get-caller-identity` | Deploy the log-access template again with the correct `TrailgrepRoleArn` or `trailgrep_role_arn` |
| The service role may not assume this role | The role ARN is missing from `LogSourceRoleArns` or `log_source_role_arns` in the Trailgrep account | Add it and deploy again. Both sides are needed |
| The account id in the role ARN is wrong | The ARN names an account where the role does not exist | Copy the `RoleArn` output of the log-access stack |

Test the role from the machine where Trailgrep runs:

```bash
aws sts assume-role \
  --role-arn arn:aws:iam::444455556666:role/trailgrep-log-access \
  --role-session-name trailgrep-check \
  --external-id "$EXTERNAL_ID" \
  --query 'AssumedRoleUser.Arn' --output text
```

## The Fargate task does not start

| What you see in the service events | Cause | Fix |
|---|---|---|
| `ResourceInitializationError: unable to pull secrets or registry auth` | The task has no route to Secrets Manager or the registry, or the execution role lacks the secret | Use a subnet with a NAT gateway or VPC endpoints, or set `AssignPublicIp=ENABLED` in a public subnet. Check the two secret ARNs |
| `CannotPullContainerError` | The image name or tag is wrong, the repository is not in `EcrRepositoryArns`, or the image was built for the other CPU architecture | Correct the image. Match `CpuArchitecture` to the image |
| The task starts and stops in a loop, and the `quickwit` container is reported unhealthy | The container health check speaks HTTP through `bash`; this was not tried against a live container | Read the container logs in the log group. If Quickwit answers and the check still fails, report it |
| `ResourceInitializationError: failed to invoke EFS utils commands` | The task cannot reach the EFS mount target | Keep the task in the subnet the stack was given. The mount target and its security group are created there |

## Still stuck

Collect these before you ask for help: the full error message, the output of
`aws sts get-caller-identity`, the names of the role's policies
(`aws iam list-role-policies --role-name trailgrep-service`) with the content of each
(`aws iam get-role-policy`), and the bucket policy. Remove account ids if you share them in public.
