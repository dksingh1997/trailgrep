---
title: AWS setup with the AWS CLI
description: Create the index bucket, the queues, the service role and the bucket notification one command at a time in AWS CloudShell.
order: 33
---

# AWS setup with the AWS CLI

This page creates the resources from [AWS setup](aws-setup.md) by hand, one AWS CLI
command at a time. Use it when you cannot run CloudFormation or Terraform, or when you
want to see exactly what the templates create. Every resource here matches a resource
in the templates.

> **Note** Status on 24 December 2026. No command on this page was run against AWS,
> because that needs an AWS account. What was checked: every JSON document on the page
> is valid JSON after the shell fills in the variables, the IAM statements pass the
> same least-privilege test as the templates, and the `jq` filter in step 5 was run
> locally against three sample configurations. Read each command before you run it.

## Before you start

Open **AWS CloudShell** in the console, in the region of your log buckets. CloudShell
has the AWS CLI and `jq`, and it is signed in as you. Set the names once; every later
command uses them.

```bash
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
NAME=trailgrep
LOG_BUCKET=example-cloudtrail-logs
INDEX_BUCKET="${NAME}-index-${ACCOUNT_ID}-${AWS_REGION}"
echo "$ACCOUNT_ID $AWS_REGION $INDEX_BUCKET"
```

CloudShell sets `AWS_REGION` for you. If `echo` prints an empty region, set it:
`export AWS_REGION=us-east-1`. The variables are lost when the session ends, so run
this block again if you come back later.

## Step 1: the index bucket

Create the bucket. The `us-east-1` region does not accept a location constraint; every
other region needs one.

```bash
if [ "$AWS_REGION" = "us-east-1" ]; then
  aws s3api create-bucket --bucket "$INDEX_BUCKET"
else
  aws s3api create-bucket --bucket "$INDEX_BUCKET" \
    --create-bucket-configuration "LocationConstraint=$AWS_REGION"
fi
```

Block public access, switch ACLs off and set default encryption. New buckets already
have these settings; the commands make them explicit and repair a bucket that was
changed.

```bash
aws s3api put-public-access-block --bucket "$INDEX_BUCKET" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

aws s3api put-bucket-ownership-controls --bucket "$INDEX_BUCKET" \
  --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'

aws s3api put-bucket-encryption --bucket "$INDEX_BUCKET" \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
```

Leave versioning off. The index is made of immutable files that the engine merges and
deletes all the time; with versioning on, every deleted file would be kept and billed.

Remove unfinished multipart uploads after 7 days. An upload that was interrupted
otherwise stays in the bucket, invisible and billed.

```bash
cat > lifecycle.json <<EOF
{
  "Rules": [
    {
      "ID": "abort-incomplete-multipart-uploads",
      "Status": "Enabled",
      "Filter": {},
      "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}
    }
  ]
}
EOF

aws s3api put-bucket-lifecycle-configuration --bucket "$INDEX_BUCKET" \
  --lifecycle-configuration file://lifecycle.json
```

Refuse requests that do not use TLS:

```bash
cat > index-bucket-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyRequestsWithoutTls",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::${INDEX_BUCKET}",
        "arn:aws:s3:::${INDEX_BUCKET}/*"
      ],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }
  ]
}
EOF

aws s3api put-bucket-policy --bucket "$INDEX_BUCKET" --policy file://index-bucket-policy.json
```

This is the only place where `s3:*` appears, and it is a Deny.

## Step 2: the queues

Create the dead-letter queue first, because the main queue refers to it.

```bash
DLQ_URL="$(aws sqs create-queue --queue-name "${NAME}-log-events-dlq" \
  --attributes MessageRetentionPeriod=1209600,SqsManagedSseEnabled=true \
  --query QueueUrl --output text)"

DLQ_ARN="$(aws sqs get-queue-attributes --queue-url "$DLQ_URL" \
  --attribute-names QueueArn --query Attributes.QueueArn --output text)"
```

Then the main queue. A message that fails 5 times moves to the dead-letter queue. The
visibility timeout of 300 seconds must be longer than it takes to ingest one log file.

```bash
cat > queue-attributes.json <<EOF
{
  "VisibilityTimeout": "300",
  "MessageRetentionPeriod": "345600",
  "ReceiveMessageWaitTimeSeconds": "20",
  "SqsManagedSseEnabled": "true",
  "RedrivePolicy": "{\"deadLetterTargetArn\":\"${DLQ_ARN}\",\"maxReceiveCount\":\"5\"}"
}
EOF

QUEUE_URL="$(aws sqs create-queue --queue-name "${NAME}-log-events" \
  --attributes file://queue-attributes.json --query QueueUrl --output text)"

QUEUE_ARN="$(aws sqs get-queue-attributes --queue-url "$QUEUE_URL" \
  --attribute-names QueueArn --query Attributes.QueueArn --output text)"

echo "$QUEUE_URL"
```

## Step 3: the queue policy

Allow S3 to send to the queue, and only for your log bucket in your account.

```bash
cat > queue-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowLogBucketNotifications",
      "Effect": "Allow",
      "Principal": {"Service": "s3.amazonaws.com"},
      "Action": "sqs:SendMessage",
      "Resource": "${QUEUE_ARN}",
      "Condition": {
        "ArnEquals": {"aws:SourceArn": "arn:aws:s3:::${LOG_BUCKET}"},
        "StringEquals": {"aws:SourceAccount": "${ACCOUNT_ID}"}
      }
    },
    {
      "Sid": "DenyRequestsWithoutTls",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "sqs:*",
      "Resource": "${QUEUE_ARN}",
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }
  ]
}
EOF

jq -n --arg policy "$(cat queue-policy.json)" '{Policy: $policy}' > queue-policy-attributes.json

aws sqs set-queue-attributes --queue-url "$QUEUE_URL" \
  --attributes file://queue-policy-attributes.json
```

SQS takes the policy as a string inside a JSON document; the `jq` line does the
escaping. For several log buckets, make `aws:SourceArn` a list of bucket ARNs.

## Step 4: the service role

The role needs a trust policy that says who may use it. For an EC2 instance:

```bash
cat > trust-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Service": "ec2.amazonaws.com"},
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

aws iam create-role --role-name "${NAME}-service" \
  --assume-role-policy-document file://trust-policy.json
```

For an ECS task, use `ecs-tasks.amazonaws.com` as the service instead.

Now the permissions: read-only on the log bucket, read and write on the index bucket,
consume on the queue.

```bash
cat > service-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListLogBuckets",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::${LOG_BUCKET}"
    },
    {
      "Sid": "ReadLogObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${LOG_BUCKET}/*"
    },
    {
      "Sid": "ListIndexBucket",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::${INDEX_BUCKET}"
    },
    {
      "Sid": "ReadWriteIndexObjects",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts"
      ],
      "Resource": "arn:aws:s3:::${INDEX_BUCKET}/*"
    },
    {
      "Sid": "ConsumeLogEventsQueue",
      "Effect": "Allow",
      "Action": [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:ChangeMessageVisibility",
        "sqs:GetQueueAttributes"
      ],
      "Resource": "${QUEUE_ARN}"
    }
  ]
}
EOF

aws iam put-role-policy --role-name "${NAME}-service" \
  --policy-name "${NAME}-service" --policy-document file://service-policy.json
```

Note the two forms of each bucket ARN. `s3:ListBucket` applies to the bucket, so its
resource has no `/*`. The object actions apply to objects, so theirs does. Mixing them
up is the most common cause of an access denied error.

An EC2 instance uses a role through an instance profile:

```bash
aws iam create-instance-profile --instance-profile-name "${NAME}-service"
aws iam add-role-to-instance-profile --instance-profile-name "${NAME}-service" \
  --role-name "${NAME}-service"
```

## Step 5: the bucket notification

Tell the log bucket to send a message to the queue for each new object. Look at what
the bucket already has first, because the next command replaces all of it.

```bash
aws s3api get-bucket-notification-configuration --bucket "$LOG_BUCKET" \
  > existing-notification.json
cat existing-notification.json
```

An empty file means the bucket has no notifications. The filter below keeps whatever
is there and adds, or replaces, the entry for Trailgrep:

```bash
[ -s existing-notification.json ] || echo '{}' > existing-notification.json

jq --arg arn "$QUEUE_ARN" '
  .QueueConfigurations = ((.QueueConfigurations // [])
    | map(select(.Id != "trailgrep-object-created"))
    + [{
        Id: "trailgrep-object-created",
        QueueArn: $arn,
        Events: ["s3:ObjectCreated:*"],
        Filter: {Key: {FilterRules: [{Name: "prefix", Value: "AWSLogs/"}]}}
      }])
' existing-notification.json > notification.json

cat notification.json
```

Read `notification.json`. It must contain every entry of the existing configuration
plus one new queue entry. Then apply it:

```bash
aws s3api put-bucket-notification-configuration --bucket "$LOG_BUCKET" \
  --notification-configuration file://notification.json
```

The prefix `AWSLogs/` fits CloudTrail and most AWS log deliveries. Change it, or remove
the `Filter` line, for other layouts. S3 checks at this moment that it may send to the
queue, so step 3 must be complete. If the command is refused, see
[AWS troubleshooting](aws-troubleshooting.md).

## Step 6: encrypted log buckets (optional)

If the log bucket uses SSE-KMS with your own key, the role also needs `kms:Decrypt` on
that key. The condition limits the permission to decryption that S3 performs while it
serves an object.

```bash
LOG_KMS_KEY_ARN="arn:aws:kms:${AWS_REGION}:${ACCOUNT_ID}:key/1234abcd-12ab-34cd-56ef-1234567890ab"

cat > decrypt-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DecryptLogObjects",
      "Effect": "Allow",
      "Action": "kms:Decrypt",
      "Resource": "${LOG_KMS_KEY_ARN}",
      "Condition": {
        "StringEquals": {"kms:ViaService": "s3.${AWS_REGION}.amazonaws.com"}
      }
    }
  ]
}
EOF

aws iam put-role-policy --role-name "${NAME}-service" \
  --policy-name "${NAME}-decrypt-logs" --policy-document file://decrypt-policy.json
```

Use the key's ARN, not an alias. Find it with
`aws s3api get-bucket-encryption --bucket "$LOG_BUCKET"`. If the key's own policy does
not delegate to IAM, the key policy must name the role as well; see
[AWS troubleshooting](aws-troubleshooting.md).

## Step 7: a log bucket in another account (optional)

Do this part in CloudShell **in the account that owns the log bucket**. It creates a
role that the Trailgrep service role may assume, and only with the external id.

```bash
SERVICE_ACCOUNT_ID=111122223333
SERVICE_ROLE_ARN="arn:aws:iam::${SERVICE_ACCOUNT_ID}:role/trailgrep-service"
LOG_BUCKET=example-org-cloudtrail
EXTERNAL_ID="$(openssl rand -hex 16)"
echo "$EXTERNAL_ID"
```

Keep the external id that `echo` prints. You enter the same value in Trailgrep.

```bash
cat > log-access-trust.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::${SERVICE_ACCOUNT_ID}:root"},
      "Action": "sts:AssumeRole",
      "Condition": {
        "ArnEquals": {"aws:PrincipalArn": "${SERVICE_ROLE_ARN}"},
        "StringEquals": {"sts:ExternalId": "${EXTERNAL_ID}"}
      }
    }
  ]
}
EOF

cat > log-access-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListLogBuckets",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::${LOG_BUCKET}"
    },
    {
      "Sid": "ReadLogObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::${LOG_BUCKET}/*"
    }
  ]
}
EOF

aws iam create-role --role-name trailgrep-log-access \
  --assume-role-policy-document file://log-access-trust.json

aws iam put-role-policy --role-name trailgrep-log-access \
  --policy-name trailgrep-log-access-read --policy-document file://log-access-policy.json
```

The trust policy names the account and then narrows it to one role with a condition.
That is deliberate. A role named directly as the principal is stored by its internal
id, so the trust breaks without a message if the service role is ever deleted and
created again.

For notifications from this bucket, repeat steps 2, 3 and 5 in this account, and add
the four `sqs:` actions on that queue to `log-access-policy.json`.

Then go back to **the account where Trailgrep runs** and allow the service role to assume
the new role. Replace the account id with the log account's.

```bash
cat > assume-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeLogSourceRoles",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::444455556666:role/trailgrep-log-access"
    }
  ]
}
EOF

aws iam put-role-policy --role-name "${NAME}-service" \
  --policy-name "${NAME}-assume-log-roles" --policy-document file://assume-policy.json
```

## Check your work

The index bucket:

```bash
aws s3api get-public-access-block --bucket "$INDEX_BUCKET"
aws s3api get-bucket-encryption --bucket "$INDEX_BUCKET"
aws s3api get-bucket-versioning --bucket "$INDEX_BUCKET"
aws s3api get-bucket-lifecycle-configuration --bucket "$INDEX_BUCKET"
```

`get-bucket-versioning` prints nothing for a bucket that never had versioning.

The role. Ask IAM what the role may do with an object in the log bucket:

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "arn:aws:iam::${ACCOUNT_ID}:role/${NAME}-service" \
  --action-names s3:GetObject s3:PutObject s3:DeleteObject \
  --resource-arns "arn:aws:s3:::${LOG_BUCKET}/AWSLogs/example.json.gz" \
  --query 'EvaluationResults[].[EvalActionName,EvalDecision]' --output table
```

The expected answer is `allowed` for `s3:GetObject` and `implicitDeny` for the other
two. The simulation reads the role's own policies. It does not see a bucket policy or a
key policy that denies access.

The queue. S3 sends one test message when a notification is created, and CloudTrail
delivers a file about every five minutes. After that, the count is above zero until
something consumes the queue:

```bash
aws sqs get-queue-attributes --queue-url "$QUEUE_URL" \
  --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible
```

## What you have now

| Value | How to print it |
|---|---|
| Index root URI | `echo "s3://${INDEX_BUCKET}/indexes"` |
| Object store URL | `echo "s3://${INDEX_BUCKET}/collect"` |
| Service role ARN | `echo "arn:aws:iam::${ACCOUNT_ID}:role/${NAME}-service"` |
| Queue URL | `echo "$QUEUE_URL"` |

Run Trailgrep on a machine that has the role, with [Docker](docker.md) or with the systemd
units in `deploy/systemd`, and set the two S3 URLs there. Then
[connect your first source](first-source.md).

## Remove everything

Remove in the reverse order. Take the Trailgrep entry out of the bucket's notification
first, so that the bucket does not point at a queue that is gone.

```bash
aws s3api get-bucket-notification-configuration --bucket "$LOG_BUCKET" \
  | jq '.QueueConfigurations = ((.QueueConfigurations // [])
        | map(select(.Id != "trailgrep-object-created")))' > notification.json

aws s3api put-bucket-notification-configuration --bucket "$LOG_BUCKET" \
  --notification-configuration file://notification.json

aws iam remove-role-from-instance-profile --instance-profile-name "${NAME}-service" \
  --role-name "${NAME}-service"
aws iam delete-instance-profile --instance-profile-name "${NAME}-service"
aws iam delete-role-policy --role-name "${NAME}-service" --policy-name "${NAME}-service"
aws iam delete-role --role-name "${NAME}-service"

aws sqs delete-queue --queue-url "$QUEUE_URL"
aws sqs delete-queue --queue-url "$DLQ_URL"
```

If you added the policies of steps 6 and 7, delete them with `delete-role-policy`
before `delete-role`. The index bucket must be empty before it can be deleted. Deleting
its objects deletes your index:

```bash
aws s3 rm "s3://${INDEX_BUCKET}" --recursive
aws s3api delete-bucket --bucket "$INDEX_BUCKET"
```
