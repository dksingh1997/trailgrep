---
title: Connections and the guided setup
description: Create a connection in four steps, test it before you save it, and pause, change, rotate or delete it later.
order: 10
---

# Connections and the guided setup

A connection is one source of logs as you think of it: "CloudTrail from this bucket" or
"Okta from this tenant". Use a connection whenever you add a source. Trailgrep creates the
lower-level records behind it (a storage account, a collect rule, an index rule) and
removes them with it.

## The shortest example

One call creates a connection. This one reads CloudTrail files from a local folder that
stands in for a bucket:

```bash
curl -X POST http://127.0.0.1:8280/v1/connections \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source_type": "aws:cloudtrail", "method": "s3", "name": "Production CloudTrail",
       "storage_account": {"type": "local", "path": "/var/log/exports/bucket"},
       "prefix": "AWSLogs/"}'
```

The answer, shortened, from a run against the server code with one file in the folder:

```json
{
  "id": "con_01makg6a0wxea9tsedw5wqqymq",
  "name": "Production CloudTrail",
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "status": "waiting",
  "reason": "Starting. Within a minute Trailgrep reads the newest file under the bucket, when one was written in the last 24 hours. Older files are read by a backfill.",
  "index": "aws-cloudtrail",
  "storage_account_id": "sa_01makg6a0wrwvs3z1xj86y7hwq",
  "index_rule_id": "ir_01makg6a0wsm5az15g128f32qa",
  "first_event": {
    "seconds": 60,
    "text": "Under a minute when the prefix already holds a file written in the last 24 hours: Trailgrep reads the newest file first. Otherwise the first event arrives with the next file; CloudTrail writes a file about every 5 minutes. Older files are read only by a backfill. GET /v1/connections/con_01makg6a0wxea9tsedw5wqqymq/health shows it arrive.",
    "read_older_files": {
      "method": "POST",
      "path": "/v1/backfills",
      "body": {"connection_id": "con_01makg6a0wxea9tsedw5wqqymq", "last": "24h"},
      "note": "Reads the files of the last 24 hours. Use `since` and `until` for an exact range; POST /v1/backfills/estimate with the same body says how much that is before anything is read."
    }
  }
}
```

The connection made a storage account and an index rule, and chose the index
`aws-cloudtrail`. `first_event` says when to expect the first event and gives the
request that reads older files. One scheduler run later the same connection read the
file that was there and answered `"status": "healthy"` with `"events_24h": 1`.

The rest of this page takes the same draft through the four steps of the guided setup,
which let you test and preview before anything is saved.

## The four steps

The web app and the API follow the same four steps, and every step accepts the same
JSON body, called a draft. Nothing is saved until the last step.

| Step | Call | What you get back |
|---|---|---|
| 1. Choose | `GET /v1/sources`, `GET /v1/sources/{id}` | The catalog: every source type, what to prepare, the fields with an example each, the permissions to grant and a request to start from |
| 2. Authorize | `POST /v1/connections/test` | One check per step, each `pass`, `fail` or `skipped`, with the cause, what happened and the fix |
| 3. Preview | `POST /v1/connections/discover`, `POST /v1/connections/preview`, `POST /v1/connections/estimate` | What the bucket holds, how sample events parse, and how much a backfill would read |
| 4. Go live | `POST /v1/connections` | The saved connection, its checks and `first_event` |

The examples on this page ran against the server code with a local folder as the bucket
and an in-memory search engine. No AWS account and no vendor API was contacted.

## Step 1: choose a source type

The catalog has 81 source types in seven categories (cloud, identity, code, endpoint,
network, SaaS, custom). `?category=` and `?q=` narrow the list, and
`GET /v1/sources/{id}` returns one entry. Each entry lists its `methods`: `s3` (files in
object storage or a folder), `pull` (Trailgrep polls an API), `push` (a sender posts to
Trailgrep) and `stream`.

A source type that is pulled from an API lists `s3` as well when its records can be read
from files: 29 of them do. Such a connection reads files that a collector of yours
writes, with the vendor's records unchanged, one JSON object per line. See
[Open-source collectors](open-source-collectors.md).

Every method of every entry carries the same parts:

| Part | Holds |
|---|---|
| `about` (on the entry) | What the source is, in one or two sentences |
| `prepare` | What to do on the vendor's side, in order |
| `permissions` | The least access the credential needs |
| `fields` | Each value to enter, with `label`, `hint`, `example`, `where` (where to find it), `required`, `secret` and `default` |
| `first_event` | `seconds` and `text`: how long until the first event is searchable |
| `flow` | The requests of the setup, in order |
| `request` | A body to start from. Values in angle brackets are placeholders |

The entry for Okta, shortened:

```json
{
  "id": "okta:system",
  "name": "Okta System Log",
  "vendor": "Okta",
  "category": "identity",
  "about": "The Okta System Log: sign-ins, MFA events, application access, and changes to users, groups, policies and API tokens.",
  "methods": [
    {
      "method": "pull",
      "setup_minutes": 5,
      "prepare": [
        "Sign in to the Okta admin console as a super admin or a read-only admin. The System Log can be read with the read-only admin role, so prefer a dedicated service user that holds only that role.",
        "Go to **Security > API > Tokens** and create a token. Copy it once; Okta does not show it again. The token inherits the permissions of the user who created it."
      ],
      "permissions": [
        "An API token created by a user with the Read-only Administrator role. The token can read the System Log and change nothing."
      ],
      "fields": [
        {"name": "domain", "label": "Okta domain", "example": "example.okta.com", "required": true, "secret": false,
         "where": "The address of your Okta organisation, without https:// and without -admin: the admin console at example-admin.okta.com belongs to example.okta.com."},
        {"name": "api_token", "label": "API token", "required": true, "secret": true,
         "where": "Okta admin console: Security > API > Tokens > Create token."},
        {"name": "lookback_hours", "label": "First poll looks back (hours)", "example": "24", "required": false, "default": 24}
      ],
      "first_event": {
        "seconds": 60,
        "text": "Under a minute. The first poll runs within 10 seconds of saving and reads the last 24 hours (`lookback_hours`), so events appear even when the account is quiet right now."
      },
      "flow": [
        "POST /v1/connections/test with the request below: the fields are checked and one page is read from the vendor",
        "POST /v1/connections with the same body: the first poll runs within 10 seconds"
      ],
      "request": {
        "source_type": "okta:system",
        "method": "pull",
        "name": "Okta System Log",
        "config": {"domain": "<Okta domain>", "api_token": "<API token>"}
      }
    }
  ],
  "default_index": "okta-system",
  "beta": true,
  "rules": 60
}
```

A mistyped id is answered with the nearest ones:

```json
{
  "error": {
    "code": "not_found",
    "message": "There is no source type with the id aws:cloudtrial. Did you mean aws:cloudtrail, aws:cloudwatch or aws:cloudfront? GET /v1/sources lists them, and ?q= searches by name, id or vendor.",
    "suggestions": ["aws:cloudtrail", "aws:cloudwatch", "aws:cloudfront"]
  }
}
```

The page for each source type under [Source types](sources/index.md) has the same
setup steps in prose.

## Step 2: authorize and test

Send the draft to `POST /v1/connections/test`. For object storage the checks are: assume
the role (or open the folder), list the prefix, read one object, read the notification
queue.

```json
{
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "name": "Production CloudTrail",
  "storage_account": {"type": "local", "path": "/var/log/exports/bucket"},
  "prefix": "AWSLogs/"
}
```

```json
{
  "ok": true,
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "checks": [
    {"id": "assume_role", "name": "Open the folder", "status": "pass", "cause": null,
     "detail": "The folder /var/log/exports/bucket exists.", "fix": null},
    {"id": "list_prefix", "name": "List the prefix", "status": "pass", "cause": null,
     "detail": "Found 1 object under /var/log/exports/bucket/AWSLogs/.", "fix": null},
    {"id": "read_object", "name": "Read one object", "status": "pass", "cause": null,
     "detail": "Read the start of AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/111122223333_CloudTrail_us-east-1_20261220T1155Z_abc.json.gz.", "fix": null},
    {"id": "read_queue", "name": "Read the notification queue", "status": "skipped", "cause": null,
     "detail": "No notification queue was given. Trailgrep will list the prefix once a minute.", "fix": null}
  ]
}
```

A failing check always has a `fix` and a `cause`. The cause is one word, so that a page
or a script can react without reading the sentence:

| `cause` | Meaning |
|---|---|
| `bad_credentials` | The key, token, role ARN or external ID is wrong, expired or revoked |
| `no_permission` | The credential is real but may not read this |
| `wrong_region` | The bucket, stream or queue is in another region than entered. The detail names the right one when AWS says it |
| `clock_skew` | The clock of the Trailgrep server is too far from the vendor's |
| `not_found` | No bucket, queue, stream, tenant or address by that name |
| `unreachable` | No answer: DNS, firewall, proxy or TLS |
| `address_not_allowed` | The address is plain http, or points at a private, local or cloud metadata address. Trailgrep did not connect. See [API pull collectors](api-pull.md) |
| `rate_limited` | The vendor asked Trailgrep to slow down |
| `vendor_down` | The vendor's API is failing |
| `missing_field`, `bad_field` | A required field is empty, or holds a value that cannot be used. `fields` lists them |
| `server_credentials` | The Trailgrep server has no AWS identity of its own |
| `encrypted`, `archived` | The objects need a KMS key, or are in cold storage |
| `other` | Anything else. The detail carries the vendor's own words, with secrets removed |

A check can also pass and still have something to say:

| `cause` on a passing check | Meaning |
|---|---|
| `empty_prefix` | Nothing is stored under the prefix |
| `no_matching_files` | Files are there, but none is named like this source's files |
| `no_new_files` | The newest file is more than a day old, so nothing may be arriving |
| `external_id_not_required` | The role can be assumed without the external ID. Add the condition to its trust policy |
| `grows_in_place` | The newest blob is one Azure adds to for an hour. The connection reads it once, ten minutes after that hour |

The full list of messages and fixes is in [Troubleshooting](troubleshooting.md).

What the other methods check:

| Method | Checks |
|---|---|
| `pull` | The required fields are filled in, then one real read call to the vendor: one page, no retries |
| `stream` | Lists the shards of the stream or the partitions of each topic |
| `push` | Nothing to check before it exists. The connection waits for the first event |

### An S3 bucket in another AWS account

`POST /v1/storage-accounts/link` with the bucket returns an external ID and three ways
to create the read-only role from the same values: a CloudFormation quick-create link
with every parameter filled in, a Terraform snippet and AWS CLI commands. Its `missing`
list names any server setting the link needs that is not set, and `test` is the request
to send when the stack is complete:

```json
{
  "method": "POST",
  "path": "/v1/storage-accounts/test",
  "body": {
    "storage_account": {
      "bucket": "example-org-cloudtrail",
      "role_arn": "<RoleArn output of the stack>",
      "external_id": "2826ef0ac6f6af324e7882f1eff6dd99",
      "region": "us-east-1",
      "queue_url": "<QueueUrl output of the stack>"
    },
    "prefix": "AWSLogs/"
  },
  "fill_in": ["storage_account.role_arn", "storage_account.queue_url"]
}
```

`POST /v1/storage-accounts/test` assumes the role with the external ID, checks that AWS
refuses the role without it, lists the prefix, reads one object and reads the queue.
Nothing is saved. [AWS setup](../getting-started/aws-setup.md) explains the role and
the queue.

### A Google Cloud Storage bucket or an Azure container

The method stays `s3` (files in a bucket). The storage account names its `type`:

```json
{
  "source_type": "gcp:audit",
  "method": "s3",
  "name": "Google Cloud audit logs",
  "storage_account": {
    "type": "gcs",
    "bucket": "example-org-audit-logs",
    "access_key_id": "GOOG1EXAMPLEACCESSID",
    "secret_access_key": "example-hmac-secret"
  },
  "prefix": "cloudaudit.googleapis.com/"
}
```

| `type` | Fields | Credential |
|---|---|---|
| `gcs` | `bucket`, `access_key_id`, `secret_access_key` | An HMAC key of a service account that may read the bucket. A service-account JSON key file is not built |
| `azure` | `account`, `container`, and `sas_token` or `account_key` | A SAS token for the container with Read and List, or the storage account key. Microsoft Entra ID sign-in is not built |

`POST /v1/storage-accounts/link` with `"type": "gcs"` and the bucket, or
`"type": "azure"`, the storage account and the container, returns the `gcloud` or `az`
commands that create a read-only credential, the same as Terraform, and the `test`
request to send afterwards. In the catalog, the `s3` method of every source lists the
three kinds under `storage_types`, each with what to prepare and a request to start
from, and names the usual one in `default_storage_type`.

The checks are the same four. The first looks at the HMAC key or the SAS token instead
of assuming a role, and the queue check is skipped: Trailgrep does not read Pub/Sub or
Event Grid notifications and lists the prefix once a minute.
[Google Cloud Storage](storage/google-cloud-storage.md) and
[Azure Blob Storage](storage/azure-blob-storage.md) have the commands, the answers and
what each failed check means.

## Step 3: discover and preview

`POST /v1/connections/discover` walks the bucket one level at a time with a fixed budget
of list calls. It recognizes source types by the key pattern of the objects it samples
and proposes a prefix:

```json
{
  "prefix": "AWSLogs/",
  "suggestions": [
    {
      "source_type": "aws:cloudtrail",
      "name": "AWS CloudTrail",
      "prefix": "AWSLogs/111122223333/CloudTrail/",
      "matched": 1,
      "confidence": "pattern"
    }
  ],
  "scanned": {"list_calls": 7, "objects": 1, "truncated": false}
}
```

`scanned.truncated` is `true` when discovery did not see everything: the budget of list
calls ran out, the folders go deeper than eight levels, or one level holds more than one
read of it returns. Amazon S3 returns 1,000 entries of a level. A store that cannot list
one level at a time, such as Azure Blob Storage, is read for its first 2,000 keys, so a
folder that sorts after them is not in the answer. When `truncated` is `true`, a prefix
that is missing from the answer may still exist: enter it yourself.

`POST /v1/connections/preview` parses the newest files, or the first events of a pull
source, with the same code that ingest uses. For a push or stream source, put one event
in `samples` to see how it parses. For each sample event it returns the raw record, the
parsed fields, the normalized fields, the chosen time and any warnings:

```json
{
  "raw": "{\"eventVersion\":\"1.08\",\"eventTime\":\"2026-12-20T11:50:01Z\",\"eventName\":\"CreateAccessKey\", ...}",
  "parsed": {"eventTime": "2026-12-20T11:50:01Z", "eventName": "CreateAccessKey"},
  "normalised": {
    "event": {"action": "CreateAccessKey", "outcome": "success", "provider": "iam.amazonaws.com"},
    "user": {"name": "alice", "id": "arn:aws:iam::111122223333:user/alice"},
    "source": {"ip": "198.51.100.7"}
  },
  "timestamp": {
    "value": "2026-12-20T11:50:01.000Z",
    "source": "field",
    "field": "eventTime",
    "explanation": "Read from the field `eventTime`."
  },
  "dropped": false,
  "warnings": []
}
```

Change `format`, `compression`, `key_regex` or `transforms` in the draft and call
preview again to see the effect before anything is saved.

When the preview reads files, it finds the newest ones by walking the prefix, newest
folder first, with at most 30 list calls, and the answer has `scanned` with `list_calls`
and `truncated`. `truncated` is `true` when the walk did not see everything on its way:
a folder holds more than one read of it returns (the same limits as in discovery), the
list calls ran out, or the folders go deeper than 16 levels. The files shown are then
the newest of what was seen, and a warning says that newer ones may exist. When no file
is shown, the warning says that files that match may still exist where Trailgrep did
not look: use a longer prefix, such as one year or one month, or paste events into
`samples`. A preview of `samples`, or of events read from a vendor, looks for no files
and has no `scanned`.

`POST /v1/connections/estimate` with the same draft says how many objects a backfill
would read, how much that is, how long it takes and what it costs at list price. See
[Backfill](backfill.md).

## Step 4: go live

`POST /v1/connections` runs the checks once more and saves the connection. A failed
check answers 422 with the code `checks_failed` and the checks; send `"skip_checks": true`
to save the connection as it is.

What a new `s3` connection reads:

| Draft | Reads |
|---|---|
| Nothing extra | The newest file already under the prefix, when it was written in the last 24 hours, and then every file that arrives. This is what shows the first events within a minute |
| `"start": "now"` | Only files that arrive from now on |
| `"backfill": {"last": "7d"}` | The files of the last 7 days, as a [backfill](backfill.md), and then every file that arrives |
| `"backfill": {"since": "2026-12-01T00:00:00Z", "until": "2026-12-20T00:00:00Z"}` | The files changed in that range, and then every file that arrives |

## When a request is refused

An error names the field and says what to send.

The example request sent unchanged:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "`config.domain` still holds the placeholder <Okta domain> from the example. Replace it with your own value: Okta domain, for example example.okta.com. Where to find it: The address of your Okta organisation, without https:// and without -admin: the admin console at example-admin.okta.com belongs to example.okta.com.",
    "field": "config.domain",
    "reason": "placeholder"
  }
}
```

A method the source type does not have. `allowed` lists the ones it has and `use` is a
body to start from:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Okta System Log cannot be connected by `push`. Okta System Log cannot post its events to an endpoint. Use pull (Trailgrep calls the vendor's API) or s3 (files in a bucket or folder) instead: send \"method\": \"pull\" (or \"s3\"). `use` in this answer is a body to start from, and GET /v1/sources?q=okta:system lists the fields of each way.",
    "field": "method",
    "allowed": ["pull", "s3"],
    "use": {
      "source_type": "okta:system",
      "method": "pull",
      "name": "Okta System Log",
      "config": {"domain": "<Okta domain>", "api_token": "<API token>"}
    }
  }
}
```

A delete without the confirmation. `expected` is the body to send:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Nothing was deleted. Deleting a connection needs its name as a confirmation: send DELETE /v1/connections/con_01makg6a0wxea9tsedw5wqqymq with the JSON body {\"name\": \"Production CloudTrail\"}. This guards against deleting the wrong one.",
    "field": "name",
    "reason": "confirmation_required",
    "expected": {"name": "Production CloudTrail"}
  }
}
```

## The draft, field by field

| Field | Applies to | Meaning |
|---|---|---|
| `source_type` | all | An id from the catalog, such as `aws:cloudtrail`. Required |
| `method` | all | `s3`, `pull`, `push` or `stream`. Must be one the source type supports |
| `name` | all | The name shown in lists. Unique |
| `index` | all | The index events go to. Defaults to one per source type (`aws-cloudtrail`). Lowercase letters, digits and hyphens, at most 63 characters |
| `profile` | all | The [index profile](index-profiles.md) when the connection creates the index: `full`, `lean`, `compact` or `slim`. Without it a new index is `lean` |
| `retention_days` | all | Retention used when the connection creates the index. Leave it out to keep the index's own retention |
| `expected_cadence` | all | A duration such as `15m`. Overrides the learned cadence for [quiet-source detection](source-health.md) |
| `credential_expires_at` | all | A time such as `2027-06-30T00:00:00Z`. The connection warns 14 days before |
| `storage_account_id` or `storage_account` | `s3` | An existing account, or a new one. Amazon S3: `bucket`, `region`, `role_arn`, `external_id`, `queue_url`. Google Cloud Storage: `{"type": "gcs", ...}` with `bucket`, `access_key_id`, `secret_access_key`. Azure Blob Storage: `{"type": "azure", ...}` with `account`, `container` and `sas_token` or `account_key`. A folder: `{"type": "local", "path": "/absolute/folder"}` |
| `prefix`, `format`, `compression`, `key_regex`, `transforms` | `s3`, and `transforms` for all | The [index rule](index-rules.md). An empty `prefix` reads the whole bucket or folder |
| `config` | `pull`, `stream` | The collector's fields from the catalog, or the stream settings |
| `interval` | `pull`, `push`, `stream`, `s3` | How often the connection runs. Defaults: `1m` for `s3` and `pull`, `10s` for `push` and `stream`. The minimum is 10 seconds |
| `start` | `s3` | `"now"`: skip the file that is already there and read only new ones |
| `backfill` | `s3` | `true`, `{"last": "7d"}` or `{"since": ..., "until": ...}`, to start a [backfill](backfill.md) at once |
| `keep_rejects` | all, on create and change | `false`: never keep the text of a record the connection could not use. See [Rejected records](rejected-records.md) |
| `state` | all, on create | `"paused"`: create the connection paused. It collects nothing, not even once, until `POST /v1/connections/{id}/resume`. Without it, or with `"active"`, the connection starts at once |
| `connection_id` | test, discover, preview, estimate | Start from a saved connection, secrets included, so an edit page can test without asking for the secret again |

Secrets are stored encrypted and never returned. A read shows which secret fields are
kept, not their values. The one exception is the token of a new push connection, which
the answer to the create request shows once. See [Secrets](../admin/secrets.md).

## After go-live

| Action | Call | Notes |
|---|---|---|
| Read | `GET /v1/connections/{id}` | The connection with its health |
| Health | `GET /v1/connections/{id}/health` | Status, reason, last event, delay and counts |
| Rejected records | `GET /v1/connections/{id}/rejects` | The last records it could not use, with the reason and the start of each one; see [Rejected records](rejected-records.md). `DELETE` on the same path clears them |
| Change | `PUT /v1/connections/{id}` | Send only the fields that change |
| Pause, resume | `POST /v1/connections/{id}/pause`, `POST /v1/connections/{id}/resume` | A paused push receiver answers 503 |
| Rotate credentials | `POST /v1/connections/{id}/rotate` | New pull, stream and S3 credentials are checked before they replace the old ones; a failing check changes nothing |
| Delete | `DELETE /v1/connections/{id}` | The body must carry the name: `{"name": "App audit events"}` |

Rotating a push connection makes a new token. Both tokens work until the first event
arrives with the new one and is stored; a request with the new token that stores
nothing does not end the old one. Send `{"revoke_old": true}` to drop the old token at
once.

A connection never runs twice at the same time. That also holds when you change, pause,
resume or rotate it while a run is under way: the run finishes with the settings it
started with, the connection is skipped until then, and the next run uses the new ones.
So a change in the middle of a poll does not store the events of that poll twice.

The runs go on a few threads beside the server's own. When the system has no thread to
give (the log says "can't start new thread"), the connections are not stopped: the runs
wait for the threads that are there, and when there is none yet they are made at the
next tick, ten seconds later. A backfill that could not get its thread stays pending
and starts at the next tick. The health checks of the connections go on meanwhile.

Deleting a connection keeps the events:

```json
{
  "deleted": true,
  "name": "App audit events",
  "kept": {"index": "app-audit"},
  "note": "The events already indexed stay in the index app-audit. Delete them with DELETE /v1/indexes/app-audit if they should go too."
}
```

What Trailgrep kept for the runs of the connection goes with it: where it was, its
hourly counts, its rejected records and the list of buffer files that still waited to be
indexed. A run or a backfill that is under way at that moment still writes these as it
ends, so they are removed a second time when it has ended. When another Trailgrep
process was running the connection, that process removes them at its next tick, ten
seconds later. A backfill that is deleted with its connection, or with its index rule,
stops after the objects its workers are reading, and the server log says that it was
deleted while it ran.

Every list (`GET /v1/sources`, `GET /v1/connections`, `GET /v1/backfills`) answers
`{"items": [...], "next": ..., "total": ...}`.

## Permissions

Reading needs `connections:read`. Everything else, the draft checks included, needs
`connections:write`, because the checks make outbound calls with credentials. See
[Roles and permissions](../admin/roles-and-permissions.md) and the
[connections API reference](../api/reference/connections.md).

## Limits

- A new `s3` connection reads one file that was already there: the newest, when it is
  less than 24 hours old. Everything older needs a [backfill](backfill.md).
- Detection rules are not evaluated on backfilled events. The backfill record says so
  and names the follow-up request.
- Discovery samples the bucket. A layout it does not sample is not suggested; enter the
  prefix by hand.
- The test for a pull source makes one read call. It proves the credential works, not
  that every page of a long history can be read.
- Role-based access to S3, the quick-create link and the vendor APIs were tested
  against fake transports, not live accounts.
- Google Cloud Storage and Azure Blob Storage accounts were tested against a fake of
  each service: not run against a real GCS or Azure account. Only an HMAC key (Google)
  and a SAS token or account key (Azure) can sign in.
- Pub/Sub and Event Grid notifications are not read. A Google Cloud Storage bucket and
  an Azure container are listed once a minute.
