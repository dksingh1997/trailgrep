---
title: Ingestion troubleshooting
description: Find the cause of an ingestion problem from the message Trailgrep shows, and apply the fix.
order: 110
---

# Ingestion troubleshooting

Every ingestion failure in Trailgrep comes with a sentence that says what happened and a
second one that says what to do. This page collects them, so that you can search for the
message you see.

## The shortest example

Start with the check that answers most questions:

```bash
curl -X POST http://127.0.0.1:8280/v1/connections/test \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"connection_id": "con_01ma9n5cg0rbn3crpam35ny47m"}'
```

It runs the same checks as the guided setup, with the saved credentials, and returns
one `pass`, `fail` or `skipped` for each step. A failed step carries `detail`, `fix` and
a one-word `cause` (`bad_credentials`, `no_permission`, `wrong_region`, `clock_skew`,
`not_found`, `unreachable`, `rate_limited`, `vendor_down` and others); the list is in
[Connections](connections.md), under step 2.
The request line was built from the route table and not sent to a running server.

## Where to look

| Symptom | Look at |
|---|---|
| A new connection shows `waiting` | The section "No events arrive" below |
| A connection shows `failing` or `delayed` | `GET /v1/connections/{id}/health`: `reason` holds the message and the fix. Then the tables below |
| Events arrive but fields are missing or wrong | The section "Events look wrong" below |
| Events arrive at the wrong time | [Timestamps](timestamps.md) |
| The same event appears twice | [Replay and exactly-once](replay.md) |
| A push sender gets an error status | [HTTP push](http-push.md) |
| A request to the API is refused | The section "Errors when saving" below |

## No events arrive

| Status and reason | Cause | Fix |
|---|---|---|
| `waiting`: "Starting. Within a minute Trailgrep reads the newest file under the bucket, when one was written in the last 24 hours. Older files are read by a backfill." | The connection was just created and has not run yet | Wait one minute |
| `waiting`: "Waiting for the first new file under the bucket. Files that were already there are read by a backfill." | No file under the prefix was written in the last 24 hours, or the connection was created with `"start": "now"`. It now reads only objects that arrive | Wait for the vendor's next delivery, or start a [backfill](backfill.md) |
| `waiting`: "Waiting for the first new file under the bucket that is named like the files of this source type. New files arrive there and are skipped because of their names; the newest was ..." | Files are written under the prefix, but their keys do not match the source type's key pattern, or the `key_regex` of the connection. The reason names the newest such file | Set `key_regex` to the pattern of your file names with `PUT /v1/connections/{id}`, or correct the prefix. A connection that shares a prefix with other source types shows this until its own first file arrives |
| `waiting`: "Waiting for the first event. Send one with the sender settings shown for this connection." | Nothing was posted to the push receiver | Send a test event; see [HTTP push](http-push.md) |
| `waiting`: "Waiting for the first event from the vendor's API." | The first poll has not returned events | Wait one interval. If it stays, run the test above |
| `paused`: "Paused. Nothing is collected until you resume it." | Someone paused the connection | `POST /v1/connections/{id}/resume` |
| `quiet` | Events used to arrive and stopped | Check the sender. See [Source health](source-health.md) |
| Files are in the bucket but nothing is read | The object keys do not start with the rule's `prefix`, or do not match `key_regex` | Preview the rule; correct the prefix or the key pattern in the [index rule](index-rules.md) |
| The search returns nothing but health says `healthy` | The query's time range or index does not cover the events | Search `_index=<the connection's index>` over a wider range; check `_time` against `_ingest_time` |

## Object storage (S3)

These are the messages of the four checks and of live ingest.

### Assume the role

| Message | Fix |
|---|---|
| "The Trailgrep server has no AWS credentials of its own, so it cannot ask for the role." | Run the Trailgrep server with an instance, task or service-account role, or give it an access key in its environment, then check again |
| "AWS refused to let Trailgrep assume `<role>` with the external id." | In the account that owns the bucket, open the role's trust policy. It must name the Trailgrep service role, and `sts:ExternalId` must be exactly the external id of the storage account. The role ARN must be the `RoleArn` output of the stack. The Trailgrep service role must be allowed to call `sts:AssumeRole` on this role |
| "AWS rejected the Trailgrep server's own credentials: ..." | Renew the credentials the Trailgrep server runs with |
| "Trailgrep could not reach AWS STS: ..." | Allow outbound HTTPS from the Trailgrep server to the STS endpoint |
| "AWS STS answered: ..." | Check the role ARN and the external id against the stack's outputs |
| "AWS STS refused the request because of its time: the clock of the Trailgrep server is too far from the real time. The credentials may be fine." (`clock_skew`) | Correct the clock of the Trailgrep server, for example by turning on time synchronisation, then check again |
| "AWS STS is not enabled in the region `<region>` for the account that owns the role." (`wrong_region`) | Enter the region the bucket is in. For a region that is off by default, enable it for the account |
| Passes, with "Trailgrep assumed `<role>` with the external id, but AWS also allows it without one: the role's trust policy does not require the external ID." (`external_id_not_required`) | Add the `sts:ExternalId` condition to the role's trust policy. The stack and the Terraform module of `POST /v1/storage-accounts/link` do this |

### List the prefix and read one object

| Message | Fix |
|---|---|
| "There is no bucket named `<bucket>`." | Check the spelling. It must be the exact name shown in the S3 console |
| "The bucket `<bucket>` is not in `<region>`: AWS says it is in `<region>`." (`wrong_region`) | Set the region to the one the message names and check again |
| Passes, with "Trailgrep can list `<bucket and prefix>`, and nothing is stored there yet." (`empty_prefix`) | If logs should already be there, the prefix is wrong. The fix lists the prefixes of the bucket that do hold objects; a prefix is case-sensitive and has no leading slash |
| Passes, with "None of them is named like the files of `<source type>` (the first is `<key>`)." (`no_matching_files`) | Check the prefix with Discover, or set `key_regex` when your files are named differently |
| Passes, with "The newest is `<age>` old." (`no_new_files`) | Check that the vendor still writes to this bucket and prefix. To read what is there, create the connection with a backfill |
| "The role may not list `<bucket and prefix>`." | Allow `s3:ListBucket` on the bucket for the role. If the role was created for a prefix (`LogBucketPrefix`), the prefix of the connection must start with it |
| "The role can list `<bucket and prefix>` but may not read the objects." | Allow `s3:GetObject` on the objects under the prefix. If the bucket uses a KMS key, add the key too |
| "The role can list the bucket, but the objects are encrypted with a KMS key it may not use." | Add the key's ARN to the `KmsKeyArns` parameter (`kms_key_arns` in Terraform) and update the stack |
| "AWS rejected the credentials: ..." | Check the access key, or check the role again; its session may have been revoked |
| "The newest object is archived (Glacier) and cannot be read directly." | Point the connection at a prefix whose objects are in a standard storage class, or restore the objects first |
| "The object was removed while it was being read." | Check again. If it keeps happening, another process deletes objects under this prefix |
| "Trailgrep could not reach the store: ..." | Allow outbound HTTPS from the Trailgrep server to S3 in the bucket's region, and check the endpoint if you set one |
| "The Trailgrep server may not read `<folder>`." | A local folder: give the user the server runs as read access to it |
| "The store answered: ..." | Check the bucket name, the region and the prefix |

### Read the notification queue

| Message | Fix |
|---|---|
| "No notification queue was given. Trailgrep will list the prefix once a minute." | Not an error. Add a queue to find new objects without listing |
| "The role may not read the queue." | Allow `sqs:ReceiveMessage`, `sqs:DeleteMessage` and `sqs:ChangeMessageVisibility` on the queue. Creating the stack with `CreateQueue=true` does this |
| "There is no queue at that URL." | Copy the `QueueUrl` output of the stack exactly |
| "The queue URL is not a URL: ..." | Use the `QueueUrl` output of the stack |
| "Trailgrep could not reach SQS: ..." | Allow outbound HTTPS from the Trailgrep server to SQS in the queue's region |
| "SQS answered: ..." | Check the queue URL against the stack's output |

[AWS troubleshooting](../getting-started/aws-troubleshooting.md) goes deeper into the
AWS side: stack outputs, bucket notifications and KMS.

## Object storage (Google Cloud Storage and Azure Blob Storage)

A storage account of the type `gcs` or `azure` has the same four checks. The first one
looks at the HMAC key or the SAS token, and the queue check is always skipped: Trailgrep
does not read Pub/Sub or Event Grid notifications.

| Message | Fix |
|---|---|
| "Google rejected the HMAC key: ..." (`bad_credentials`) | Check `access_key_id` and `secret_access_key` for a missing character. `gcloud storage hmac list` shows whether the key is still active; a deleted key cannot be restored |
| "The service account of the HMAC key may not list ..." or "... may not read the objects." (`no_permission`) | Grant the service account the role Storage Object Viewer (`roles/storage.objectViewer`) on the bucket. The fix carries the command |
| "There is no Cloud Storage bucket named ..." (`not_found`) | Check the spelling. The name is the part after `gs://` |
| "`service_account_json` cannot be used. ..." | A service-account JSON key file is not built. Create an HMAC key for the service account: `gcloud storage hmac create` |
| "The SAS token expired on ..." (`bad_credentials`) | Create a new SAS token with a later expiry and rotate the connection's credential |
| "Azure rejected the SAS token: ..." (`bad_credentials`) | Paste the whole token, up to and including the `sig=` value. A token stops working when the account key that signed it is rotated or its stored access policy is deleted |
| "Azure rejected the storage account key: ..." (`bad_credentials`) | Copy the key again and check that it belongs to this storage account |
| "The SAS token does not allow Trailgrep to list the container ..." or "... opens one blob, not the container ..." (`no_permission`) | Create a SAS token for the container with Read and List: `--permissions rl` |
| "... its firewall does not allow the Trailgrep server." (`no_permission`) | In the storage account, allow the public address of the Trailgrep server under Networking |
| "... does not allow signing in with an account key ..." (`no_permission`) | Allow shared key access on the storage account. Microsoft Entra ID sign-in is not built |
| "The storage account ... has no container named ..." (`not_found`) | Check the spelling of the container |
| "Trailgrep could not reach ...: ..." (`unreachable`) | For Azure, check the storage account name first: a name that does not exist has no address. Then allow outbound HTTPS to `storage.googleapis.com` or to the storage account's Blob address |
| "Google refused the request because of its time: ..." or "Azure refused ..." (`clock_skew`) | Correct the clock of the Trailgrep server. Requests signed with an HMAC key or an account key carry the time, and both services refuse one that is more than 15 minutes off. A SAS token is not affected |
| Passes, with "Azure adds to this blob until its hour is over." (`grows_in_place`) | Not an error. The connection reads each hourly blob once, ten minutes after its hour, so its events arrive 10 to 70 minutes late |

[Google Cloud Storage](storage/google-cloud-storage.md) and
[Azure Blob Storage](storage/azure-blob-storage.md) have the commands that create each
credential.

## Pull collectors

| Message | Fix |
|---|---|
| "The vendor rejected the credentials (HTTP 401): they are wrong, expired or revoked." | Create a new credential and paste it again. Check for a missing first or last character. Then rotate the connection's credentials |
| "The vendor recognised the credentials but refused the request (HTTP 403): they lack the permission to read these logs." | Grant the permissions listed for the source type in the catalog, then test again |
| "The vendor accepted the request but is rate limiting this credential right now (HTTP 429)." | Wait the time shown and test again. If another tool shares this credential, give Trailgrep its own |
| "Trailgrep could not reach the vendor: ..." | Check the domain or URL for a typo, and that the Trailgrep server may make outbound HTTPS requests to it |
| "The vendor has nothing at that address (HTTP 404)." | Check the domain, organization, tenant or region field |
| "The vendor's API is failing right now (HTTP 5xx)." | This is on the vendor's side. Test again in a few minutes |
| "The vendor refused the request: ..." | Check each field against the vendor's console |
| "A setting is not usable: ..." | Correct the field named in the message |
| "The vendor's answer could not be used: ..." | Check each field against the vendor's console. If the fields are right, the vendor's API may have changed; the collectors are beta |

## Streams

| Message | Fix |
|---|---|
| "There is no stream named `<stream>` in `<region>`." | Check the stream name and the region in the Kinesis console |
| "The role may not read the stream." | Allow `kinesis:ListShards`, `kinesis:GetShardIterator` and `kinesis:GetRecords` on the stream |
| "No broker could be reached: ..." | Check the bootstrap servers (`host:port`), that the Trailgrep server may connect to them, and that TLS and the sign-in method match the listener on that port |
| "The cluster refused: ..." or "topic `<name>` has no readable partition" | Check the topic names, and that the user may describe and read them |
| "A stream setting is missing or not usable: ..." | For Kinesis give `stream` and `region`; for Kafka give `bootstrap` and `topics` |

See [Streams](streams/index.md) for the settings.

## The search engine

| Message | Cause | Fix |
|---|---|---|
| "The search engine did not accept the events: ..." | The engine is down, unreachable or refused a request | Check `GET /v1/health/engine`. Nothing is lost: ingest continues from where it stopped once the engine answers |
| A backfill is `failed` with the same message | The same | Fix the engine, then start the backfill again. Files that are done are skipped |
| `rejected` is above zero in the file state | The engine refused single events, for example a value that does not fit the field's type | Look at the engine's log for the reason. Shape the field with a [transform step](../transform/steps.md) |

## Events look wrong

| What you see | Cause | Fix |
|---|---|---|
| Preview warns "N record(s) could not be parsed as `<format>` and would be skipped. Check the format." | The format does not match the files | Set `format` to the right value, or to `auto`; see [Formats](formats.md) |
| `bad_records_24h` grows in the connection's health | Some records in each file are damaged or are not objects | Read `GET /v1/connections/{id}/rejects`: it shows the file, the line, the reason and the start of each skipped record; see [Rejected records](rejected-records.md). If the records are a wrapper around the events, the source type needs an `unwrap` key; see [Custom sources](custom-sources.md) |
| One event holds a whole file | A JSON array or pretty-printed JSON read as `text` or `jsonl` | Set `format` to `json_array` or `json_concat` |
| Every event has only `message` | A text format without a parser | Add parse steps; see [Custom sources](custom-sources.md) |
| Preview warns "No timestamp was found in this event." | No field holds a readable time | Add an `extract_timestamp` step; see [Timestamps](timestamps.md) |
| A field of the source is missing and a field starting with `src` appears | The source field's name started with `_`, which is reserved | Use the renamed field, or rename it with a step |
| Fields that detection rules need are empty | A custom source type has no mapping | Rename your fields to the common names; see [Custom sources](custom-sources.md) |
| An object fails with a message that names the `zstandard` or `pyarrow` package | The optional package for Zstandard or Parquet is not installed on the server | Install the package on the server, or deliver the files as gzip JSON |
| An object is `failed` with a decompression error | The file is truncated, or `compression` is set to `gzip` for files that are not gzip | Set `compression` to `auto`. A truncated file is retried up to 3 times; replace it at the source |

## Errors when saving

The API answers with `error.code`, `error.message` and, for a bad field, `error.field`.

| Status and code | Typical message | Fix |
|---|---|---|
| 400 `invalid_request` | "`format` must be one of jsonl, json_array, json_concat, cloudtrail, csv, text, parquet, auto." | Correct the field named in `error.field` |
| 400 `invalid_request` | "`key_regex` is not a valid regular expression: ..." | Correct the pattern, or leave it out to use the source type's own |
| 400 `invalid_request` | "A transform step cannot be used: step 1: ..." | Correct the step at that position |
| 400 `invalid_request` | "An index rule needs `storage_account_id`: the bucket its files are in." | Create a storage account first, or create a connection instead |
| 400 `invalid_request` | "AWS CloudTrail cannot be connected by `pull`. AWS CloudTrail has no API that Trailgrep can poll. Use s3 (files in a bucket or folder) instead: ..." | Use a method in `error.allowed`. `error.use` is a body to start from |
| 400 `invalid_request` | "`config.domain` still holds the placeholder ... from the example. Replace it with your own value: ..." | Replace the placeholder in the field named in `error.field` |
| 400 `invalid_request` | "Nothing was deleted. Deleting a connection needs its name as a confirmation: ..." | Send the body in `error.expected` with the delete: `{"name": "<the connection's name>"}` |
| 404 `not_found` | "There is no source type with the id aws:cloudtrial. Did you mean aws:cloudtrail, ...?" | Use one of `error.suggestions` |
| 404 `not_found` | The id does not exist | List the resources to find the id |
| 409 `conflict` | "An index rule named ... already exists." | Choose another name |
| 409 `conflict` | "A backfill of this index rule is already running" | Wait for it, or cancel it with `DELETE /v1/backfills/{id}` |
| 409 `conflict` | "This storage account is still used by ..." | Delete the connections and rules that use it first |
| 422 `checks_failed` | The checks, with `detail` and `fix` for each | Apply the fix, or send `"skip_checks": true` to save anyway |
| 502 `engine_error` | The search engine refused to create the index | Check `GET /v1/health/engine` |

The general error format is described in [Errors](../api/errors.md).

## Limits

- The messages above are the ones the code produces. Text shown as `...` is the
  upstream service's own wording, with secrets removed.
- The AWS, Kafka and vendor messages were produced in tests with fake transports. They
  were not observed against live services.
- The Google Cloud Storage and Azure Blob Storage messages were produced against a fake
  of each service: not run against a real GCS or Azure account. Azure's own reason for
  a refused signature is not shown, because only the first line of its answer is kept.
