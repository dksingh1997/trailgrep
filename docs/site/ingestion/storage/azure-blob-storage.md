---
title: Azure Blob Storage
description: Read and write Azure Blob Storage containers with a storage account key or a SAS token, and check what is not built, such as Microsoft Entra ID sign-in.
order: 40
---

# Azure Blob Storage

Connect a container of an Azure storage account as a log source, or use an `az://` URL
to read and store objects in one from Trailgrep's own tools. Either way Trailgrep calls the
Blob service REST API directly and signs in with either the storage account key or a
shared access signature (SAS) token.

> **Note** Status on 24 December 2026. This connection is built to the documented
> protocol and tested against recorded or constructed bytes, not against the live
> service. The text that gets signed is checked against the examples in Microsoft's
> Shared Key reference. Those examples do not publish their account key, so the final
> signature is checked against an independent computation instead. No request was sent
> to Azure, and the `az` commands on this page were not run.

> **Warning** Microsoft Entra ID sign-in is not built. That includes service
> principals, managed identities and workload identity. Use an account key or a SAS
> token.

## Shortest example

A SAS token that can read and list the container is the safer choice, because it is
limited in scope and time.

```bash
export TRAILGREP_AZURE_STORAGE_ACCOUNT="examplelogs"
export TRAILGREP_AZURE_SAS_TOKEN="<SAS token>"
```

```python
from trailgrep.objstore import open_store

store = open_store("az://activity-logs/subscriptions")
for item in store.list("2026/12/"):
    print(item.key, item.size)
```

If the account name or the secret is missing, opening the store fails at once with a
message that names the variable to set.

## Connect a container as a log source

To collect logs from a container, create a [connection](../connections.md) with
`"method": "s3"` (files in a bucket) and a storage account of the type `azure`. Trailgrep
lists the prefix once a minute and reads each new blob. Blobs that were there before
the connection are read by a [backfill](../backfill.md).

The fields of the storage account:

| Field | Required | Meaning |
|---|---|---|
| `type` | No | `azure`. It follows from the fields below when left out |
| `account` | Yes | The storage account's name only, without `https://` and without `.blob.core.windows.net` |
| `container` | Yes | The container the logs are in. The folder inside it is the `prefix` of the connection |
| `sas_token` | One of the two | A SAS token for the container with Read and List permission. With or without the leading `?`; a pasted SAS URL is cut down to the token. Stored encrypted and never returned |
| `account_key` | One of the two | The storage account key. It can read and write the whole storage account, so prefer a SAS token. Stored encrypted and never returned |
| `endpoint` | No | Leave it out for the public Azure cloud. Set it for a sovereign cloud |

Send `sas_token` or `account_key`, not both. A field of another kind of storage
(`bucket`, `role_arn`, `queue_url`) is refused with a message that names it. So are
`client_secret`, `tenant_id` and `connection_string`: Microsoft Entra ID sign-in is not
built, and a connection string is not read.

### Create a read-only SAS token

`POST /v1/storage-accounts/link` with `"type": "azure"`, the storage account and the
container returns the commands below with your names filled in, the same as Terraform,
and the request that tests the token. The expiry is one year from the day you ask
unless you send `expiry`. Run them as someone who may read the storage account's keys:

```bash
az storage container policy create --account-name exampleorglogs \
  --container-name insights-activity-logs --name trailgrep-read --permissions rl \
  --expiry 2027-12-20T00:00:00Z --auth-mode key
az storage container generate-sas --account-name exampleorglogs \
  --name insights-activity-logs --policy-name trailgrep-read --https-only \
  --auth-mode key --output tsv
```

The first command stores an access policy on the container: read and list, until the
expiry. The second prints a SAS token made from that policy: that is `sas_token`. A
token made from a policy does not carry its expiry, so send `credential_expires_at`
with the same time when you create the connection, and the connection warns 14 days
before. To withdraw the token, delete the policy:

```bash
az storage container policy delete --account-name exampleorglogs \
  --container-name insights-activity-logs --name trailgrep-read --auth-mode key
```

One command makes a token without a policy. It carries its own expiry, which Trailgrep
reads from it, and it cannot be withdrawn before then except by rotating the account
key that signed it:

```bash
az storage container generate-sas --account-name exampleorglogs \
  --name insights-activity-logs --permissions rl --expiry 2027-12-20T00:00:00Z \
  --https-only --auth-mode key --output tsv
```

These commands were written from Microsoft's documentation. They were not run.

### Test, then create

Send the draft to `POST /v1/connections/test`:

```json
{
  "source_type": "azure:activity",
  "method": "s3",
  "name": "Azure Activity Log",
  "storage_account": {
    "type": "azure",
    "account": "exampleorglogs",
    "container": "insights-activity-logs",
    "sas_token": "sv=2022-11-02&sr=c&sp=rl&se=2027-06-30T00%3A00%3A00Z&spr=https&sig=EXAMPLE"
  }
}
```

The answer, from a run against a simulated Blob service that holds one blob:

```json
{
  "ok": true,
  "source_type": "azure:activity",
  "method": "s3",
  "checks": [
    {"id": "assume_role", "name": "Check the SAS token", "status": "pass", "cause": null,
     "detail": "The SAS token allows reading and listing until 2027-06-30T00:00:00Z. Azure checks its signature when the container is listed.", "fix": null},
    {"id": "list_prefix", "name": "List the prefix", "status": "pass", "cause": null,
     "detail": "Found 1 object under https://exampleorglogs.blob.core.windows.net/insights-activity-logs/.", "fix": null},
    {"id": "read_object", "name": "Read one object", "status": "pass", "cause": "grows_in_place",
     "detail": "Read the start of resourceId=/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/y=2026/m=12/d=20/h=11/m=00/PT1H.json. Azure adds to this blob until its hour is over.",
     "fix": "Nothing to change. The connection reads each hourly blob once, ten minutes after its hour is over, so these events are searchable 10 to 70 minutes after Azure wrote them. For less delay, stream the logs to an event hub and forward them to a push connection."},
    {"id": "read_queue", "name": "Read the notification queue", "status": "skipped", "cause": null,
     "detail": "Trailgrep does not read Event Grid notifications for a container. It lists the prefix once a minute.", "fix": null}
  ]
}
```

The first check looks at the SAS token itself and sends nothing. It fails for a token
that has expired, that opens one blob only, or that lacks Read or List. Azure checks
the signature in the second step.

The same draft goes to `POST /v1/connections/discover`, `POST /v1/connections/preview`
and `POST /v1/connections/estimate`, and then to `POST /v1/connections` to save it.
`POST /v1/connections/{id}/rotate` with a new `sas_token` or `account_key` replaces the
credential after the same checks pass. Sending one of the two removes the other.

Azure Monitor names its containers itself (`insights-activity-logs`,
`insights-logs-signinlogs`). When the container of the storage account is the one a
source type expects, the connection reads its blobs without a `key_regex` of your own.

### Hourly blobs

Azure Monitor writes one blob per hour, named `PT1H.json` in a folder such as
`y=2026/m=12/d=20/h=11/m=00/`, and adds to it until the hour is over. A connection
reads such a blob once, ten minutes after its hour. Its events are therefore searchable
10 to 70 minutes after Azure wrote them, and each is indexed once. A new connection
starts with the newest blob whose hour is over.

For less delay, stream the logs to an event hub and forward them to a
[push connection](../http-push.md).

### When a check fails

A failed check names its `cause` and says what to change. A storage account whose
firewall does not allow the Trailgrep server:

```json
{
  "id": "list_prefix",
  "name": "List the prefix",
  "status": "fail",
  "cause": "no_permission",
  "detail": "The storage account exampleorglogs refused the request before it looked at the SAS token: its firewall does not allow the Trailgrep server.",
  "fix": "In the storage account open Networking and allow the public IP address of the Trailgrep server (or the virtual network it runs in), then check again."
}
```

| The check says | `cause` | What to do |
|---|---|---|
| "The SAS token expired on ..." | `bad_credentials` | Create a new token with a later expiry. The fix carries the command |
| "Azure rejected the SAS token: ..." | `bad_credentials` | Paste the whole token, up to and including the `sig=` value. A token stops working when the key that signed it is rotated or its stored access policy is deleted |
| "Azure rejected the storage account key: ..." | `bad_credentials` | Copy the key again and check that it belongs to this storage account |
| "Azure refused the request because of its time: ..." | `clock_skew` | Correct the clock of the Trailgrep server. A request signed with the account key carries the time, and Azure refuses one that is more than 15 minutes off. A SAS token is not affected |
| "The SAS token does not allow Trailgrep to list the container ..." | `no_permission` | Create the token with Read and List: `--permissions rl` |
| "The SAS token opens one blob, not the container ..." | `no_permission` | Create a SAS token for the container |
| "... its firewall does not allow the Trailgrep server." | `no_permission` | Allow the address of the Trailgrep server under Networking |
| "... does not allow signing in with an account key ..." | `no_permission` | Allow shared key access on the storage account, or keep these logs in an account that allows it |
| "The storage account ... has no container named ..." | `not_found` | Check the spelling of the container |
| "Trailgrep could not reach ...blob.core.windows.net: ..." | `unreachable` | Check the storage account name: a name that does not exist has no address. Then allow outbound HTTPS to it |
| Passes, with "Trailgrep can list ..., and nothing is stored there yet." | `empty_prefix` | If logs should be there, the prefix is wrong. Discover shows what the container holds |
| "The newest blob is in the archive tier ..." | `archived` | Read blobs in the hot or cool tier, or rehydrate them first |
| "Azure asked Trailgrep to slow down ..." | `rate_limited` | Check again in a minute |
| "Azure Blob Storage is failing right now ..." | `vendor_down` | Check again in a few minutes |

Azure answers a clock that is off exactly like a wrong account key. When a key is
rejected, Trailgrep asks Azure for the time with one request that carries no credential,
and reports `clock_skew` when the server's clock is more than 15 minutes off.

## Choose how to sign in

| Method | Variable | What it grants | When to use it |
|---|---|---|---|
| SAS token | `TRAILGREP_AZURE_SAS_TOKEN` | Only what the token allows, until it expires | Reading logs. Create it with Read and List permissions on the container |
| Account key | `TRAILGREP_AZURE_STORAGE_KEY` | Everything in the storage account | When Trailgrep owns the account, or when a SAS is not practical |

When both variables are set, the account key is used.

### SAS token

- Create a SAS for the container, or an account SAS for the Blob service with the
  container and object resource types.
- To read logs, allow Read and List. To let Trailgrep write and delete objects too, add
  Write, Create and Delete.
- Paste the token with or without the leading `?`.
- Trailgrep adds the token to each request URL. It never appears in logs or error
  messages.
- Trailgrep cannot renew a token. When it expires, requests fail with an authentication
  error until you set a new one.

### Account key

The key is the base64 value shown under "Access keys" for the storage account. Trailgrep
uses it to sign each request with HMAC-SHA256, following Microsoft's Shared Key scheme.
The key itself is never sent. A value that is not valid base64 is refused when the store
is opened.

## Settings

| Setting | Where | Meaning |
|---|---|---|
| `TRAILGREP_AZURE_STORAGE_ACCOUNT` | Environment | Storage account name. Required |
| `account` | URL option | Same, for one store: `az://container/prefix?account=examplelogs` |
| `TRAILGREP_AZURE_STORAGE_KEY` | Environment | Account key |
| `TRAILGREP_AZURE_SAS_TOKEN` | Environment | SAS token |
| `TRAILGREP_AZURE_ENDPOINT` | Environment | Replaces `https://<account>.blob.core.windows.net`, for sovereign clouds |
| `endpoint` | URL option | Same, for one store |

Secrets cannot be put in the URL. A URL with an option that looks like a secret is
refused.

## How requests are sent

| Store operation | Blob service request |
|---|---|
| `list` | List Blobs with a prefix, following the continuation marker page by page |
| `open` | Get Blob. A download that stops early resumes with a range request, and only if the blob's ETag is unchanged |
| `exists` | Get Blob Properties |
| `put` | Put Blob, as a block blob, in one request |
| `delete` | Delete Blob |

Requests carry API version `2021-08-06`. Timeouts, throttling answers and server errors
are retried up to five times in total, with a growing, randomized wait.

## Limits

- Not tested against live Azure Blob Storage. The storage account type `azure`, its
  checks and its failure causes were tested against a fake of the service: not run
  against a real GCS or Azure account.
- Microsoft Entra ID, managed identities and workload identity are not supported.
  Trailgrep also cannot request a user delegation key; a SAS token that you created
  elsewhere is used as it is. A storage account that does not allow shared key access
  cannot be read.
- New-blob notifications through Event Grid or storage queues are not read. New blobs
  are found by listing the prefix once a minute, so the cost of a run grows with the
  number of blobs under the prefix.
- An hourly blob of Azure Monitor is read once, ten minutes after its hour, so its
  events arrive 10 to 70 minutes late. If Azure changes the blob after that, it is read
  again from its start and the events it held are indexed twice.
- Any other blob that changes after it was read is read again from its start. Trailgrep
  does not continue where it stopped in a blob that grows.
- A backfill that runs while an hourly blob is still open reads it as it is. Its events
  are indexed again when the connection reads the blob after its hour.
- Discover reads the first 2,000 blob names under the prefix instead of walking the
  folders.
- Uploads use one Put Blob request, so an object can be at most 5000 MiB. Block upload
  is not built.
- Trailgrep writes block blobs only. Snapshots, blob versions, leases, soft-deleted blobs
  and customer-provided encryption keys are not built.
- Storage accounts with a hierarchical namespace were not considered.
- Blobs are listed in the order the service returns them.
