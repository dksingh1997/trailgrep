---
title: API pull collectors
description: Connect a vendor that has no bucket delivery by letting Trailgrep poll its API, and understand how polling avoids gaps and repeats.
order: 70
---

# API pull collectors

Some vendors keep their audit logs behind an API and cannot deliver them to object
storage. For those, Trailgrep polls the API on a schedule. Use a pull connection when the
source type's page under [Source types](sources/index.md) lists `pull` as a method.

A built-in collector is the fallback, not the first choice. Where the vendor can deliver
its logs itself, or an open-source collector can bring them, Trailgrep recommends that
way; see [Open-source collectors](open-source-collectors.md) for the recommended route of
every source type.

> **Warning** All 32 collectors are beta. Each was built from the vendor's public API
> documentation and tested against recorded and hand-made responses through a fake
> transport. None has been run against the live vendor API.

## The shortest example

A pull connection needs the source type and the fields the catalog lists for it:

```json
{
  "source_type": "okta:system",
  "method": "pull",
  "name": "Okta production",
  "config": {
    "domain": "example.okta.com",
    "api_token": "<the token>"
  }
}
```

Send it to `POST /v1/connections/test` first. The test makes one read call to the
vendor: one page, no retries. Then send it to `POST /v1/connections`. This answer comes
from the server code with the checks skipped, so that no vendor was contacted:

```json
{
  "id": "con_01makgmjcmx3aean570dzgccgd",
  "name": "Okta production",
  "source_type": "okta:system",
  "method": "pull",
  "status": "waiting",
  "reason": "Waiting for the first event from the vendor's API.",
  "index": "okta-system",
  "interval": "1m",
  "config": {"domain": "example.okta.com", "secret_fields": ["api_token"]},
  "rules": {"available": 60, "active": 0},
  "first_event": {
    "seconds": 60,
    "text": "Under a minute. The first poll runs within 10 seconds of saving and reads the last 24 hours (`lookback_hours`), so events appear even when the account is quiet right now. GET /v1/connections/con_01makgmjcmx3aean570dzgccgd/health shows it arrive."
  }
}
```

The token is stored encrypted. A read names the secret fields that are kept and never
returns their values. `first_event` says when to expect the first event:
the first poll looks back, so events appear even when the vendor is quiet right now.

## Available collectors

| Category | Source types |
|---|---|
| Identity | `okta:system`, `entra:signin`, `entra:audit`, `duo:auth`, `duo:admin`, `1password:events`, `google:workspace`, `google:alerts` |
| Code and collaboration | `github:audit`, `gitlab:audit`, `atlassian:audit`, `slack:audit`, `m365:audit`, `openai:audit` |
| Endpoint | `crowdstrike:events`, `sentinelone:activities`, `sentinelone:threats`, `sophos:alerts`, `sophos:events`, `jamf:audit`, `jamf:inventory` |
| Cloud and data | `snowflake:login`, `snowflake:access`, `snowflake:query`, `lacework:alerts`, `lacework:audit`, `wiz:audit`, `wiz:issues` |
| Network and email | `tailscale:audit`, `tailscale:network`, `sublime:audit`, `sublime:messages` |

The grouping in this table is for reading; `GET /v1/sources/{id}` gives each source
type's own category, what to prepare at the vendor, its fields with an example each and
the permissions the credential needs.

### Sign-in that the collector does for you

| Source types | You enter | The collector does |
|---|---|---|
| `google:workspace`, `google:alerts` | The JSON key file of a service account (`service_account_json`) and the address of an administrator it may act as (`admin_email`) | Signs a short-lived assertion with the key and exchanges it for an access token, which it renews before it expires |
| `wiz:audit`, `wiz:issues` | The API endpoint of your tenant (`api_url`) and a service account's `client_id` and `client_secret` | Gets an access token with the client credentials and renews it |
| `okta:system` | The Okta domain | Accepts the address of the admin console too: `example-admin.okta.com` is read as `example.okta.com` |

## When the test fails

`POST /v1/connections/test` answers with one check per step. A failing check carries a
`cause`, the vendor's own words in `detail` with secrets removed, and a `fix`:

| `cause` | What the vendor did | What to do |
|---|---|---|
| `missing_field`, `bad_field` | Nothing; the request was not sent | Fill in the fields the check lists. Each comes with an example and where to find it |
| `bad_credentials` | Refused the token, key or secret | Create a new credential and enter it again |
| `no_permission` | Accepted the credential, refused the read | Grant the permission the check names |
| `clock_skew` | Refused the request because of its time | Correct the clock of the Trailgrep server |
| `not_found` | Knows no tenant or address by that name | Correct the domain, tenant or endpoint |
| `rate_limited` | Asked Trailgrep to slow down | Wait and test again; the credential was not refused |
| `vendor_down` | Answered with a server error | Test again later |
| `unreachable` | Did not answer | Check DNS, the firewall and any proxy between the server and the vendor |
| `address_not_allowed` | Nothing; Trailgrep did not connect | Enter the public https address. For a server on your own network see the next section |

### An address of your own

Some collectors take an address that you type in: a GitHub Enterprise Server, a
self-managed GitLab, a console host. The server connects to that address from inside
your network, so it checks the address first:

- Only https. Plain http needs `"allow_http": true` in the connection's `config`.
- No address on a private network, no loopback or link-local address and no local name
  such as `localhost` or a name that ends in `.internal`. A server on your own network
  needs `"allow_private": true` in the connection's `config`.
- Never the metadata service of a cloud, whatever is set.
- The name is resolved and every address it resolves to must pass. The connection is
  then made to the address that was checked. A redirect is not followed.

Setting `allow_private` or `allow_http`, and changing the `config` of a connection that
has one of them, needs the `settings:write` permission besides `connections:write`. The
built-in `admin` role has both. Collectors of vendors with a fixed address are not
affected.

```json
{
  "source_type": "gitlab:audit",
  "method": "pull",
  "name": "GitLab (self-managed)",
  "config": {
    "base_url": "https://gitlab.corp.example.com",
    "token": "glpat-EXAMPLE",
    "allow_private": true
  }
}
```

## How a poll works

Each run of a pull connection does this:

1. The collector asks the vendor for events since the saved position, one page at a
   time, at most 20 pages in one run. What is left waits for the next run.
2. The events and the new position are saved together in Trailgrep's own storage as a
   gzip file of JSON lines under `collect/<collect rule id>/`. The poll is written
   down first, with the name the file will have, and the file is written after that.
3. The file is indexed through the connection's [index rule](index-rules.md), like a
   file from a bucket. Transform steps and [timestamps](timestamps.md) work the same way.
4. The vendor is not asked again until the saved events are indexed.

Because the position is saved with the events, a crash between two steps repeats work
instead of losing events. When a saved file is lost before it is indexed, the vendor is
asked again from the position before that poll, and the events of that poll that are
already indexed are left out of its answer; see "A landed object that is lost before
it is indexed" in [Landed objects](landed-objects.md).

A run that stops while it writes the files of a poll (the server is killed, the store
refuses a write) leaves no file behind that Trailgrep does not know of. The poll names
its files before they are written, so the next run finds a poll of which files are
missing. It indexes the files that are there, says that the poll was interrupted, and
asks the vendor again for the rest. A [backfill](backfill.md) of the connection that
runs later finds no file of that poll to read a second time.

An event that can never be written to a file does not stop a poll. That is an event
with text that is not valid Unicode (half of a surrogate pair, such as an emoji that
was cut in two, which JSON can carry as `"\ud83d"`) or with a value JSON has no form
for. It is left out and kept in the connection's
[rejected records](rejected-records.md) as `record_not_writable`; the other events of
the poll are stored and the position moves past it. Before, such a poll failed on
every run and the connection collected nothing more. In a test, a page of three events
whose second one held half of a surrogate pair left two events in the index, one
rejected record and no failed run.

The saved files hold the vendor's records unchanged. For that reason a bucket
connection of the same source type reads files of those records that someone else
wrote, for 29 of the pulled source types; see
[Open-source collectors](open-source-collectors.md). [Landed objects](landed-objects.md)
says where the saved files are kept and when they are deleted.

### Late events and repeats

Vendors publish some events late. Each poll therefore reads again a short window, 120
seconds for most collectors, before the newest event it has seen. The events already
delivered from that window are remembered in the saved position and dropped, so the
overlap does not show up as duplicates. Delivery from the vendor is at-least-once: after
a crash at the wrong moment, a page can be indexed twice.

### One id, one event

Within one connection the id that the vendor gives an event names it, where the vendor
gives one: `uuid` for Okta, `_document_id` for GitHub. An event that comes again under
an id that was already delivered is the same event, and the copy that was stored first
stays. That is how the overlap above is dropped: by the id, whatever the event holds
the second time.

One case does not follow this rule. When a saved file was lost and the vendor is asked
again for its poll, Trailgrep tells the events of the answer apart by all of their
content, not by the vendor's id; see [Landed objects](landed-objects.md). An event that
the vendor sends again under the same id with other content, such as a field it filled
in later, is then not recognised as the one that is already indexed. It is stored a
second time, and both copies stay searchable. The run does not count such events. To
find them, search the index for ids that occur twice.

### The first poll

The first poll looks back. For most collectors the field `lookback_hours` sets how far,
24 hours by default. Some vendors refuse a start time older than their own limit; the
collector then starts at that limit.

### Rate limits and errors

| What the vendor does | What the collector does |
|---|---|
| Answers 429 with a wait time | Waits inside the run when the wait is at most 60 seconds, otherwise ends the run and comes back after the wait. The connection shows `delayed` |
| Answers 429 without a wait time | Retries up to 3 times, waiting 2, 4 and 8 seconds |
| Answers 5xx or the network fails | Retries up to 3 times, then ends the run. The next run starts from the saved position |
| Answers 401 or 403 | Ends the run. After 3 such runs in a row the connection is `failing` and a system detection is raised |
| Fails in the middle of a run | Keeps the pages read so far and resumes from there |

A request times out after 30 seconds. See [Source health](source-health.md) for the
statuses and [Troubleshooting](troubleshooting.md) for each failure and its fix.

## Settings

| Field | Default | Meaning |
|---|---|---|
| `config` | | The collector's fields from the catalog |
| `interval` | `1m` | How often the connection polls. The minimum is 10 seconds |
| `index` | One per source type | The index the events go to |
| `transforms` | none | Steps applied to each event |
| `credential_expires_at` | none | When the credential expires. The connection warns 14 days before |

`POST /v1/connections/{id}/rotate` replaces the credential. The new one is tested with
one read call before it replaces the old one; a failing test changes nothing.

## Limits

- A collector that was stopped for longer than the vendor keeps its logs has a gap. The
  events the vendor no longer serves cannot be read.
- One run reads at most 20 pages for each feed. A source with a large backlog catches up
  over several runs.
- The interval is the time between runs, not a guarantee of latency. Detection latency
  for a pull source is the interval plus the vendor's own publishing delay.
- Behind an outbound proxy the proxy resolves the vendor's name and makes the
  connection, so the server cannot pin the address it checked. It still checks the name
  as written and what the name resolves to on the server.
- There is no backfill for pull connections beyond the first poll's lookback.
- After a saved file was lost, an event that the vendor sends again under the same id
  with other content is stored a second time; see "One id, one event".
