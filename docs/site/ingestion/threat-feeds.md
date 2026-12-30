---
title: Threat feeds
description: Add, test, refresh and remove threat-intelligence feeds through the API, use the built-in feeds with their licence, and know where a feed may be fetched from.
order: 105
---

# Threat feeds

A threat feed is a list of indicators that somebody else publishes: addresses, networks,
domains, URLs, file hashes or CVE ids. Trailgrep fetches each feed on a schedule and writes
it to a lookup table of the same name. Enrichment steps and queries then read that
table. This page covers the routes that manage feeds. How a table is used to tag events
is on [Threat intelligence](../transform/threat-intelligence.md).

Reading feeds needs the `lookups:read` permission. Everything else needs
`lookups:write`.

## The shortest example

Turn on a built-in feed:

```bash
curl -X POST http://127.0.0.1:8280/v1/threat-feeds \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"preset": "cisa_kev"}'
```

The request fetches the feed once before it answers, so the lookup table `cisa_kev` is
filled and a query can read it at once. From then on the feed is fetched once a day.

## Built-in feeds

Three feeds are built in. Each is free to use, also commercially, and needs no key.
The licence is the publisher's own statement, read at the address in the last column on
2026-12-24. Publishers change their terms, so read them again before you rely on a feed.

| `preset` | What it lists | Fetched | Licence | Where the publisher states it |
|---|---|---|---|---|
| `cisa_kev` | CVE ids that are known to be exploited (CISA Known Exploited Vulnerabilities catalog) | Daily | CC0 1.0 Universal | `https://www.cisa.gov/sites/default/files/licenses/kev/license.txt` |
| `tor_exit_nodes` | Addresses of Tor exit relays (Tor Project) | Hourly | CC0: "Data on this site is freely available under a CC0 no copyright declaration" | `https://metrics.torproject.org/about.html` |
| `feodo_tracker` | Botnet command-and-control servers (abuse.ch Feodo Tracker) | Hourly | CC0, for commercial and non-commercial purposes (abuse.ch Terms of Use, section 3.4) | `https://abuse.ch/terms-of-use/` |

On 2026-12-24 the Feodo Tracker page said that its lists were nearly empty after the
botnets it follows were taken down. The feed works; expect few indicators.

`GET /v1/threat-feeds` returns the same list as `presets`, with `enabled` for the ones
that are on. A built-in feed takes its schedule (`interval_seconds`,
`expire_after_seconds`, `max_age_seconds`) and nothing else. To change more, define a
feed of your own.

## A feed of your own

Test a definition first. Nothing is saved: the feed is fetched and parsed once, and the
answer has the first 20 indicators and the counts.

```bash
curl -X POST http://127.0.0.1:8280/v1/threat-feeds/test \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"type": "plain", "url": "https://feeds.example.com/blocklist.txt?key=EXAMPLEKEY"}'
```

This answer is from a run against the server code with a stand-in for the feed's server:

```json
{
  "ok": true,
  "error": null,
  "indicators": [
    {"indicator": "198.51.100.7", "type": "ip", "first_seen": "2026-12-20T12:00:00.000Z",
     "last_seen": "2026-12-20T12:00:00.000Z", "confidence": null, "tags": []},
    {"indicator": "198.51.100.0/28", "type": "cidr", "first_seen": "2026-12-20T12:00:00.000Z",
     "last_seen": "2026-12-20T12:00:00.000Z", "confidence": null, "tags": []},
    {"indicator": "bad.example.com", "type": "domain", "first_seen": "2026-12-20T12:00:00.000Z",
     "last_seen": "2026-12-20T12:00:00.000Z", "confidence": null, "tags": []}
  ],
  "shown": 3,
  "counts": {"total": 3, "listed": 3, "by_kind": {"cidr": 1, "domain": 1, "ip": 1}}
}
```

A feed that cannot be fetched or parsed answers 200 with `"ok": false` and the reason in
`error`. Then create it with `POST /v1/threat-feeds` and the same body plus a `name`.

Creating a feed fetches it once before the answer. When that first fetch fails the feed
is saved all the same: the answer is 201 with `status` `failed` and the reason in
`last_error`, and the feed is tried again on its schedule.

| Field | Default | Meaning |
|---|---|---|
| `name` | | The id of the feed and the name of its lookup table. Letters, digits, `_` and `-` |
| `type` | | `plain` (one indicator on each line), `csv`, `misp`, `stix` or `taxii`. `format` is accepted as another name for it |
| `url` | | The https address of the file. For `taxii` the API root, for `misp` the feed's base address |
| `title` | the name | Shown in lists |
| `interval_seconds` | 3600 | How often the feed is fetched |
| `expire_after_seconds` | 2,592,000 (30 days) | An indicator the feed no longer lists is dropped this long after it was last listed. `null` keeps it for ever |
| `max_age_seconds` | none | Also drop listed indicators that are older than this |
| `headers` | none | Extra request headers, for example an API key header |
| `username`, `password` | none | HTTP basic authentication |
| `bearer_token` | none | Sent as `Authorization: Bearer` |
| `options` | none | Settings of the type: `mapping` for `csv`, `collection` for `taxii`. See [Threat intelligence](../transform/threat-intelligence.md) |
| `table` | the name | Another name for the lookup table |
| `allow_http` | false | Fetch over plain http. See the next section |
| `allow_private` | false | Fetch from an address on your own network. See the next section |

`${NAME}` in the URL, a header value, the user name, the password or the token is
replaced by the environment variable `NAME` of the server when the feed is fetched. A
placeholder reads what a [secret reference](../admin/secrets.md) `env:NAME` may read
and nothing else: by default the names that start with `TRAILGREP_SECRET_`, more when
`TRAILGREP_SECRET_ENV_ALLOW` lists them, and never `TRAILGREP_SECRET_KEY`,
`TRAILGREP_SECRET_KEY_OLD` or `TRAILGREP_ADMIN_API_KEY`. This holds for everyone, an
administrator included, because whoever edits a feed chooses the server it is sent to.

- A create, a change or a test of a feed that names another variable answers 400
  `secret_error`. The message names the placeholder. Nothing is saved or fetched.
- A feed that is already saved with such a placeholder is not fetched and nothing is
  sent. Its `status` is `failed` and `last_error` says which placeholder and how to
  allow the name. A variable that is allowed but not set fails the fetch the same way.
- What a placeholder stood for is in the request to the feed's server and nowhere else.
  An error, the log and `last_error` show the address with the placeholder as written.
- The address is checked with the placeholder in it when the feed is saved, and whole,
  with the value in it, each time it is fetched. A host that is itself a placeholder is
  checked when it is fetched.

## Secrets

No answer carries a password, a token, a header value or the query string of the URL.
The settings store keeps them encrypted. A feed is shown like this:

| In the answer | Meaning |
|---|---|
| `url` | The address without user name, password and query string |
| `url_has_credentials` | `true` when the saved address has a query string or a user name |
| `headers` | Each header name with `***` as its value. `Accept`, `User-Agent` and `Content-Type` are shown |
| `has_password`, `has_bearer_token` | `true` when one is saved |

A password or a token can also be a [secret reference](../admin/secrets.md),
`env:NAME` or `file:/path`. The reference is read each time the feed is fetched, also
for a test and for the first fetch of a create, and it stays a reference when the feed
or another feed is changed.

- A create or a change with a reference that cannot be read at that moment answers 400
  `secret_error`, and nothing is saved.
- When the secret of a saved feed can no longer be read (the variable is gone, its name
  is no longer allowed, the file is missing, or the value is under another key), that
  feed is `invalid`: `last_error` names the reference, the feed is not fetched, and a
  refresh or a test of it answers 400. Every other feed goes on. Make the secret
  readable again, send the feed again with `PUT` and a new secret, or delete it.

To change a feed, send `PUT /v1/threat-feeds/{id}` with the fields to change. A field
that is left out stays as it is. So does a header sent back as `***`, and the saved
query string when `url` is sent back as it was shown. Send a new value to replace one.

## Where a feed may be fetched from

A feed's address is typed in by a user, and the server then fetches it from inside your
network. So the server checks the address before it connects:

- Only https. Plain http needs `"allow_http": true` on the feed.
- No address on a private network, no loopback or link-local address and no local name
  such as `localhost` or a name that ends in `.internal`. A MISP or TAXII server on your
  own network needs `"allow_private": true` on the feed.
- Never the metadata service of a cloud, whatever is set.
- The name is resolved and every address it resolves to must pass. The connection is
  then made to the address that was checked.
- A redirect is followed at most five times and each hop is checked the same way. A hop
  to another host is sent without the feed's headers, password and token.

Setting `allow_private` or `allow_http`, and changing a feed that has one of them, needs
the `settings:write` permission as well. The built-in `admin` role has it.

The same checks apply to API pull collectors with an address of your own. See
[API pull collectors](api-pull.md).

## The list

`GET /v1/threat-feeds` returns `items`, `presets` and `types`. One item, shortened, after
the feed from the example above was created:

```json
{
  "id": "blocklist",
  "title": "Partner blocklist",
  "managed_by": "api",
  "type": "plain",
  "url": "https://feeds.example.com/blocklist.txt",
  "table": "blocklist",
  "schedule": {"interval_seconds": 1800, "every": "30m",
               "next_refresh_at": "2026-12-20T12:30:00Z"},
  "status": "fresh",
  "last_refresh": {"at": "2026-12-20T12:00:00Z", "wrote_table_at": "2026-12-20T12:00:00.000Z",
                   "changed": true},
  "indicators": {"total": 3, "by_kind": {"cidr": 1, "domain": 1, "ip": 1}},
  "last_change": {"added": 3, "removed": 0, "updated": 0, "listed": 3,
                  "at": "2026-12-20T12:00:00.000Z"},
  "last_error": null
}
```

| Field | Meaning |
|---|---|
| `status` | `fresh`, `failed`, `never_fetched`, or `invalid` for a definition that cannot be used |
| `managed_by` | `api` for a feed made through these routes, `configuration` for one named by the `threat_feeds` setting of the server |
| `type`, `format` | `type` is one of the five types, or `json` for the CISA catalog. `format` is the exact parser, which differs for the built-in feeds |
| `last_refresh.at` | When the feed was last fetched without an error |
| `last_refresh.wrote_table_at` | When the lookup table that queries and rules read was last written from this feed. `null` before the first fetch that worked |
| `last_change` | What the last fetch that wrote the table did: indicators `added`, `removed` (dropped because the feed no longer lists them and they expired), `updated` and `listed` |
| `indicators.by_kind` | Indicators in the table for each kind: `ip`, `cidr`, `domain`, `url`, `cve`, or a hash such as `sha256` |
| `last_error` | The time and the reason of the last failed fetch, while the feed is failing |

## Refresh, delete and the configuration

`POST /v1/threat-feeds/{id}/refresh` fetches a feed now, whether it is due or not, and
answers with `ok`, the counts in `result`, `error` and the feed. A fetch that fails
changes nothing in the table and answers 200 with `"ok": false`.

A create, a refresh and a scheduled fetch write the lookup table before they finish. A
query with `lookuptable("blocklist")` that runs after the answer reads the new
indicators. No wait is needed.

When a fetch adds indicators, Trailgrep then tells its detections service, which checks the
events of the past days against the table with the new indicators in it.

`DELETE /v1/threat-feeds/{id}` stops fetching a feed. Its lookup table stays, because
rules and enrichment steps may read it. Delete the table with the lookup tables when it
is no longer wanted.

Feeds named by the `threat_feeds` setting of the server (`TRAILGREP_THREAT_FEEDS`, or the
configuration file) keep working and are listed with `managed_by: "configuration"`. They
are changed in the configuration: `PUT` and `DELETE` answer 409 for them. A feed made
through the API is kept in the stored setting `threat_feeds` and runs beside them. A name
can be used once.

## Limits

- The status and the last error of a feed are kept in memory. After a restart a feed
  shows `fresh` or `never_fetched` from its table until its next fetch.
- The scheduler looks for due feeds every five minutes, so a feed is fetched up to five
  minutes after its interval has passed.
- Creating a feed takes as long as its first fetch, at most 60 seconds for each request
  to the feed's server. Feeds are fetched one at a time: a create or a refresh waits up
  to 30 seconds for a fetch that is running. After that a create answers with the feed
  as `never_fetched` and the scheduler fetches it, and a refresh answers 409.
- A feed may list at most 5,000,000 indicators and its file may be at most 512 MiB.
- A `plain`, `csv` or `stix` feed is read whole on every fetch. Only `taxii` can ask for
  what was added since the last fetch (`options.incremental`).
- Behind an outbound proxy the proxy resolves the name and makes the connection, so the
  server cannot pin the address. It still checks the name as written and what the name
  resolves to on the server.
- The built-in list holds only feeds whose published terms allow any use without a key.
  Other feeds are added as feeds of your own, under the terms you have with the
  publisher.
