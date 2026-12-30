---
title: Threat intelligence
description: Turn public and private threat feeds into lookup tables, keep them fresh, and mark events that mention a listed address, domain, URL, file hash or CVE.
order: 5
---

# Threat intelligence

A threat feed is a published list of indicators: addresses of botnet servers, phishing
domains, hashes of malware files. Trailgrep turns a feed into a lookup table and keeps the
table fresh. The `threat_intel` step then marks every event that mentions a listed
indicator while the event is ingested, and queries can use the same table afterwards.

## The shortest example

`refresh` fetches a feed and writes its table. This example passes a transport that
returns a small hand-written sample, so that it runs without network access. Leave
`transport` out to fetch the real feed.

```python
from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import FEEDS, Response, refresh

SAMPLE = b'''# A hand-written sample in the format of the Feodo Tracker blocklist.
"first_seen_utc","dst_ip","dst_port","c2_status","last_online","malware"
"2026-12-01 08:00:00","198.51.100.23","443","online","2026-12-20","Emotet"
"2026-12-05 09:30:00","203.0.113.77","8080","offline","2026-12-18","QakBot"
'''


def sample_transport(request):
    """Stands in for the network: returns the sample for any URL."""
    return Response(200, SAMPLE)


store = LookupTableStore("lookups")
result = refresh("feodo_tracker", transport=sample_transport, now="2026-12-20T10:00:00Z",
                 store=store)
print(result)
for row in store.get("feodo_tracker").rows():
    print(row)
```

```text
RefreshResult(table='feodo_tracker', changed=True, not_modified=False, fetched=2, added=2, updated=0, kept=0, expired=0, total=2)
{'indicator': '198.51.100.23', 'type': 'ip', 'source': 'abuse.ch Feodo Tracker', 'first_seen': '2026-12-01T08:00:00.000Z', 'last_seen': '2026-12-20T00:00:00.000Z', 'confidence': '100', 'tags': 'botnet-c2,malware:Emotet,port:443,status:online'}
{'indicator': '203.0.113.77', 'type': 'ip', 'source': 'abuse.ch Feodo Tracker', 'first_seen': '2026-12-05T09:30:00.000Z', 'last_seen': '2026-12-18T00:00:00.000Z', 'confidence': '100', 'tags': 'botnet-c2,malware:QakBot,port:8080,status:offline'}
```

A `threat_intel` step matches event fields against the table:

```yaml
tables:
  feodo_tracker:
    key_type: cidr
    csv: |
      indicator,type,source,first_seen,last_seen,confidence,tags
      198.51.100.23,ip,abuse.ch Feodo Tracker,2026-12-01T08:00:00.000Z,2026-12-20T00:00:00.000Z,100,"botnet-c2,malware:Emotet,port:443,status:online"
steps:
  - type: threat_intel
    tables: [feodo_tracker]
    fields: [src_ip, dst_ip]
input: {src_ip: 10.0.0.5, dst_ip: 198.51.100.23}
output:
  src_ip: 10.0.0.5
  dst_ip: 198.51.100.23
  threat:
    indicator:
      value: 198.51.100.23
      type: ip
      source: abuse.ch Feodo Tracker
      first_seen: "2026-12-01T08:00:00.000Z"
      last_seen: "2026-12-20T00:00:00.000Z"
      confidence: 100
      tags: [botnet-c2, "malware:Emotet", "port:443", "status:online"]
      table: feodo_tracker
      matched_field: dst_ip
      matched_value: 198.51.100.23
```

> **Note** The feed parsers are tested against hand-written samples in each feed's
> documented format, through a fake transport. They were not run against the live feeds.
> A publisher can change a format; when a refresh finds nothing it can read, the table
> keeps the rows it had until they expire.

## Built-in feeds

Trailgrep defines a feed only when the publisher's terms allow anyone to use the data,
including commercially. Each definition records the license and where it is stated, and
`refresh` copies both into the table's metadata. The terms were read on 2026-12-24.
Publishers change their terms, so read them again before you rely on a feed.

| Feed | Contents | License | Terms | Refresh | Delisted rows expire after |
|---|---|---|---|---|---|
| `feodo_tracker` | abuse.ch Feodo Tracker: addresses of botnet command-and-control servers | CC0 | `https://abuse.ch/terms-of-use/`, section 3.4 | Hourly | 30 days |
| `tor_exit_nodes` | Tor Project: addresses of Tor exit relays | CC0 | `https://metrics.torproject.org/about.html` | Hourly | 7 days |
| `cisa_kev` | CISA Known Exploited Vulnerabilities catalog: CVE ids | CC0 1.0 | `https://www.cisa.gov/sites/default/files/licenses/kev/license.txt` | Daily | Never |

Not every listed address is malicious. A Tor exit address tells you that traffic came
through Tor, which is a fact to weigh, not a verdict. `cisa_kev` lists CVE ids, so it
matches fields that hold CVE ids, such as the findings of a vulnerability scanner.

### Feeds that are not built in

abuse.ch URLhaus and ThreatFox are not built in. Their downloads need an account key,
and we could not confirm terms that let every user of Trailgrep use the data, including
commercially, without an agreement of their own. If your use is covered by their terms,
define the feed yourself as a `csv` feed, as the next section shows, with your key in an
environment variable.

## Define your own feed

A feed definition is an object. `Feed.from_dict` refuses keys it does not know.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Identifies the feed. Letters, digits, `_` and `-` |
| `url` | required | An `https` URL, or an `http` one when `allow_http` is set. For `taxii` the API root, for `misp` the feed's base URL |
| `format` | required | `plain`, `csv`, `misp`, `stix` or `taxii` |
| `table` | same as `name` | The lookup table to write |
| `source` | same as `name` | Written to the `source` column of every row |
| `title` | same as `name` | Becomes the table's description |
| `licence`, `terms_url` | empty | The terms the data is published under and where they are stated |
| `interval_seconds` | `3600` | How often the feed is due |
| `expire_after_seconds` | `2592000` | When a delisted row is dropped. `null` keeps delisted rows forever |
| `max_age_seconds` | none | Also drop listed rows whose `last_seen` is older than this |
| `headers` | none | Extra request headers |
| `username`, `password` | none | HTTP basic authentication |
| `bearer_token` | none | An `Authorization: Bearer` header |
| `options` | none | Settings of the format, below |
| `allow_http` | `false` | Fetch over plain http. Without it only https is fetched |
| `allow_private` | `false` | Fetch from an address on your own network, such as a MISP or TAXII server there. Without it a private, loopback or link-local address and a local name are refused. The metadata address of a cloud is refused whatever is set |

`${NAME}` in the URL, a header value, the user name, the password or the token is
replaced by the environment variable `NAME` when the feed is fetched. Keep secrets
there, not in the definition. Only a variable that a
[secret reference](../admin/secrets.md) `env:NAME` may read is read: by default a name
that starts with `TRAILGREP_SECRET_`. Another name, or a variable that is not set, makes
the refresh fail before anything is sent. `refresh`, `refresh_due` and `fetch` take
`secrets`, a function from a name to its value, when another rule is to decide.

| Format | Reads | Options |
|---|---|---|
| `plain` | One indicator per line. Comments (`#`, `;`, `//`) are skipped. A hosts-file line gives the name, not the address | `default_type`, `tags` |
| `csv` | A CSV file whose columns you name | `mapping` (required), `columns`, `delimiter`, `comment`, `default_type`, `type_map`, `tags` |
| `misp` | A MISP feed: `manifest.json` and one JSON file per event | `max_events` (50), `only_ids` (true: only attributes flagged for detection) |
| `stix` | A STIX 2.1 bundle | none |
| `taxii` | A collection on a TAXII 2.1 server | `collection` (required: id or title), `page_size` (1000), `max_pages` (200), `added_after`, `incremental` |

For `csv`, `mapping` says which column holds what: `indicator` (required), `type`,
`first_seen`, `last_seen`, `confidence`, and `tags`, a list of columns that each add a
`column:value` tag. `columns` names the columns of a file without a header row.
`type_map` turns the feed's own type names into the ones below.

The kind of an indicator is worked out from how it is written: an address is an `ip`, a
network a `cidr`, 64 hex characters a `sha256`. The types are `ip`, `cidr`, `domain`,
`url`, `md5`, `sha1`, `sha256`, `sha512`, `email` and `cve`. Defanged text such as
`hxxp://bad[.]example[.]com` is read as the real value. A value that is none of these is
skipped.

This example defines a plain feed with a key in a header and refreshes it three times.
The second fetch no longer lists two indicators. They are kept, because they were seen
less than a day ago, and they expire at the third fetch:

```python
import os

from trailgrep.enrich.tables import LookupTableStore
from trailgrep.enrich.threatintel import Feed, Response, refresh

feed = Feed.from_dict({
    "name": "partner_blocklist",
    "url": "https://feeds.example.com/blocklist.txt",
    "format": "plain",
    "source": "Example partner",
    "licence": "Private agreement with Example partner",
    "terms_url": "https://feeds.example.com/terms",
    "interval_seconds": 3600,
    "expire_after_seconds": 86400,
    "headers": {"Auth-Key": "${TRAILGREP_SECRET_PARTNER_KEY}"},
})
os.environ["TRAILGREP_SECRET_PARTNER_KEY"] = "example-key"
store = LookupTableStore("lookups")
bodies = {
    "2026-12-20T10:00:00Z": b"198.51.100.23\n203.0.113.0/24\nbad.example.com\n",
    "2026-12-20T22:00:00Z": b"198.51.100.23\n",
    "2026-12-21T12:00:00Z": b"198.51.100.23\n",
}
for now in sorted(bodies):
    def transport(request, body=bodies[now]):
        assert request.headers["Auth-Key"] == "example-key"
        return Response(200, body)

    result = refresh(feed, transport=transport, now=now, store=store)
    print(now, "added", result.added, "kept", result.kept, "expired", result.expired,
          "total", result.total)
print(feed.to_dict()["headers"])
print([row["indicator"] + " " + row["type"] for row in store.get("partner_blocklist").rows()])
```

```text
2026-12-20T10:00:00Z added 3 kept 0 expired 0 total 3
2026-12-20T22:00:00Z added 0 kept 2 expired 0 total 3
2026-12-21T12:00:00Z added 0 kept 0 expired 2 total 1
{'Auth-Key': '${TRAILGREP_SECRET_PARTNER_KEY}'}
['198.51.100.23 ip']
```

### STIX and TAXII

From a STIX 2.1 indicator, Trailgrep takes the plain values that its pattern names: IPv4
and IPv6 addresses and networks, domain names, URLs, email addresses and file hashes,
compared with `=`, `IN` or `ISSUBSET`. It does not evaluate the pattern. `AND`,
`FOLLOWEDBY`, `MATCHES`, `LIKE` and time qualifiers are not interpreted, so an indicator
that means "this hash and that file name" contributes its hash on its own. Revoked
indicators, indicators past `valid_until` and patterns in other pattern languages are
skipped.

The TAXII client reads one collection of a TAXII 2.1 API root with paging. With
`incremental: true` it asks only for objects added since the last refresh. It was tested
against a fake server written from the TAXII 2.1 specification, not against a vendor's
server.

## Keep feeds fresh

| Call | What it does |
|---|---|
| `refresh(feed, transport, now, store)` | Fetches one feed and writes its table. `feed` is a `Feed` or the name of a built-in one |
| `is_due(feed, store, now)` | True when the feed was never fetched or its interval has passed |
| `refresh_due(feeds, transport, now, store)` | Refreshes every feed that is due. One failing feed does not stop the others |

How a refresh treats the table:

- The table is replaced atomically, and only after the whole feed was read. A failed
  fetch raises `FeedError` and changes nothing.
- A listed indicator keeps its earliest `first_seen`. Its `last_seen` is the feed's, or
  the time of the refresh when the feed gives none.
- An indicator that the feed no longer lists stays until its `last_seen` is older than
  `expire_after_seconds`.
- A server that answers "not modified" to the `ETag` of the last fetch leaves the table
  as it is.
- A feed never writes to a table that it did not create.
- Running steps pick up the new table within about 30 seconds.

The server refreshes feeds by itself when the setting `threat_feeds` names them: `all`
for the built-in feeds, or a list of built-in names and feed definitions. The scheduler
of the connections service asks every 5 minutes whether a feed is due and calls
`refresh_due`, so each feed is fetched when its own interval has passed. A feed that
fails is logged and tried again. In the environment the setting is
`TRAILGREP_THREAT_FEEDS`, with names separated by commas; feed definitions go in the
configuration file. See [Server configuration](../operations/configuration.md) for how
settings are given.

> **Note** Without `threat_feeds` nothing is refreshed. The scheduled refresh is covered
> by tests with a fake transport; it was not run against the live feeds. To refresh a
> feed by hand, call `refresh_due` yourself with the same data directory as the server:

```python
# Not run by the tests: needs network access to the feed publishers.
from trailgrep.enrich.threatintel import FEEDS, FeedError, refresh_due

for name, result in refresh_due(FEEDS.values()).items():
    if isinstance(result, FeedError):
        print(name, "failed:", result)
    else:
        print(name, result.total, "indicators")
```

## Feeds on a running server

On a running server you do not call these functions. You manage feeds through the API
and the command line, and [Threat feeds](../ingestion/threat-feeds.md) is the page for
that:

| Route | What it does |
|---|---|
| `GET /v1/threat-feeds` | Lists the feeds and the presets |
| `POST /v1/threat-feeds` | Adds a preset or a feed of your own |
| `POST /v1/threat-feeds/test` | Fetches and parses a draft once. Saves nothing |
| `GET`, `PUT`, `DELETE /v1/threat-feeds/{id}` | Reads or changes one feed, or stops fetching it. Its lookup table stays |
| `POST /v1/threat-feeds/{id}/refresh` | Fetches the feed now, whether it is due or not |

Reading needs the permission `lookups:read`, everything else `lookups:write`. The
command line has the same six actions as `trailgrep feeds list`, `show`, `add`, `refresh`,
`test` and `remove`.

- **Three presets.** The three built-in feeds above, `feodo_tracker`, `tor_exit_nodes`
  and `cisa_kev`, are offered as presets. `POST /v1/threat-feeds` with
  `{"preset": "cisa_kev"}` turns one on. A preset takes only a schedule of its own.
- **Where a feed may be fetched from.** `allow_http` and `allow_private` are settings
  of one feed, both `false` unless you set them. Without them the server fetches a
  feed only over https and never from an address on a private network. Setting either
  one through the API needs the permission `settings:write` as well.
- **A refresh checks the past.** When a refresh adds indicators, the rule engine
  checks the past 30 days against the active and staging rules that read the feed's
  table. The check reports what it finds and opens no alerts. The settings
  `detect_threat_intel_hunt`, `detect_threat_intel_hunt_days` and
  `detect_threat_intel_open_alerts` change that; see
  [Check past data against your rules](../detections/retro-hunt.md). A refresh that
  adds nothing starts no check, and neither does a table you upload by hand.

## The table

| Column | Contents |
|---|---|
| `indicator` | The value: an address, a network, a domain, a URL, a hash, an email address or a CVE id |
| `type` | `ip`, `cidr`, `domain`, `url`, `md5`, `sha1`, `sha256`, `sha512`, `email` or `cve` |
| `source` | Who published it |
| `first_seen`, `last_seen` | RFC 3339 times in UTC |
| `confidence` | 0 to 100, or empty when the feed does not say |
| `tags` | Short labels separated by commas, such as `malware:Emotet` |

The table is a CSV [lookup table](lookup-tables.md) keyed by `indicator` with key type
`cidr`: an address matches a listed network that holds it, and other values match as
text, ignoring case. You can upload a table with these columns yourself and use it the
same way.

## The `threat_intel` step

| Option | Default | Meaning |
|---|---|---|
| `tables` or `table` | required | The indicator tables to match against |
| `fields` | required | The event fields to check. Every value inside a list or object is checked, up to 64 per field |
| `target` | `threat` | The object that receives `indicator` and `enrichments` |
| `match_subdomains` | `false` | Also match the parent domains of a name: `login.bad.example.com` matches `bad.example.com` |
| `url_host` | `true` | For a URL, also match its host name |
| `min_confidence` | `0` | Ignore rows with a lower confidence. Rows without a confidence count as 100 |
| `types` | all | Only match rows of these types |
| `all_matches` | `false` | Also list every match under `enrichments`, up to 32 |

`threat.indicator` describes the match with the highest confidence, the first one when
equal. An event without a match is not changed. Matching is exact: a URL in a feed
matches the same URL, not a longer one.

```yaml
tables:
  intel:
    key_type: cidr
    csv: |
      indicator,type,source,first_seen,last_seen,confidence,tags
      203.0.113.0/24,cidr,Example blocklist,2026-11-01T00:00:00Z,2026-12-19T00:00:00Z,40,scanner
      bad.example.com,domain,Example blocklist,2026-12-10T00:00:00Z,2026-12-20T00:00:00Z,75,phishing
steps:
  - type: threat_intel
    tables: [intel]
    fields: [dst_ip, url]
    all_matches: true
    target: intel
input: {dst_ip: 203.0.113.9, url: "https://login.bad.example.com/reset"}
output:
  dst_ip: 203.0.113.9
  url: "https://login.bad.example.com/reset"
  intel:
    indicator:
      value: 203.0.113.0/24
      type: cidr
      source: Example blocklist
      first_seen: "2026-11-01T00:00:00Z"
      last_seen: "2026-12-19T00:00:00Z"
      confidence: 40
      tags: [scanner]
      table: intel
      matched_field: dst_ip
      matched_value: 203.0.113.9
    enrichments:
      - indicator:
          value: 203.0.113.0/24
          type: cidr
          source: Example blocklist
          first_seen: "2026-11-01T00:00:00Z"
          last_seen: "2026-12-19T00:00:00Z"
          confidence: 40
          tags: [scanner]
          table: intel
        matched: {atomic: 203.0.113.9, field: dst_ip}
```

The URL above does not match: its host is `login.bad.example.com`, and parent domains
are only tried with `match_subdomains: true`.

## Use the tables in a query

Events that were ingested before an indicator was listed are not marked. A query finds
them. An inner join with the table keeps the events whose `dst` is listed and adds the
table's columns:

```query
* | join type=inner lookuptable("feodo_tracker") on dst = indicator
```

The `lookup` stage adds the tags to every event and leaves the others as they are:

```query
* | lookup feodo_tracker indicator as dst output tags
```

Both queries are run over sample events by `tests/enrich/test_enrich_threatintel.py`.

## Limits

- Indicators are matched at ingest against the table as it is at that moment. Events are
  not marked again when a feed changes.
- A feed is limited to 5,000,000 indicators and a response to 512 MB. The table is held
  in memory by every ingest process that uses it.
- MISP support covers the feed format (a manifest and event files), not the MISP API.
- STIX patterns are read for their values, not evaluated.
