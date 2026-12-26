---
title: GeoIP
description: Add the country, city, coordinates and network owner of an IP address to events at ingest, using a GeoIP database that you download.
order: 6
---

# GeoIP

The `geoip` step looks up an IP address in a GeoIP database and adds where the address
is and which network announces it. Use it to see where logins come from, to alert on
countries you do not expect, and to group traffic by network owner. The lookup happens
once, at ingest, so queries and detection rules read plain fields.

Trailgrep does not include a GeoIP database. You download one, add it as a lookup table,
and name it in the step.

## The shortest example

The `geo` table in this example is a small MaxMind DB that the test builds with the
records shown under `mmdb`. With a real database, the step is the same.

```yaml
tables:
  geo:
    mmdb:
      203.0.113.0/24:
        country: {iso_code: AU, names: {en: Australia}}
        continent: {code: OC, names: {en: Oceania}}
        city: {names: {en: Sydney}}
        location: {latitude: -33.87, longitude: 151.21, time_zone: Australia/Sydney}
steps:
  - type: geoip
    table: geo
    field: client_ip
    target: client
input: {client_ip: 203.0.113.9}
output:
  client_ip: 203.0.113.9
  client:
    geo:
      country_iso_code: AU
      country_name: Australia
      continent_code: OC
      continent_name: Oceania
      city_name: Sydney
      location: {lat: -33.87, lon: 151.21}
      timezone: Australia/Sydney
```

## Get a database

These databases are free to download in the MaxMind DB (`.mmdb`) format. Each has its
own license, and the license applies to you, not to Trailgrep. The terms below were read on
2026-12-24. Read them yourself before you use a database, because they change.

| Database | What it has | License | What the license asks of you |
|---|---|---|---|
| DB-IP Lite: IP to City, IP to Country, IP to ASN | Country, city and coordinates, or AS number and name. Updated monthly | Creative Commons Attribution 4.0 | Credit DB-IP.com. On web pages that display or use results, link back to `https://db-ip.com` |
| IPinfo Lite | Country, continent, AS number, AS name and AS domain. No city | Creative Commons Attribution-ShareAlike 4.0 | Credit IPinfo with a link to its website. The download needs an account token |
| MaxMind GeoLite: City, Country, ASN | Country, region, city, coordinates, or AS number and organization | GeoLite End User License Agreement. This is not an open license | An account and a license key to download. Keep the data current: delete a database within 30 days of a newer release. Follow MaxMind's attribution and redistribution terms |

Where to find them and their terms:

- DB-IP Lite: `https://db-ip.com/db/download/ip-to-city-lite` and
  `https://db-ip.com/db/download/ip-to-asn-lite`
- IPinfo Lite: `https://ipinfo.io/developers/ipinfo-lite-database`
- MaxMind GeoLite: `https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/`

The free databases are less precise than the paid ones from the same publishers,
especially for cities. Treat a city as a hint.

## Add the database as a lookup table

Put the file in the lookup table store under a name. A MaxMind DB is recognized by its
content.

```python
# Not run by the tests: needs a database file that you download.
from trailgrep.enrich.tables import LookupTableStore

store = LookupTableStore("/var/lib/trailgrep/lookups")
info = store.put("geo", "/tmp/dbip-city-lite.mmdb", description="DB-IP City Lite, CC BY 4.0")
print(info.kind, info.size)
```

To update the database, `put` the new file under the same name. The replacement is
atomic, and running steps use the new file within about 30 seconds. See
[Lookup tables](lookup-tables.md) for where the store is and how replacement works.

A database file can be at most 200 MB with the default store settings. The reader keeps
the whole file in memory: 5 to 10 MB for the free country and ASN databases, 60 to
130 MB for the city ones, in every ingest process that uses it.

## Options

| Option | Default | Meaning |
|---|---|---|
| `table` or `tables` | | The lookup tables to read, by name |
| `path` or `paths` | | Database files to read by path instead. Not allowed in rules saved through the API |
| `field` and `target` | | One address field, and the object that receives `geo` and `as` |
| `fields` | `ecs.source.ip` to `ecs.source`, `ecs.destination.ip` to `ecs.destination` | Several at once: a mapping from address field to target object |
| `skip_private` | `true` | Do not look up private and reserved addresses |
| `cache_size` | `10000` | How many addresses to remember. `0` turns the cache off |
| `overwrite` | `false` | Replace `geo` and `as` fields that the event already has |
| `language` | `en` | The language of place names, when the database has several |

When the address field holds a list, the first text element is used. A value that is not
an IP address, and an address that the database does not have, leave the event unchanged.

### What the step writes

| Field under the target | Contents |
|---|---|
| `geo.country_iso_code`, `geo.country_name` | Two-letter country code and name |
| `geo.continent_code`, `geo.continent_name` | Continent code and name |
| `geo.region_iso_code`, `geo.region_name` | First-level subdivision, such as `AU-NSW` and its name |
| `geo.city_name`, `geo.postal_code` | City and postal code |
| `geo.location` | An object with `lat` and `lon` |
| `geo.timezone` | Time zone name |
| `as.number`, `as.organization.name` | AS number and the organization that holds it |

A field is written only when the database has it. The names follow the Elastic Common
Schema, so with the default `fields` the result lands in `ecs.source.geo`,
`ecs.source.as`, `ecs.destination.geo` and `ecs.destination.as`.

### Several databases

City and ASN data usually come as two files. Name both, and the step merges what they
know about an address. When two tables give the same field, the first table wins.

```yaml
tables:
  city:
    mmdb:
      203.0.113.0/24:
        country: {iso_code: AU, names: {en: Australia}}
        city: {names: {en: Sydney}}
  asn:
    mmdb:
      203.0.113.0/24:
        autonomous_system_number: 64500
        autonomous_system_organization: Example Transit
steps:
  - type: geoip
    tables: [city, asn]
    field: client_ip
    target: client
input: {client_ip: 203.0.113.9}
output:
  client_ip: 203.0.113.9
  client:
    geo:
      country_iso_code: AU
      country_name: Australia
      city_name: Sydney
    as:
      number: 64500
      organization: {name: Example Transit}
```

### Record layouts

The step reads two layouts and works out which one a record has:

- The MaxMind layout, used by GeoLite and DB-IP: `country.iso_code`, `country.names.en`,
  `subdivisions`, `city.names.en`, `location.latitude`, `location.longitude`,
  `location.time_zone`, `postal.code`, `autonomous_system_number`,
  `autonomous_system_organization`.
- A flat layout, used by IPinfo: `country_code`, `country`, `continent_code`,
  `continent`, `asn` (with or without the `AS` prefix), `as_name`.

The flat layout also works for a CSV or JSON lines lookup table with key type `cidr`, so
you can describe your own networks without a MaxMind DB:

```yaml
tables:
  ranges:
    key_type: cidr
    csv: |
      network,country_code,country,asn,as_name
      203.0.113.0/24,AU,Australia,AS64500,Example Transit
      2001:db8::/32,NL,Netherlands,AS64501,Example Hosting
steps:
  - type: geoip
    table: ranges
    fields: {src: source, dst: destination}
inputs:
  - {src: 203.0.113.9, dst: "2001:db8::7"}
  - {src: 192.168.1.5, dst: 192.0.2.1}
outputs:
  - src: 203.0.113.9
    dst: "2001:db8::7"
    source:
      geo: {country_iso_code: AU, country_name: Australia}
      as:
        number: 64500
        organization: {name: Example Transit}
    destination:
      geo: {country_iso_code: NL, country_name: Netherlands}
      as:
        number: 64501
        organization: {name: Example Hosting}
  - {src: 192.168.1.5, dst: 192.0.2.1}
```

Fields of other layouts are not mapped. Use the [`lookup` step](steps.md#lookup) with the
same table to copy any field of a record as it is.

## Private and reserved addresses

With `skip_private`, the step does not look up addresses that cannot be on the public
internet: private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`),
loopback, link-local, carrier-grade NAT (`100.64.0.0/10`), multicast and the other
reserved ranges. A public database has nothing useful for them, and skipping them is
cheaper than a lookup.

The documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`) are looked up, because examples and tests use them in place of public
addresses.

## Cost per event

Most events come from few addresses, so the step remembers the result for the most
recently used addresses, 10,000 by default. The cache is emptied when a database is
replaced.

These numbers are from `tests/enrich/test_enrich_bench.py` on the machine described in
[Performance](performance.md), with a synthetic database of 8,512 networks:

| Case | Time per event |
|---|---|
| Address in the cache | 2.7 to 3.2 microseconds |
| IPv4 address looked up in the database, cache off | 19.4 microseconds |
| IPv6 address looked up in the database, cache off | 33.6 microseconds |
| Address that the database does not have, cache off | 5.1 microseconds |
| Private address, skipped | 1.7 microseconds |
| Event without an address | 0.3 microseconds |

A lookup in a real city database walks a deeper tree and decodes a larger record, so
expect an uncached lookup there to cost more than these numbers.

## Errors

A step is checked when the index rule is saved:

```yaml
steps:
  - type: geoip
    field: src
    target: source
error: "step 1 (geoip): give 'table' (an MMDB lookup table) or 'path' (an .mmdb file); Trailgrep does not ship a GeoIP database"
```

```yaml
tables:
  users:
    csv: |
      login,team
      alice,payments
steps:
  - type: geoip
    table: users
    field: src
    target: source
error: "step 1 (geoip): lookup table users is not keyed by network: a geoip step needs an MMDB table or a table with key type cidr"
```

## Limits

- The reader is written in Python from the published MaxMind DB format, version 2, with
  record sizes of 24, 28 and 32 bits. It was tested against files that the tests write,
  including IPv4 addresses stored inside an IPv6 tree. It was not tested against the
  publishers' own files.
- The accuracy of the result is the accuracy of the database. An address behind a VPN, a
  proxy or a mobile carrier is located where its network is registered.
- Events are enriched with the database as it is at ingest. Events that are already
  stored do not change when you update the database.
