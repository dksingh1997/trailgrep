---
title: Lookups and enrichment
description: Use lookup tables in a query to add columns, to filter by a list and to join, with the matching rules and the tables that ship with Trailgrep.
order: 81
---

# Lookups and enrichment

A lookup table is a small table of your own data: the people in your company, your
networks, a list of addresses you do not trust. A query can use a table to add columns to
its rows, to keep only the events whose value is in the table, or to drop them. The
stored events do not change.

The shortest example adds each person's team and manager to the Okta sign-ins:

```trailgrep
_index=okta eventType=user.session.start
| lookup employees email as actor.alternateId output team, manager
| stats count() as logins by actor.alternateId, team, manager
```

```result
actor.alternateId  team      manager  logins
alice@example.com  platform  dana     2
bob@example.com    finance   erin     3
carol@example.com  platform  dana     1
```

This page covers tables in queries. To create, upload and refresh tables, and to enrich
events while they are ingested, see [Lookup tables](../transform/lookup-tables.md).

## The tables on this page

The examples use four tables. Every value in a table is text.

| Table | Key column | Key type | Other columns |
|---|---|---|---|
| `employees` | `user` | `exact` | `email`, `team`, `manager` |
| `networks` | `cidr` | `cidr` | `site`, `owner` |
| `threat_ips` | `ip` | `cidr` | `list`, `first_seen` |
| `admin_actions` | `eventName` | `exact` | `risk` |

`networks` holds `198.51.100.0/24` (the office), `198.51.100.20/32` (the build host) and
`10.0.0.0/8`. `threat_ips` holds the address `203.0.113.50` and the network
`203.0.113.80/31`.

## Three ways to use a table

| You write | It does |
|---|---|
| `\| lookup <table> <key> ...` | Adds columns from the table to each row. Keeps every row |
| `<field> in lookuptable("<table>")` | A filter term: keeps the events whose value is in the table |
| `\| join type=inner lookuptable("<table>") on ...` | Adds columns and keeps only the rows with a match. `type=anti` keeps only the rows without one |

## Add columns with `lookup`

```text
lookup <table> <key> [as <column>] [output <column>, ...]
```

`<key>` is a column of the table. The stage takes the value of the same-named column in
each row, finds the table row with that key, and adds the table's other columns:

```trailgrep
_index=cloudtrail eventSource=iam.amazonaws.com
| lookup admin_actions eventName
| table eventName, userIdentity.userName, risk
```

```result
eventName         userIdentity.userName  risk
AttachUserPolicy  bob                    high
CreateAccessKey   bob                    medium
```

### Match on a column with another name

When your column has a different name from the table's, name it after `as`. Read it as
"the table's `user` is my `actor`":

```trailgrep
_index=github
| lookup employees user as actor output team
| eval team = coalesce(team, "not an employee")
| stats count() as actions by actor, team
```

```result
actor    team             actions
alice    platform         1
bob      finance          3
mallory  not an employee  3
svc-ci   not an employee  1
```

A row without a match is kept and gets no new columns. `coalesce` fills the gap here.

### Choose the columns to add

`output` lists the table columns you want. Without it you get every column except the
key:

```trailgrep
_index=network _type=nginx:access
| lookup threat_ips ip as remote_addr
| where list:*
| stats count() as requests by remote_addr, list, first_seen
```

```result
remote_addr   list      first_seen  requests
203.0.113.80  scanners  2026-11-12  3
```

`where list:*` keeps the rows that got a `list` column, so it keeps the matches only.
`where isnull(list)` keeps the rest.

An added column replaces a column of the same name in a row that has a match. A row
without a match keeps its own value:

```trailgrep
_index=cloudtrail eventName=ConsoleLogin
| eval team = "unknown"
| lookup employees user as userIdentity.userName output team
| stats count() as logins by userIdentity.type, team
```

```result
userIdentity.type  team      logins
IAMUser            finance   4
IAMUser            platform  1
Root               unknown   1
```

### Networks

A key in CIDR form matches every address inside the network. When several networks
contain the address, the most specific one wins. `198.51.100.20` is inside the office
network and is also the build host, and the build host's row is the one you get:

```trailgrep
_index=cloudtrail
| lookup networks cidr as sourceIPAddress output site, owner
| stats count() as calls by sourceIPAddress, site, owner
| sort sourceIPAddress
```

```result
sourceIPAddress  site    owner     calls
198.51.100.20    build   platform  4
198.51.100.7     office  it        1
198.51.100.9     office  it        3
```

The two addresses that are not in the table are missing from the result, because `stats`
leaves out rows that have no value for a `by` column. Fill the gap first to keep them:

```trailgrep
_index=cloudtrail
| stats count() as calls by sourceIPAddress
| lookup networks cidr as sourceIPAddress output site
| eval site = coalesce(site, "internet")
| stats sum(calls) as calls by site
```

```result
site      calls
build     4
internet  11
office    4
```

This query also shows the cheap order: count first, then look up. The table is consulted
once for each of the five addresses, not once for each of the 19 events, and the engine
does the counting.

### Look up by any column

The key you name does not have to be the table's key column. The first example on this
page finds people by `email`, and the key column of `employees` is `user`. The difference
is in how values are compared:

- On the key column, the table's key type applies: `exact` compares the text as it is,
  `ci` ignores case, `cidr` matches addresses inside networks.
- On any other column, the text is compared as it is, and a value in CIDR form matches
  the addresses inside it.

## Filter with `in lookuptable(...)`

`<field> in lookuptable("<table>")` is a filter term. It is true when the field's value
is in the first column of the table:

```trailgrep
_index=k8s sourceIPs in lookuptable("threat_ips")
| stats count() as calls by sourceIPs, verb, objectRef.resource
```

```result
sourceIPs     verb    objectRef.resource   calls
203.0.113.50  create  clusterrolebindings  1
203.0.113.50  create  pods                 1
203.0.113.50  get     secrets              1
203.0.113.50  list    secrets              1
203.0.113.80  get     secrets              1
```

`203.0.113.80` is not listed by itself. It matches because the table holds
`203.0.113.80/31`, and a value in CIDR form in the table matches every address inside
it.

To test against another column, name it:

```trailgrep
_index=okta not actor.alternateId in lookuptable("employees", "email")
| stats count() as events by actor.alternateId
```

```result
actor.alternateId  events
erin@example.com   1
```

`not` in front gives you the events whose value is not in the table. This is the usual
way to find activity from outside your own networks:

```trailgrep
_index=cloudtrail not sourceIPAddress in lookuptable("networks")
| stats count() as calls, dc(eventName) as actions by sourceIPAddress
```

```result
sourceIPAddress  calls  actions
203.0.113.50     10     6
203.0.113.77     1      1
```

Like every `not`, this also matches the events that have no `sourceIPAddress` at all.
See [Boolean logic](boolean.md).

> **Warning** Write `lookuptable("threat_ips")`, with the call. `sourceIPAddress in
> threat_ips` is not an error and is not a table test: it searches for the three words
> `sourceIPAddress`, `in` and `threat_ips`, and finds nothing.

A set from a table follows these rules:

- The table may hold at most 10,000 different values in that column. A bigger table is
  refused with an error. Use `join` for big tables.
- With up to 256 values, none of them a network, the engine does the test. With more
  values, or with any value in CIDR form, the gateway reads the events that have the
  field and tests them itself. See [Performance](performance.md).
- Naming a column that the table does not have is an error.
- A table with no rows gives an empty set. `in` then matches no event and `not ... in`
  matches every event. It is not an error.

## Join with a table

`join` takes `lookuptable("<table>")` where it takes any other table. An inner join keeps
only the rows that have a match and adds the table's columns to them:

```trailgrep
_index=cloudtrail
| join type=inner lookuptable("threat_ips") on sourceIPAddress = ip
| stats count() as calls by sourceIPAddress, list
```

```result
sourceIPAddress  list       calls
203.0.113.50     known-bad  10
```

An anti join keeps only the rows without a match and adds nothing:

```trailgrep
_index=cloudtrail
| join type=anti lookuptable("employees") on userIdentity.userName = user
| stats count() as calls by userIdentity.type
```

```result
userIdentity.type  calls
AssumedRole        4
IAMUser            2
Root               1
```

`prefix` puts the added columns under a name of your choice, so that they cannot replace
your own:

```trailgrep
_index=cloudtrail
| stats count() as calls by sourceIPAddress
| join lookuptable("threat_ips") on sourceIPAddress = ip prefix intel
| sort -calls
```

```result
sourceIPAddress  calls  intel.list  intel.first_seen
203.0.113.50     10     known-bad   2026-12-01
198.51.100.20    4      null        null
198.51.100.9     3      null        null
198.51.100.7     1      null        null
203.0.113.77     1      null        null
```

Choose between the two stages like this:

| You want | Use |
|---|---|
| To add some columns of the table and keep every row | `lookup` with `output` |
| To keep only rows that are in the table, or only rows that are not | `join type=inner` or `join type=anti` |
| To keep added columns apart from your own | `join` with `prefix` |
| To filter before anything is read into memory | `in lookuptable(...)` in the filter |

The filter form is the fastest when the table is small, because the engine drops the
other events. `join` and `lookup` run in the gateway over the rows that reach them. See
[Joins, subqueries and let](joins.md) for joins against query results.

## How keys are compared

- Values are compared as text. A number in an event matches the same number in the
  table: port `443` finds the row whose key is the text `443`.
- Case matters unless the table's key type is `ci`. The `employees` table is `exact`, so
  `BOB` does not find `bob`:

```trailgrep
_index=github
| eval who = upper(actor)
| lookup employees user as who output team
| where team:*
| count
```

```result
count
0
```

- When the row's column holds several values, the first one is used.
- When several table rows have the same key, the first row in the table is used. One key
  gives one row.
- Columns added by a lookup are text. Convert with `tonumber` before you calculate.

> **Warning** A key that is not a column of the table is not an error. Nothing matches,
> and the rows come back without new columns. An `output` column that the table does not
> have gives an empty column. Check the spelling of both when a lookup adds nothing.

## Tables that ship with Trailgrep

These tables are always there. A table that you upload with the same name takes the
place of the shipped one.

| Table | Key column | Key type | Rows | Other columns |
|---|---|---|---|---|
| `common_ports` | `port` | `exact` | 95 | `transport`, `service`, `description`, `registered` |
| `private_ip_ranges` | `cidr` | `cidr` | 43 | `name`, `category`, `reference` |
| `aws_denied_error_codes` | `error_code` | `exact` | 20 | `category`, `meaning` |
| `country_codes` | `code` | `ci` | 249 | `name`, `alpha3`, `region` |
| `attack_tactics` | `tactic_id` | `ci` | 14 | `name`, `shortname`, `order`, `url` |
| `cloud_ip_ranges` | `cidr` | `cidr` | 0 | `provider`, `service`, `region`, `published` |

`cloud_ip_ranges` ships empty. It has the columns that the cloud range loaders fill.

Name the service behind each destination port:

```trailgrep
_index=network _type=aws:vpcflow
| lookup common_ports port as dstport output service
| stats count() as flows, sum(bytes) as bytes by dstport, service
| sort dstport
```

```result
dstport  service        flows  bytes
22       ssh            1      180
53       domain         1      160
443      https          2      5804200
3389     ms-wbt-server  1      180
5432     postgresql     2      96180
```

Say what kind of address a flow goes to. The addresses used in documentation have their
own category:

```trailgrep
_index=network _type=aws:vpcflow
| lookup private_ip_ranges cidr as dstaddr output category
| stats count() as flows by dstaddr, category
| sort dstaddr
```

```result
dstaddr        category       flows
10.0.2.8       private        4
198.51.100.53  documentation  1
203.0.113.50   documentation  2
```

Group refused AWS calls by the reason they were refused:

```trailgrep
_index=cloudtrail errorCode=*
| lookup aws_denied_error_codes error_code as errorCode output category
| stats count() as calls by errorCode, category
```

```result
errorCode     category       calls
AccessDenied  authorization  2
```

Turn country codes into names. The key type is `ci`, so lower-case codes match too:

```trailgrep
_index=okta
| eval code = lower(client.geographicalContext.country)
| lookup country_codes code output name, region
| stats count() as events by code, name, region
```

```result
code  name           region    events
br    Brazil         Americas  2
nl    Netherlands    Europe    5
us    United States  Americas  5
```

## Limits

- A table that the query names and that does not exist is an error: `unknown lookup
  table`. See [Limits and errors](errors.md).
- One key gives one row. A lookup cannot turn one row into several.
- A set made from a table holds at most 10,000 values.
- `lookup` and `join` run in the gateway, in memory, over the rows that reach them.
  Filter and aggregate first when you can.
- A lookup in a query adds columns to the result only. To store the added fields with
  the event, enrich at ingest: see [Lookup tables](../transform/lookup-tables.md).
