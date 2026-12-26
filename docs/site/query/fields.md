---
title: Filter on fields
description: Match events by the value of a field with equality, comparisons, ranges, existence tests, sets, network ranges, arrays and field wildcards.
order: 20
---

# Filter on fields

A field filter tests the value of one field. Use it when you know where the value is. It
is more precise than a [text search](search.md) and it is usually faster, because the
search engine can answer most field filters without reading the events.

## The shortest example

```trailgrep
eventName=StopLogging
```

```result
1 event
_time                 userIdentity.userName  sourceIPAddress
2026-12-20T09:07:45Z  bob                    203.0.113.50
```

## Field names

A field name is the path to a value in the event, with a dot between levels. The event

```json
{"userIdentity": {"type": "IAMUser", "userName": "bob"}, "eventName": "StopLogging"}
```

has the fields `userIdentity.type`, `userIdentity.userName` and `eventName`.

- Field names are case-sensitive. `eventname=StopLogging` finds nothing, without an error.
- A name is made of segments of letters, digits, `_` and `-`, joined by dots. Write a
  segment that has other characters in backticks:
  ``annotations.authorization.k8s.`io/decision`=forbid``.
- A key that itself holds dots is the same as nesting. The Kubernetes annotation
  `"authorization.k8s.io/decision"` under `annotations` is the path
  `annotations.authorization.k8s.io/decision`.
- Fields that Trailgrep adds start with an underscore: `_time`, `_type`, `_id`, `_file`,
  `_ingest_time`. `_index` is the index the event is in.
- Normalized fields start with `ecs.` and have the same name in every source:
  `ecs.source.ip`, `ecs.user.name`, `ecs.event.action`, `ecs.event.outcome`.

```trailgrep
annotations.authorization.k8s.`io/decision`=forbid
```

```result
1 event
_time                 user.username     objectRef.resource  responseStatus.code
2026-12-20T10:16:00Z  system:anonymous  secrets             403
```

## Operators

| Form | True when |
|---|---|
| `field=value` | The whole value equals `value`. Case-sensitive |
| `field!=value` | No value of the field equals `value`. Also true when the field is missing |
| `field:value` | The tokens of `value` appear next to each other, in order, inside the value. Not case-sensitive |
| `field:*` or `field=*` | The field exists |
| `field>value`, `>=`, `<`, `<=` | The value compares that way. Numbers compare as numbers |
| `field=10.0.0.0/8` | The value is an address inside that network |
| `field in (a, b, c)` | The whole value equals one of the listed values |
| `field in <table>` | The whole value is in a set from a subquery or a lookup table. See [Joins, subqueries and let](joins.md) |

`:` must touch the field name: `eventName:StopLogging` or `eventName: StopLogging`. The
other operators may have spaces on both sides: `status >= 500`.

## Equality: `=`

`=` compares the whole value, and case matters.

```trailgrep
userAgent="aws-cli/2.0.1 Python/3.11" | count
```

```result
count
4
```

Part of the value is not enough:

```trailgrep
userAgent=aws-cli/2.0.1 | count
```

```result
count
0
```

Quote a value that holds a space, a parenthesis, a pipe or a quote. A value may hold `:`
and `=` without quotes: `_type=aws:cloudtrail`.

### Wildcards with `=`

In an unquoted value, `*` matches any run of characters and `?` matches one character,
over the whole value and with case.

```trailgrep
userAgent=aws-cli* | count
```

```result
count
4
```

```trailgrep
eventName=*Login | count
```

```result
count
6
```

A value that ends in `*` and has no other wildcard is answered by the engine directly.
Any other pattern is answered by the engine when the field holds text with at most 1,000
different values, and by reading the events otherwise. A pattern on a field that holds
`true` and `false`, such as `readOnly=t*`, always reads the events. See
[Performance](performance.md).

### Numbers and booleans

A number in the event equals the same number in the query, with or without quotes.
`status=200` and `status="200"` find the same events. A boolean equals `true` or `false`.

```trailgrep
status=200 | count
```

```result
count
3
```

```trailgrep
readOnly=true | stats count() by eventName
```

```result
eventName          count
GetCallerIdentity  1
GetObject          2
GetSecretValue     2
ListBuckets        1
```

### Timestamps

A text value in RFC 3339 form, such as `2026-12-20T10:00:00.000Z`, is kept by the search
engine as a moment and comes back in UTC in its shortest form: `2026-12-20T10:00:00Z`.
`field=` compares moments, so any way of writing the same moment matches. See
[Timestamps in other fields](time.md#timestamps-in-other-fields) for the rules and for
one known limit on years far in the past or the future.

## Not equal: `!=`

`field!=value` means `not field=value`. It is true for events that do not have the field
at all, which is often more than you want:

```trailgrep
_index=github visibility!=public | count
```

```result
count
7
```

Seven of the eight GitHub events match, and six of them have no `visibility` field. Add
an existence test to keep only events that have the field:

```trailgrep
_index=github visibility:* visibility!=public
```

```result
1 event
_time                 action       repo                  visibility
2026-12-20T08:30:00Z  repo.create  example-org/payments  private
```

## Text inside a field: `:`

`field:value` is a [text search](search.md) inside one field: whole tokens, in order, any
case.

| Query | Matches the `userAgent` value `aws-cli/2.0.1 Python/3.11` |
|---|---|
| `userAgent:aws-cli` | Yes |
| `userAgent:"cli/2.0"` | Yes |
| `userAgent:AWS` | Yes. `:` ignores case |
| `userAgent:aws-cl` | No. `cl` is not a whole token |
| `userAgent:aws-cl*` | Yes |
| `userAgent=aws-cli/2.0.1` | No. It is not the whole value |
| `userAgent="aws-cli/2.0.1 Python/3.11"` | Yes |
| `userAgent=aws-cli*` | Yes |

```trailgrep
eventSource:secretsmanager errorMessage:"not authorized" | count
```

```result
count
2
```

A value with no letter or digit has no token, so `:` cannot search for it and the query is
refused. Use `=` for such values.

## The field exists

`field:*` is true when the event has the field with at least one value. `null`, empty
objects and empty arrays do not count as values.

```trailgrep
errorCode:* | stats count() by errorCode, eventName
```

```result
errorCode     eventName       count
AccessDenied  GetSecretValue  2
```

On a field that holds an object, `field:*` and `field=*` are true when any field below
it has a value. This finds the calls that carry request parameters of any kind:

```trailgrep
_index=cloudtrail requestParameters=* | stats count() by eventName | sort -count | head 3
```

```result
eventName         count
GetObject         2
GetSecretValue    2
AttachUserPolicy  1
```

`not field:*` finds events without the field:

```trailgrep
_index=k8s not objectRef.name:* | stats count() by verb, objectRef.resource
```

```result
verb  objectRef.resource  count
get   pods                1
get   secrets             1
list  secrets             1
```

## Compare numbers and text

`>`, `>=`, `<` and `<=` compare as numbers when the query value and the event value are
both numbers. Otherwise they compare as text, character by character.

```trailgrep
status>=500
```

```result
1 event
_time                 remote_addr   request_method  request_uri                          status
2026-12-20T09:15:04Z  203.0.113.80  POST            /login?user=admin%27%20OR%201%3D1--  500
```

```trailgrep
bytes>1000000 | table srcaddr, dstaddr, dstport, bytes
```

```result
srcaddr    dstaddr       dstport  bytes
10.0.1.15  203.0.113.50  443      5800000
```

Text comparison is useful for names in a range:

```trailgrep
eventName>=A eventName<D | stats count() by eventName
```

```result
eventName                      count
AttachUserPolicy               1
AuthorizeSecurityGroupIngress  1
ConsoleLogin                   6
CreateAccessKey                1
```

`_time` and `_ingest_time` compare as moments in time when the value is an RFC 3339 time.
See [Time ranges and time functions](time.md).

## Ranges

There is no special range syntax. Write two comparisons. Terms next to each other are
joined with `and`.

```trailgrep
status>=400 status<500 | stats count() by status
```

```result
status  count
400     1
401     1
```

## One of several values

A group in parentheses lists alternatives. `field:(a b c)` means
`field:a or field:b or field:c`. Commas between the values are optional. Groups work with
`:` and `=`.

```trailgrep
dstport=(22 3389) | stats count() by dstport, action
```

```result
dstport  action  count
22       REJECT  1
3389     REJECT  1
```

`in` with a list is another way to write `=` with a group:

```trailgrep
eventName in (CreateAccessKey, AttachUserPolicy, StopLogging) | stats count() by eventName
```

```result
eventName         count
AttachUserPolicy  1
CreateAccessKey   1
StopLogging       1
```

With `:` each alternative is a token search, and it may hold wildcards:

```trailgrep
eventName:(console* stop*) | count
```

```result
count
7
```

## Addresses and networks

A value in CIDR form matches every address inside the network. It works with `=` and `:`,
for IPv4 and IPv6.

```trailgrep
sourceIPAddress=203.0.113.0/24 | stats count() by sourceIPAddress
```

```result
sourceIPAddress  count
203.0.113.50     10
203.0.113.77     1
```

Combine two network tests to find traffic that leaves your network:

```trailgrep
srcaddr=10.0.0.0/8 dstaddr:* not dstaddr=10.0.0.0/8 | stats sum(bytes) as bytes by srcaddr, dstaddr
```

```result
srcaddr    dstaddr        bytes
10.0.1.15  203.0.113.50   5804200
10.0.2.8   198.51.100.53  160
```

Details:

- Host bits are ignored: `10.1.2.3/8` is the network `10.0.0.0/8`.
- A value that is not an address, such as a host name, never matches a network.
- A single address is an ordinary value: `sourceIPAddress=203.0.113.50`.
- The engine answers a network test when the field holds text with at most 1,000
  different addresses that could be in the network. Otherwise Trailgrep reads the events
  and tests them. See [Performance](performance.md).
- In `where` and `eval`, use the function `cidrmatch`. To match against a list of networks,
  use `in` with a lookup table. See [Lookups and enrichment](lookups.md).

> **Warning** Only a value without quotes is a network test. In quotes, a value in CIDR
> form is plain text. Use the quotes to find a field whose own value is the text of a
> network, such as the range in a firewall rule. Without them, `cidrIp=0.0.0.0/0` asks
> for an address inside that network, and the text `0.0.0.0/0` is not an address. With
> them, `sourceIPAddress="203.0.113.0/24"` finds nothing, because no address is equal to
> that text.

```trailgrep
requestParameters.ipPermissions.items.ipRanges.items.cidrIp="0.0.0.0/0"
```

```result
1 event
_time                 eventName                      requestParameters.groupId  requestParameters.ipPermissions.items.toPort
2026-12-20T10:12:30Z  AuthorizeSecurityGroupIngress  sg-0123456789abcdef0       22
```

## Arrays and nested objects

An array adds nothing to the path. Every element is a value of the same field, and a term
is true when **at least one** value satisfies it.

```json
{"user": {"username": "bob@example.com", "groups": ["example:engineers", "system:authenticated"]},
 "sourceIPs": ["203.0.113.50"]}
```

```trailgrep
user.groups=system:unauthenticated
```

```result
1 event
_time                 user.username     sourceIPs     objectRef.resource
2026-12-20T10:16:00Z  system:anonymous  203.0.113.80  secrets
```

An array of objects works the same way. In CloudTrail, `resources` is a list of objects
with `ARN` and `type`. `resources.ARN` holds the ARN of every element.

```trailgrep
resources.type="AWS::S3::Object" | table eventName, resources.ARN
```

```result
eventName  resources.ARN
PutObject  ["arn:aws:s3:::example-artifacts/build/1042.zip", "arn:aws:s3:::example-artifacts"]
```

> **Warning** Two terms on an array of objects are tested separately. They do not have to
> match the same element. This query asks for a container named `shell` and an image that
> holds `tcpdump`. It matches an event where the `shell` container runs another image and
> a second container runs `tcpdump`.

```trailgrep
requestObject.spec.containers.name=shell requestObject.spec.containers.image:tcpdump
```

```result
1 event
_time                 requestObject.spec.containers.name  requestObject.spec.containers.image
2026-12-20T10:50:00Z  ["shell", "sidecar"]                ["docker.io/library/alpine:3.20", "registry.example.com/tools/tcpdump:1.4"]
```

In a table, a field with several values is shown as a list. In `where`, `eval` and `sort`
a field with several values gives its first value. The functions `mvcount`, `mvjoin` and
`mvindex` see all of them. See [Scalar functions](functions.md#multiple-values).

## Field wildcards: `*` and `**`

A field name may hold wildcards. `*` matches any characters inside one segment of the
path. `**` matches any characters across segments. The term is true when any matching
field has a value that satisfies it.

| Pattern | Matches |
|---|---|
| `requestParameters.*` | Every field directly under `requestParameters` |
| `requestParameters.**` | Every field under `requestParameters`, at any depth |
| `*Name` | Every top-level field whose name ends in `Name` |
| `**Name` | Every field at any depth whose path ends in `Name` |
| `**.userName` | `userName` at any depth, the top level included. `**.` stands for zero or more segments |
| `userIdentity.**.userName` | `userName` anywhere under `userIdentity`, directly under it included |
| `*.userName` | `userName` exactly one level down |

`**.userName` finds a user name at any depth: who made the call, or whom it was about.

```trailgrep
**.userName=svc-backup | stats count() by eventName
```

```result
eventName         count
AttachUserPolicy  1
CreateAccessKey   1
GetObject         2
```

`requestParameters.*` is every field directly under `requestParameters`:

```trailgrep
requestParameters.*=svc-backup | count
```

```result
count
2
```

`*Name` is every top-level field whose name ends in `Name`:

```trailgrep
*Name=ConsoleLogin | count
```

```result
count
6
```

A field wildcard cannot be answered by the search engine. Trailgrep reads every event that
the rest of the filter matches and tests it. Always combine a field wildcard with another
term, such as `_index=` or `_type=`. Field wildcards work in the filter only, not in
stages. A field wildcard does not match `_index`, the name of the index that every
returned event carries.

## Choose indexes and source types

- `_index=name` chooses the indexes to search. It takes `*` wildcards and groups:
  `_index=cloud*`, `_index=(okta github)`. `@index=name` means the same. See
  [Indexes and built-in indexes](indexes.md).
- `_type=value` is the source type: `_type=aws:cloudtrail`. `_type=aws:*` matches every
  source type that starts with `aws:`. Use `=` with `_type`. The value is stored whole, so
  `_type:cloudtrail` has to read the events to check them.

```trailgrep
_type=aws:* | stats count() by _type
```

```result
_type                count
aws:cloudtrail       19
aws:route53resolver  5
aws:vpcflow          7
```

## Related pages

- [Search text and phrases](search.md)
- [Boolean logic](boolean.md)
- [Performance](performance.md), for which filters the engine answers alone
