---
title: Query syntax
description: Write filters with fields, values and wildcards.
order: 10
---
# Query syntax

Filters match **tokens**. See the [overview](index.md) and [exploring](exploring.md).

## Field terms

Use `field:value` to match a token inside a field.

```query
_type=aws:cloudtrail eventName:(CreateAccessKey CreateLoginProfile) not errorCode:*
| stats count() as n by userIdentity.arn
```

### Wildcards

A `*` matches any characters. Jump to [field terms](#field-terms).

## Field terms

The second heading with the same text gets its own id.

![Diagram of a query](../_assets/diagram.svg)
