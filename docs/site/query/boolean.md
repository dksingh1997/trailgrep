---
title: Boolean logic
description: Combine search terms with and, or, not and parentheses, and know which term binds first.
order: 30
---

# Boolean logic

A filter is one or more terms combined with `and`, `or` and `not`. Use boolean logic to
say "this and that", "either of these" and "everything except". This page gives the rules
for how terms combine, because a filter that binds differently from what you meant still
runs and returns the wrong events.

## The shortest example

```trailgrep
eventName=ConsoleLogin (sourceIPAddress=203.0.113.50 or sourceIPAddress=203.0.113.77) not errorMessage:*
```

```result
2 events
_time                 userIdentity.type  sourceIPAddress  additionalEventData.MFAUsed
2026-12-20T11:00:05Z  Root               203.0.113.77     Yes
2026-12-20T09:03:05Z  IAMUser            203.0.113.50     No
```

## The three operators

| Operator | Meaning | Example |
|---|---|---|
| `and`, or just a space | Both terms are true | `bob StopLogging`, `bob and StopLogging` |
| `or` | At least one term is true | `eventName=StopLogging or eventName=DeleteTrail` |
| `not` | The next term is false | `not errorCode:*` |
| `-` or `!` directly before a term | The same as `not` | `-errorCode:*`, `!bob` |

The keywords are not case-sensitive. `AND`, `Or` and `NOT` work.

## Terms next to each other mean `and`

You rarely need to write `and`. These two queries are the same:

```trailgrep
bob StopLogging | count
```

```result
count
1
```

```trailgrep
bob and StopLogging | count
```

```result
count
1
```

## Precedence

`not` binds first, then `and`, then `or`. Parentheses override that.

| You write | It means |
|---|---|
| `a b or c` | `(a and b) or c` |
| `a or b c` | `a or (b and c)` |
| `not a b` | `(not a) and b` |
| `not a or b` | `(not a) or b` |
| `not (a or b)` | Neither `a` nor `b` |

### `or` is weaker than `and`

This query looks as if it asks for two event names from one address. It does not. The
address only applies to `ConsoleLogin`, so the `StopLogging` event from another address is
also returned.

```trailgrep
eventName=StopLogging or eventName=ConsoleLogin sourceIPAddress=203.0.113.77
```

```result
2 events
_time                 eventName     sourceIPAddress
2026-12-20T11:00:05Z  ConsoleLogin  203.0.113.77
2026-12-20T09:07:45Z  StopLogging   203.0.113.50
```

Put the alternatives in parentheses:

```trailgrep
(eventName=StopLogging or eventName=ConsoleLogin) sourceIPAddress=203.0.113.77
```

```result
1 event
_time                 eventName     sourceIPAddress
2026-12-20T11:00:05Z  ConsoleLogin  203.0.113.77
```

When the alternatives are values of one field, a group is shorter and cannot go wrong:

```trailgrep
eventName=(StopLogging ConsoleLogin) sourceIPAddress=203.0.113.77 | count
```

```result
count
1
```

### `not` applies to one term

`not` negates only the term that follows it.

```trailgrep
_index=cloudtrail not eventName=ConsoleLogin sourceIPAddress=203.0.113.50 | count
```

```result
count
6
```

That is "from this address, and not a console sign-in". To negate several terms together,
use parentheses:

```trailgrep
_index=cloudtrail not (eventName=ConsoleLogin sourceIPAddress=203.0.113.50) | count
```

```result
count
15
```

That is "everything except console sign-ins from this address".

`not (a or b)` is the same as `not a not b`:

```trailgrep
_index=cloudtrail not (eventName=ConsoleLogin or sourceIPAddress=203.0.113.50) | count
```

```result
count
7
```

```trailgrep
_index=cloudtrail not eventName=ConsoleLogin not sourceIPAddress=203.0.113.50 | count
```

```result
count
7
```

## `not` and missing fields

A term on a field that the event does not have is false. So `not` of that term is true.
`not errorCode=AccessDenied` matches every event without that error code, including all
events that have no `errorCode` at all, in every index.

```trailgrep
not errorCode=AccessDenied | count
```

```result
count
69
```

`field!=value` is a short form of `not field=value` and behaves the same way. To keep only
events that have the field, add `field:*`. See
[Filter on fields](fields.md#not-equal).

## Short forms of `not`: `-` and `!`

A `-` or a `!` that touches the term after it means `not`. The term can be a word, a
phrase in quotes, a field term or a group in parentheses. These three queries are the
same:

```trailgrep
_index=cloudtrail bob -StopLogging | count
```

```result
count
7
```

```trailgrep
_index=cloudtrail bob !StopLogging | count
```

```result
count
7
```

```trailgrep
_index=cloudtrail bob not StopLogging | count
```

```result
count
7
```

A field term and a group work the same way:

```trailgrep
_index=cloudtrail -eventName=ConsoleLogin -(bob or carol) | count
```

```result
count
6
```

The rules for the short forms:

- **The sign must touch the term.** `bob - StopLogging`, with spaces around the sign, is
  refused.
- **A sign inside a word is not an operator.** `aws-cli` searches for the words `aws` and
  `cli` next to each other. So does `bob!StopLogging` for its two words.
- **A sign after `=` or `:` belongs to the value.** `delta=-1` compares with minus one.
- **In quotes it is text.** `"-bob"` searches for the word `bob`.
- **`where` has only `not`.** In an expression `-x` is the negative of a number, and
  `!x` is refused.

## Things that look like operators but are not

- **`&&` and `||` are not operators.** A query that uses them is refused.
- **`and` and `or` inside a value group.** `field:(a or b)` is allowed and means the same
  as `field:(a b)`. `field:(a and b)` is refused. Write `field:a field:b`.
- **The words themselves.** To search for the word "and", "or" or "not", put it in
  quotes: `"not"`.

## `_index` is not a boolean term

`_index` chooses where to search before the filter runs. It may only stand at the top
level of the filter, joined with `and`. `_index=a or _index=b` and `not _index=a` are
refused. To search several indexes, list them: `_index=(okta github)`. Several `_index`
terms add up, they do not narrow each other.

```trailgrep
_index=okta _index=github | count
```

```result
count
20
```

## Boolean logic in `where`

The `where` stage has the same three operators with the same precedence, over
expressions. There `=` and `==` both test equality and text must be in quotes:

```trailgrep
_index=cloudtrail
| stats count() as calls, dc(eventName) as actions by userIdentity.userName
| where calls >= 3 and (actions > 2 or userIdentity.userName == "carol")
```

```result
userIdentity.userName  calls  actions
bob                    8      5
carol                  3      2
```

See the [`where` stage](pipeline.md#where).

## Limits

Parentheses, `not` chains and function calls can be nested 60 levels deep. A deeper query
is refused with "the query is nested too deeply".

## Related pages

- [Filter on fields](fields.md)
- [Limits and errors](errors.md)
