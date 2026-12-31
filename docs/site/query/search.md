---
title: Search text and phrases
description: Find events by a word, a phrase or part of a word, and know exactly what a text search can and cannot match.
order: 10
---

# Search text and phrases

A text search finds events by the words in their values. Use it when you do not know which
field holds what you are looking for: an address, a user name, a hash, an error message.
When you do know the field, a [field filter](fields.md) is more precise.

## The shortest example

```trailgrep
svc-backup
```

```result
4 events
_time                 _type           eventName
2026-12-20T11:46:00Z  aws:cloudtrail  GetObject
2026-12-20T11:45:00Z  aws:cloudtrail  GetObject
2026-12-20T09:06:12Z  aws:cloudtrail  AttachUserPolicy
2026-12-20T09:05:30Z  aws:cloudtrail  CreateAccessKey
```

The word was found in four CloudTrail events, in different fields: the user who made the
call in two of them, a request parameter in the other two.

## How a text search works

When Trailgrep ingests an event it builds a hidden field named `_all`. It holds one entry for
each value in the event, whatever field the value is in. A term without a field name
searches `_all`.

Each value is cut into **tokens**:

1. The text is made lowercase.
2. A token is a run of letters and digits. Every other character ends a token. That
   includes space, `_`, `.`, `-`, `/`, `:` and `@`.

| Value | Tokens |
|---|---|
| `deploy_bot` | `deploy`, `bot` |
| `bob@example.com` | `bob`, `example`, `com` |
| `203.0.113.50` | `203`, `0`, `113`, `50` |
| `aws-cli/2.0.1 Python/3.11` | `aws`, `cli`, `2`, `0`, `1`, `python`, `3`, `11` |
| `AdministratorAccess` | `administratoraccess` |

A search term is cut into tokens the same way. The term matches an event when its tokens
appear **next to each other, in order, inside one value**.

So `svc-backup` is the tokens `svc` then `backup`. It finds the value `svc-backup` and
also `user/svc-backup`, because the two tokens are adjacent there.

```trailgrep
203.0.113.50 | stats count() by _type
```

```result
_type                count
aws:cloudtrail       10
aws:route53resolver  1
aws:vpcflow          2
crowdstrike:fdr      1
github:audit         6
k8s:audit            4
okta:system          5
```

## Case

Text search is not case-sensitive. `BOB`, `Bob` and `bob` find the same events.

```trailgrep
BOB | count
```

```result
count
23
```

To match case exactly, use `=` on a field: `userIdentity.userName=bob`.

## Several words

Words separated by spaces are separate terms joined with `and`. Each one can match in a
different field, in any order.

```trailgrep
bob StopLogging | count
```

```result
count
1
```

A `-` or a `!` directly in front of a word leaves out the events that have the word. It
is a short form of `not`. See [Boolean logic](boolean.md).

```trailgrep
_index=endpoint powershell -hidden | count
```

```result
count
2
```

> **Warning** A command-line option that you paste into the search box starts with a
> `-`. `-WindowStyle` finds the events that do not have the word. Put it in quotes,
> `"-WindowStyle"`, or name the field, `CommandLine:-WindowStyle`, to search for it.

## Phrases

Put text in double or single quotes to match it as one phrase. The tokens must be adjacent
and in order, inside one value.

```trailgrep
"failed authentication" | count
```

```result
count
3
```

The same words in the other order find nothing:

```trailgrep
"authentication failed" | count
```

```result
count
0
```

A phrase does not reach across two fields. The user `bob` and the address `203.0.113.50`
are in the same events, but in different values, so this finds nothing:

```trailgrep
"bob 203" | count
```

```result
count
0
```

Because punctuation only separates tokens, a quoted phrase and the original text match the
same values. `"deploy bot"` finds `deploy_bot`:

```trailgrep
"deploy bot" | count
```

```result
count
4
```

Use quotes whenever the text holds a space, a parenthesis, a pipe or a quote, and whenever
it holds `:` or `=` (see [Text with a colon](#text-with-a-colon-or-an-equals-sign)).

## Wildcards

In an unquoted word, `*` stands for any run of letters and digits inside one token, and
`?` stands for exactly one.

```trailgrep
admin* | stats count() by _type
```

```result
_type           count
aws:cloudtrail  1
github:audit    2
k8s:audit       1
nginx:access    3
okta:system     1
```

A wildcard works per token. `*voice` finds the token `invoice`:

```trailgrep
*voice | count
```

```result
count
2
```

A term with several tokens can have wildcards in each of them. A token that is only `*`
matches any one token, so this finds an object key in any month of 2026:

```trailgrep
2026/*/invoice.csv | count
```

```result
count
2
```

Part of a token never matches without a wildcard. The last token of `203.0.113.50` is
`50`, so `203.0.113.5` finds nothing and `203.0.113.5*` finds the address:

```trailgrep
203.0.113.5 | count
```

```result
count
0
```

```trailgrep
203.0.113.5* | count
```

```result
count
29
```

Inside quotes `*` and `?` are ordinary characters. They are punctuation, so they are
dropped like any other separator: `"svc*"` searches for the token `svc`.

> **Note** A wildcard at the start of a token (`*voice`) is slower than one at the end,
> because the engine cannot use the start of the token to narrow the search. A term that
> has several tokens and a wildcard is checked by reading the matching events. See
> [Performance](performance.md).

## Text search inside one field

`field:text` is the same search, limited to the values of one field.

```trailgrep
userAgent:aws-cli | count
```

```result
count
4
```

All the rules above hold: tokens, case, phrases (`userAgent:"cli/2.0"`) and wildcards
(`userAgent:aws-cl*`). [Filter on fields](fields.md) has the details and the difference
between `:` and `=`.

## Text with a colon or an equals sign

A word with `:` or `=` in it is read as `field:value` or `field=value`. That is not what
you want when the text itself holds one. This query looks for a field named `s3` and finds
nothing, without an error:

```trailgrep
s3:GetObject | count
```

```result
count
0
```

Quote the text to search for it:

```trailgrep
"s3:GetObject" | count
```

```result
count
1
```

The same applies to Windows paths such as `C:\Users\Public\lsass.dmp`. Words that start
with `arn:`, `urn:`, `http://`, `https://` or `s3://` are the exception. They are always
text, so you can paste an ARN or a URL as it is:

```trailgrep
arn:aws:iam::aws:policy/AdministratorAccess | count
```

```result
count
1
```

## Quotes and escapes

Inside quotes these escapes are understood. Any other backslash is kept as it is.

| Escape | Meaning |
|---|---|
| `\"`, `\'`, `` \` `` | The quote character |
| `\\` | A backslash |
| `\*`, `\/` | A star, a slash |
| `\n`, `\r`, `\t` | Newline, carriage return, tab |
| `\uXXXX` | The character with that code, four hexadecimal digits |

A raw string, `r"..."`, has no escapes at all. It is the easy way to write a Windows path
or a regular expression. If the text holds a double quote, use `r#"..."#` (up to four
`#`).

```trailgrep
r"C:\Users\Public\lsass.dmp" | count
```

```result
count
1
```

## Numbers and booleans

Numbers and booleans are searchable by their text form. `5242880` finds the event that
holds that number, and `true` finds events with a boolean `true` or the text `true`.

```trailgrep
5242880
```

```result
1 event
_time                 eventName  additionalEventData.bytesTransferredIn
2026-12-20T10:30:00Z  PutObject  5242880
```

To compare numbers (`>`, `<`), use a [field filter](fields.md#compare-numbers-and-text).

## Match everything

An empty filter, or `*` alone, matches every event in the time range.

```trailgrep
| count
```

```result
count
71
```

## What a text search cannot find

| You search for | Why it does not match | What to do |
|---|---|---|
| Part of a token, such as `aws-cl` or `203.0.113.5` | A term matches whole tokens | Add a wildcard: `aws-cl*` |
| A field name, such as `MFAUsed` | Only values are searched, never names | Test that the field exists: `additionalEventData.MFAUsed:*` |
| An event time, such as `2026-12-20` | `_time`, `_ingest_time`, `_id` and `_file` are left out of `_all` | Use the time range, or a filter on the field: `_id=...`, `_file=...` |
| Words from two different fields as one phrase | A phrase must be inside one value | Write two terms: `bob 203.0.113.50` |
| Text that is only punctuation, such as `"*"` or `--` | It has no token. The query is refused | Use `=` on a field: `requestParameters.bucketPolicy.Statement.Principal="*"` |
| A token of 255 bytes or more with `field:` | The engine does not index it | Search for its start without a field name, or use `field=`. See the note below |
| A letter without its accent, such as `cafe` for `café` | Text is lowercased, also outside ASCII, and nothing else is changed. Accents are kept | Search for the exact letters |

> **Note** Very long tokens, such as a base64 blob with no punctuation, are a special
> case. A token of 255 bytes or more is not indexed, and a search term that long is refused.
> For search without a field name, Trailgrep also stores every token over 200 bytes as
> consecutive 200-byte pieces, so searching for the first 200 characters of the token, or
> for a shorter start followed by `*`, finds the event. `field:` cannot find such a token,
> not even with a wildcard. `field=` can, with the whole value or with its start and a
> `*`, because Trailgrep then compares the stored values itself.

The first two rows, run against the example data:

```trailgrep
MFAUsed | count
```

```result
count
0
```

```trailgrep
additionalEventData.MFAUsed:* | count
```

```result
count
6
```

## Related pages

- [Filter on fields](fields.md)
- [Boolean logic](boolean.md)
- [Regular expressions and extraction](regex.md), for patterns that tokens and wildcards
  cannot express
