---
title: Redaction
description: Keep passwords, tokens and personal data out of your indexes by masking, removing or tokenizing them at ingest.
order: 7
---

# Redaction

Logs carry things that should not be searchable by everyone who can query them:
passwords in URLs, access tokens in headers, card numbers in free text, email addresses
and IP addresses of customers. The `redact` step replaces such values while an event is
ingested, before it is stored. Redact at ingest, because a value that is already in an
index stays there until the data is deleted.

## The shortest example

List the fields that hold secrets. Each value is replaced by `[REDACTED]`.

```yaml
steps:
  - type: redact
    fields: [password, request.headers.authorization]
input:
  user: alice
  password: hunter2
  request:
    headers: {authorization: Bearer abcDEF123456, host: app.example.com}
output:
  user: alice
  password: "[REDACTED]"
  request:
    headers: {authorization: "[REDACTED]", host: app.example.com}
```

The [`redact` section of the step reference](steps.md#redact) lists every option.

## Choose a mode

| Mode | What it leaves | Use it when |
|---|---|---|
| `mask` | A fixed text, `[REDACTED]` by default | Nobody needs the value, but it helps to see that there was one |
| `remove` | Nothing. The field, or the matching text, is deleted | Even the presence of the value is not needed |
| `hmac` | A token: a keyed HMAC-SHA256 of the value, as hex | You need to count, group or join on the value without being able to read it |

### Mask

`keep_last` keeps the last characters of a value, never more than half of it, so that a
short value is not given away:

```yaml
steps:
  - type: redact
    fields: [card, pin]
    keep_last: 4
input: {card: "4111111111111111", pin: "1234"}
output: {card: "[REDACTED]1111", pin: "[REDACTED]34"}
```

A list or an object under a listed field keeps its shape, and every value inside it is
replaced, numbers included:

```yaml
steps:
  - type: redact
    fields: [user]
input:
  user: {name: alice, emails: [a@example.com, b@example.com], age: 41}
output:
  user: {name: "[REDACTED]", emails: ["[REDACTED]", "[REDACTED]"], age: "[REDACTED]"}
```

### Remove

```yaml
steps:
  - type: redact
    fields: [message]
    pattern: 'session=\w+;?\s*'
    mode: remove
input: {message: GET /a session=abc123; ok}
output: {message: GET /a ok}
```

### HMAC tokens

The same value always gives the same token, so you can still ask "how many distinct
users" and "which other events have this user". The token cannot be turned back into
the value. Unlike a plain hash, it also cannot be guessed by hashing candidate values,
unless the guesser has the key.

```yaml
steps:
  - type: redact
    fields: [user, peer]
    mode: hmac
    key_env: TRAILGREP_REDACT_KEY
    length: 16
inputs:
  - {user: alice@example.com, peer: alice@example.com}
  - {user: bob@example.com}
outputs:
  - {user: 841240d2a5b6654b, peer: 841240d2a5b6654b}
  - {user: 0f03a80a5bb45cb6}
```

The test runs this example with `TRAILGREP_REDACT_KEY` set to
`0123456789abcdef0123456789abcdef`. Use a random key of your own.

What to know about the key:

- Give it with `key_env`, the name of an environment variable of the ingest process.
  `key` puts the secret itself in the step, where everyone who can read the index rule
  can read it.
- It must be at least 16 bytes. The rule is refused when the variable is not set.
- Every ingest process needs the same key, or the same value gets different tokens.
- Changing the key changes every token. Tokens made with the old key no longer join with
  new ones.
- Anyone who has the key can test whether a token belongs to a value they guess. Keep the
  key away from the people the redaction is meant to keep the values from.
- `length` shortens the token to 16 to 64 hex characters. Sixteen characters are 64 bits,
  which is enough to keep distinct values apart in practice. `prefix` puts text in front,
  which helps you recognize tokens in results.

## Whole fields or matching text

Without a pattern, `redact` replaces the whole value of each field in `fields`.

With `patterns` (built-in) or `pattern` (your own regular expression), it replaces only
the text that matches, in the fields you list, or in every text value of the event when
you leave `fields` out.

```yaml
steps:
  - type: redact
    patterns: [email, ipv4, credit_card, us_ssn, aws_access_key, jwt, bearer_token, password]
    mask: "***"
input:
  a: mail alice@example.com from 198.51.100.7
  b: card 4111 1111 1111 1111, order 4111111111111112
  c: ssn 078-05-1120
  d: key AKIAIOSFODNN7EXAMPLE
  e: token eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl
  f: "Authorization: Bearer abcDEF123456"
  g: user=alice password=hunter2&next=/
  nested:
    list: [bob@example.org, 5]
output:
  a: mail *** from ***
  b: card ***, order 4111111111111112
  c: ssn ***
  d: key ***
  e: token ***
  f: "Authorization: Bearer ***"
  g: user=alice password=***&next=/
  nested:
    list: ["***", 5]
```

### Built-in patterns

| Name | Matches | Notes |
|---|---|---|
| `email` | Email addresses | The last label of the domain must be two or more letters |
| `ipv4` | IPv4 addresses | Not part of a longer dotted number such as a version |
| `credit_card` | 13 to 19 digits, with optional spaces or dashes | Only when the digits pass the Luhn check, which rules out most other numbers. The order number in the example does not pass |
| `us_ssn` | `ddd-dd-dddd` | Any number in this shape, valid or not |
| `aws_access_key` | `AKIA` or `ASIA` and 16 more capitals or digits | Access key ids. The secret key has no fixed shape; redact it by field |
| `jwt` | Three base64url parts separated by dots, the first two starting with `eyJ` | JSON Web Tokens |
| `bearer_token` | The token after `Bearer` | The word `Bearer` stays |
| `password` | The value after `password`, `passwd`, `pwd`, `secret`, `api_key` or `access_token`, followed by `=` or `:` | The name stays. The value ends at a space, quote, `&`, `,` or `;` |

The built-in patterns are written so that the time they take grows in proportion to the
length of the text, whatever the text holds. A test checks that for each of them.

### Your own patterns

`pattern` is a regular expression, or a list of them. When it has a capture group, only
group 1 is replaced and the rest of the match stays:

```yaml
steps:
  - type: redact
    fields: [message]
    pattern: 'ticket-(\d+)'
    mask: "#"
input: {message: see ticket-4521 and ticket-77}
output: {message: "see ticket-# and ticket-#"}
```

Patterns combine with `hmac`, which keeps free text readable and the values joinable:

```yaml
steps:
  - type: redact
    patterns: [email]
    mode: hmac
    key_env: TRAILGREP_REDACT_KEY
    length: 16
    prefix: email_
input: {message: login by alice@example.com failed}
output: {message: login by email_841240d2a5b6654b failed}
```

> **Warning** Your own patterns run on Python's backtracking engine, and no length limit
> applies to them in `redact`. A pattern such as `(\w+\s?)+$` can take very long on text
> built for it. Keep patterns simple, and start them with something specific.

## Put the steps in the right order

Parsing copies values. A secret that is in the raw text is also in the field that a
parse step makes of it, and a pattern that needs the name next to the value does not
match the parsed field, which holds the value alone. Cover both:

```yaml
steps:
  - type: parse_kv
    field: message
    target: kv
  - type: redact
    fields: [kv.password]
  - type: redact
    fields: [message]
    patterns: [password]
input: {message: user=alice password=hunter2}
output:
  message: "user=alice password=[REDACTED]"
  kv: {user: alice, password: "[REDACTED]"}
```

The source type's `normalize` step runs after your steps by default, so the values it
copies into `ecs` are already redacted. If you place `normalize` yourself, place it after
`redact`.

## `hash` is not redaction

The `hash` step writes a plain digest. Anyone can compute the SHA-256 of every IPv4
address, every phone number or a list of email addresses, and look the digest up. Use
`hash` for fingerprints and for shortening long values. Use `redact` with mode `hmac` to
hide a value.

## Errors

```yaml
steps:
  - type: redact
    fields: [user]
    mode: hmac
    key: short
error: "step 1 (redact): the hmac key must be at least 16 bytes long"
```

```yaml
steps:
  - type: redact
error: "step 1 (redact): give 'fields' to redact whole values, or 'pattern' / 'patterns' to redact matching text"
```

The value of the key never appears in an error message.

## Limits

- Redaction changes what is indexed. The file in your object storage that the event was
  read from still holds the original text. Restrict access to the bucket, or remove the
  data at the source.
- Patterns find what they describe and nothing else. A secret in an unexpected shape, a
  card number split over two fields, or a name in free text is not found. Prefer
  redacting known fields over hoping a pattern catches everything.
- Events that are already stored are not changed when you add a `redact` step.
- The object key in `_file` and the other reserved fields are not redacted.
- Tokens from `hmac` show which events share a value. That is their purpose, and it also
  means that a rare value can sometimes be recognized by its pattern of activity.
