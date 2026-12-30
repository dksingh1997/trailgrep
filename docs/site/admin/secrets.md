---
title: Secrets
description: Store webhook URLs, tokens and client secrets so that the API never returns them, choose between secret references and encrypted values, and rotate the encryption key.
order: 7
---

# Secrets

Trailgrep needs secrets to do its work: a Slack webhook URL for a sink, a token for a
collector, the client secret for single sign-on. This page explains how those values are
stored and why nobody can read them back through the API. Read it before you create your
first sink or connection.

There are two ways to give Trailgrep a secret:

- A **secret reference** names an environment variable or a file. The secret itself never
  enters the database. **This is the recommended way in production.**
- An **inline secret** is the value itself. Trailgrep encrypts it before storing it.

## The shortest example

Put the secret in the server's environment and store a reference to it.

```python
sink = store.create("sinks", {
    "name": "soc-slack",
    "type": "slack",
    "config": {"webhook_url": "env:TRAILGREP_SECRET_SLACK_WEBHOOK"},
}, actor=principal)

print(store.get("sinks", sink.id).body)
```

Reading the sink back shows a marker instead of the value:

```json
{
  "name": "soc-slack",
  "type": "slack",
  "config": {
    "webhook_url": {
      "redacted": "********",
      "has_secret": true,
      "source": "env",
      "ref": "env:TRAILGREP_SECRET_SLACK_WEBHOOK"
    }
  }
}
```

The reference is resolved each time the secret is used, so changing the environment
variable and restarting the server is all it takes to rotate that secret.

## Secret references

| Form | Read from | Allowed by default |
|---|---|---|
| `env:NAME` | The environment variable `NAME` of the server process | Names that start with `TRAILGREP_SECRET_` |
| `file:/absolute/path` | The file, as UTF-8 text without the trailing line break | Files under `/run/secrets` or `/var/run/secrets` |

Those two folders are where Docker and Kubernetes mount secrets.

### Why references are limited

Without a limit, anyone allowed to edit a sink could set its URL to their own server and
a header to `env:AWS_SECRET_ACCESS_KEY`, and have the server's own credentials delivered
to them. So a reference outside the allowed names and folders is refused when you save
it:

```json
{
  "error": {
    "code": "secret_error",
    "message": "environment variable AWS_SECRET_ACCESS_KEY is not allowed as a secret reference; allowed names: TRAILGREP_SECRET_* (change with TRAILGREP_SECRET_ENV_ALLOW)"
  }
}
```

Change the limits with two environment variables of the server:

| Variable | Meaning | Example |
|---|---|---|
| `TRAILGREP_SECRET_ENV_ALLOW` | Comma-separated name patterns that `env:` may read | `TRAILGREP_SECRET_*,SLACK_*` |
| `TRAILGREP_SECRET_FILE_DIRS` | Folders that `file:` may read, separated by `:` | `/run/secrets:/etc/trailgrep/secrets` |

`TRAILGREP_SECRET_KEY`, `TRAILGREP_SECRET_KEY_OLD` and `TRAILGREP_ADMIN_API_KEY` can never be read
through a reference, whatever the patterns say. A `${NAME}` placeholder in a
[threat feed](../ingestion/threat-feeds.md) is read under the same limits as `env:NAME`.
A file reference is resolved through
symbolic links before the folder check, so a link inside an allowed folder cannot point
outside it. A secret file may be at most 64 KB.

## Inline secrets

If you store the value itself, Trailgrep encrypts it with a key derived from
`TRAILGREP_SECRET_KEY` before it reaches the database. The stored value looks like this:

```text
enc:v1:06d2b155:Y-omp1hmq4EbCrZ6Y9ZZ4L_E...
```

`06d2b155` identifies the key that encrypted it. Without `TRAILGREP_SECRET_KEY`, saving an
inline secret is refused with a message that tells you to set the key or use a reference.
Set the key to a long random value, at least 16 characters, and keep it somewhere other
than the database file.

### How the encryption works, and what it is not

> **Warning** The encryption is built from the Python standard library only (`hashlib`
> and `hmac`), because Trailgrep has no other dependencies. It follows a well-understood
> design, but it is this project's own construction. It is not AES-GCM, it is not a
> reviewed cryptographic library, and it has not been audited. For production, use secret
> references, which keep secrets out of the database altogether.

The construction is encrypt-then-MAC:

- A master key is derived from `TRAILGREP_SECRET_KEY` with PBKDF2-HMAC-SHA256 (200,000
  rounds). An encryption key and an authentication key are derived from the master key.
- Each value gets a fresh random 16-byte nonce.
- The keystream is HMAC-SHA256 of the nonce and a block counter, and the value is combined
  with it by exclusive or.
- An HMAC-SHA256 tag covers a version marker, the record and field the value belongs to,
  the nonce and the ciphertext.
- On read, the tag is checked first, in constant time. A value that fails the check is
  never decrypted.

Because the tag covers the record and the field, a ciphertext copied into another record
or another field fails the check. A tampered or truncated value fails too.

What this protects against: someone who obtains a copy of `trailgrep.db`, or a backup of it,
without the key. What it does not protect against: someone who can read both the database
and the server's environment.

## What read calls return

No read path returns a secret: not a single read, not a list, not the body an update
returns, and not the audit log. A secret field shows the marker from the example, with
`source` set to `inline`, `env` or `file`. For a reference the marker also shows the
reference, since a name is not a secret.

In audit events a secret field is shown as `********`, and whether it changed.

You cannot filter a list on a secret field. The attempt is refused, because the answers
would reveal the value one guess at a time.

Only the component that uses a secret, such as the sink that posts to Slack, asks the
store for the real value, at the moment of use.

### Editing a record that has a secret

Send the marker back unchanged and the stored secret is kept. That lets you read a sink,
change its channel and save it, without knowing the webhook URL:

```python
shown = store.get("sinks", sink.id)
body = shown.body
body["config"]["channel"] = "#soc"
store.update("sinks", sink.id, body, version=shown.version)   # the secret is unchanged
```

Send a new value to replace the secret. Leave the field out to remove it.

## Which fields are secrets

Each kind of record declares its secret fields, for example `config.webhook_url`,
`config.routing_key` and `config.hmac_secret` on sinks, and `client_secret` on single
sign-on connections. In free-form configuration objects, a field is also treated as a
secret when its name looks like one: `password`, `token`, `secret`, `api_key`,
`client_secret`, `private_key`, `authorization` and similar names, in snake case, camel
case or with hyphens.

> **Note** The name-based rule only knows common names. If you put a credential in a
> free-form field called something else, such as `value`, it is stored and shown as plain
> text. Use the documented secret fields, or a secret reference.

Hashes are a separate matter. Passwords, API keys, session tokens and SCIM tokens are
stored as hashes, never returned, and cannot be recovered, with or without
`TRAILGREP_SECRET_KEY`.

## Rotate the encryption key

1. Move the current key to `TRAILGREP_SECRET_KEY_OLD` and set `TRAILGREP_SECRET_KEY` to the new
   key. Restart the server. Values encrypted with the old key can still be read.
2. Re-encrypt everything with the new key, on the machine that holds the data
   directory:

```bash
trailgrep admin rotate-secrets
```

3. Check that nothing is left under an earlier key, then remove `TRAILGREP_SECRET_KEY_OLD`
   and restart:

```bash
trailgrep admin rotate-secrets --status
```

```text
current key            782fd195
earlier keys           -
stored secrets         0
under the current key  0
under an earlier key   0
unreadable             0
kept as references     0
needs rotation         no
```

> **Note** The status command was run on an empty data directory on 24 December 2026,
> which is why every count is 0. The rotation itself was not run for this page. The
> command prints an id of each key, never a key or a secret. The run is recorded in the
> audit log as `secrets.rotate`.

Code that already holds the store can do the same with
`store.rotate_secrets(actor=principal)`, which returns the number of values rewritten.

`TRAILGREP_SECRET_KEY_OLD` may hold several keys separated by commas. If the key is lost,
inline secrets cannot be recovered. Enter them again. Secret references are unaffected.

The current key is used exactly as it is given, so the old variable takes the key
exactly as it was too. A key that holds a comma, or white space at an end such as the
last byte of a key file, is still that key after it is moved: the value is read both
as a list (the pieces between commas, with and without their outer white space) and as
one key (the whole value, with and without its outer white space), and each reading is
tried. For a value with a comma, `earlier keys` in the status therefore shows one id
more than there are keys. A reading shorter than 16 characters was never a key and is
left out; a value that holds no reading of 16 characters is refused at the start, in a
message that names `TRAILGREP_SECRET_KEY_OLD`.

After a restore, or whenever the server may run with another key than the data was
saved under, `trailgrep doctor` and `trailgrep status` say so: the `secret key` check
fails, and the status is `degraded` with `store.secrets_unreadable` counting the stored
secrets the key cannot read.

## Limits

- No integration with a secrets manager such as AWS Secrets Manager or Vault. Mount the
  secret as a file or an environment variable instead.
- An environment variable is read from the server process. Changing it needs a restart.
- The encryption construction has not been reviewed by a cryptographer.
- A secret that a sink sends out, such as a webhook URL, is visible to whoever operates
  the receiving service.
