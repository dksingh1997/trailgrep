---
title: API keys
description: Create a key for a script, a pipeline or an agent, limit it to some of your roles and to your network, give it an expiry, find the ones nobody uses, and revoke it.
order: 6
---

# API keys

An API key lets a program call Trailgrep without a person signing in. Use one for a CI job
that deploys detection rules, a collector that pushes events, a notebook, or an AI agent.
A key belongs to a user and can never do more than that user can.

## The shortest example

```python
key, record = auth.keys.create(user.id, "ci pipeline", roles=["analyst"],
                               expires_in_days=90, actor=principal)
print(key)
```

```text
tgk_3e76a5d0c1b24f6e8a9d7c0b1e2f3a4b
```

The key is shown once, here. Trailgrep stores only a SHA-256 hash of it, so nobody can read
the key back later, including administrators. If you lose it, revoke it and make a new
one.

The stored record looks like this:

```json
{
  "name": "ci pipeline",
  "user_id": "usr_01majet9tvzphep1rqvzc6z0a6",
  "prefix": "tgk_3e76",
  "roles": ["analyst"],
  "expires_at": "2027-03-23T22:02:15.768614Z"
}
```

Send the key in the `Authorization` header of every request:

```text
Authorization: Bearer tgk_3e76a5d0c1b24f6e8a9d7c0b1e2f3a4b
```

Over the API, keys are created with `POST /v1/api-keys`, listed with `GET /v1/api-keys`
and revoked with `DELETE /v1/api-keys/{id}`.

> **Warning** The key in this example is made up. Treat a real key like a password: keep
> it in a secret store, never in a repository, a ticket or a chat message.

## Format

A key is `tgk_` followed by 32 lower-case hexadecimal characters, which is 128 bits from
the operating system's random source. The first eight characters, such as `tgk_3e76`, are
kept as the prefix so you can tell keys apart in lists and in the audit log. The prefix
is not enough to use the key.

## What a key can do

A key acts as its owner, limited to the roles listed on the key.

- Leave `roles` out and the key carries every role the owner holds when it is created.
- List roles and the key carries only those. They must be roles the owner holds.
- Pass an empty list and the key can authenticate but do nothing. That is rarely useful.

The roles on a key are a ceiling, checked against the owner on every request:

- If the owner loses a role, the key loses it at the same moment.
- If the owner gains a role later, the key does **not** gain it.
- If the owner is disabled or deleted, the key stops working and is deleted. A key
  that was being created at that moment is not created: the request is answered 400 for
  a disabled owner and 404 for a deleted one (401 when the owner sent it themselves),
  and nothing comes back when the owner is enabled again.
- If a role is deleted, its name is taken off the key. A role that is created later
  with the same name is not on the key, also when the owner is given that role.

For automation, create a [service account](service-accounts.md) and give it exactly the
roles the job needs:

```python
bot = auth.service_accounts.create("rule-deployer", ["detection_engineer"], actor=principal)
key, record = auth.service_accounts.create_key(bot.id, "github actions", actor=principal,
                                               expires_in_days=365)
```

A service account cannot sign in to the web app. It only acts through its keys.

For event push endpoints, use a service account with the `ingest` role. That role can
send events and read nothing.

## Expiry

Pass `expires_in_days` or `expires_at` when you create a key. An expired key is refused
exactly like an unknown one. Without an expiry, a key works until it is revoked.

To force an expiry on every new key, set `api_key_max_days` in the `auth` setting. Keys
created without an expiry then get the maximum, and a longer one is refused with 400.
The default is 0, which means no limit. Keys that already exist keep what they have.

```python
store.set_setting("auth", {"api_key_max_days": 90}, actor=principal)
```

## Network ranges

`allowed_cidrs` ties a key to the networks it may be used from. Give it when you create
the key:

```json
{
  "name": "edge-01",
  "expires_in_days": 90,
  "allowed_cidrs": ["198.51.100.0/24", "2001:db8:12::/48"]
}
```

A single address is a range of one. At most 50 ranges. Leave the field out and the key
works from anywhere.

A request with the right key from any other address is refused with status 403:

```json
{
  "error": {
    "code": "api_key_address_not_allowed",
    "message": "This API key may not be used from 203.0.113.9. It is limited to certain network ranges; whoever manages the key can see and change them."
  }
}
```

The refusal is in the audit log as `auth.api_key` with outcome `denied`, the reason
`address not allowed`, the key's id and prefix, and the address. It does not count as a
use of the key, so `last_used_at` stays as it was. The answer does not list the ranges.

The address is the one the server records for the request. Behind a reverse proxy that
is the proxy's own address, unless the server runs with `trust_proxy`, in which case it
is the last entry of `X-Forwarded-For`. Sign-in and the audit log use the same address.

> **Warning** With `trust_proxy` on, the server believes the forwarded address. Turn it
> on only when every request passes through your proxy; otherwise a caller can send the
> header themselves and choose the address the key is checked against.

The ranges of an existing key cannot be changed. Create a new key and revoke the old
one.

## Last use

Each key records `last_used_at` and the address of that request, shown as
`last_used_from` (and under its older name `last_used_ip`). They are written at most once
a minute per key, to keep reads cheap, so the time can be up to a minute behind. A
request from a new address is written at once.

To find keys nobody uses, ask for them:

```bash
curl -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "https://trailgrep.example.com/v1/api-keys?unused_days=90"
```

The answer holds the keys that were last used more than 90 days ago, and the keys that
were never used and were created more than 90 days ago. `created_by` with a user id
keeps the keys that person made, for themselves or for anyone else; use it when someone
leaves. With either filter the answer is the whole list and not a page.

## Listing every key

Without a filter, `GET /v1/api-keys` answers one page: `items`, the cursor of the page
after it as `next`, and `total`, the number of keys there are. A page holds 50 keys
unless `limit` asks for more, and never more than 500. To read every key, ask again with
`cursor` set to `next` until `next` is `null`:

```bash
curl -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "https://trailgrep.example.com/v1/api-keys?limit=500&cursor=$NEXT"
```

The page **Settings > API keys** does this for you. It reads page after page, 500 keys
at a time, so the list and its counts are of every key and not of the first page. It
stops after 40 pages, which is 20,000 keys. Past that it says so above the list, for
example "The first 20,000 of 31,400 API keys are shown.", and **Load more** reads the
next 40 pages. The other lists of the web app work the same way: a list is all of it, or
it says how much of it you are looking at.

## Revoking

```python
auth.keys.revoke(record.id, actor=principal)
```

A revoked key is deleted and stops working on the next request. There is no way to
restore it. To rotate a key, create a new one, move the program to it, then revoke the
old one.

A backup that was made before the revocation still holds the key. `trailgrep restore`
of that backup over the data directory keeps the key revoked, and names it, as long as
the data directory still holds the store the key was revoked in. Restored into an
empty data directory, nothing says which key was revoked since, so every key of the
backup is held: it is refused with 401 and the code `credentials_held` until an
administrator has looked through the keys, revoked again what should stay revoked, and
released the rest with `trailgrep admin acknowledge-restore`. The administrator key of
the environment (`TRAILGREP_ADMIN_API_KEY`) and keys made after the restore are not
held. With `--credentials-as-of-backup` the keys are as of the backup and work: the
command says so, and the status of the server is `degraded` until an administrator has
looked through the keys and acknowledged it. See
"Keys, users and sessions after a restore" in [Backup and restore](../operations/backup-and-restore.md).

## Who may manage keys

- A signed-in user may create and revoke their own keys. Turn this off with
  `self_service_keys: false` in the `auth` setting.
- An API key cannot use that self-service right. It can create or revoke keys only when
  its roles include `keys:manage`.
- `keys:manage` allows creating and revoking keys for any user. `keys:read` allows seeing
  every key's name, owner, prefix and last use.
- Nobody can put more into a key than they hold themselves. A key for another account,
  and a key made with a key, can carry only roles whose permissions and data the maker
  holds; otherwise the request is refused with 403 `grant_exceeds_own_rights`. A leaked
  key can therefore not mint a stronger one, and `keys:manage` alone is not a way to act
  as an administrator. See [Roles and permissions](roles-and-permissions.md).
- Creating a key for another **person** can be turned off: set `keys_for_other_people`
  to `false` in the `auth` setting. The attempt is then refused with 403 and written to
  the audit log as `access.denied`. A key for a service account is always allowed.
- When `require_mfa` is on, creating a key needs a session that passed the second
  step. See [Two-step sign-in](mfa.md).

All of these rules are asked at the moment the key is written, not when the request
arrived. A request for a key that waited while an administrator ended the session it
came from, disabled its sender, took a role from the owner or changed one of the
settings above is decided on what is stored after that change: it is answered 401 or
403 and leaves no key, or the key carries only what the owner holds then. See
[Two changes at the same moment](roles-and-permissions.md#two-changes-at-the-same-moment).

### Who made a key

What a key does is recorded under its owner's name. Trailgrep therefore also records who
made the key, and shows it:

| Where | What |
|---|---|
| `GET /v1/api-keys`, each key | `created_by_id` and `created_by_name`: the person who made the key. `created_by_other` is `true` when that is not the owner, and `created_by_note` then reads `created by <name>` |
| The owner's own key list | The same fields, so the owner sees a key that someone made in their name |
| The audit log | `api_key.create` for every new key, with `created_by_user_id` in the record. A key made for another person adds a second event, `api_key.create_for_other`, with the owner, the creator, the key's name and its roles |

This query lists the keys that were made in someone else's name:

```query
_index=_audit action=api_key.create_for_other | table _time, actor.name, detail.owner, detail.name, detail.roles
```

> **Note** This query was parsed and not run against audit data for this page. The
> fields are those the code writes; a run of the server in one process showed
> `created_by_id`, `created_by_name`, `created_by_other` and `created_by_note` in the
> answer of `POST /v1/api-keys`.

### Keys and separation of duties

Someone with `keys:manage` can create a key in another user's name. Where two different
people are required, a key therefore counts as its owner **and** as whoever created it.
A playbook run that needs approval is the case in the product: approving through such a
key, or approving a run that such a key asked for, is refused with
`"reason": "requester_key"` when both credentials lead back to one person. A key you
created for yourself counts as you only. See
[approval](../respond/index.md).

## What a refused key tells the caller

A malformed key, an unknown key, an expired key and a key whose owner is disabled all get
the same answer with status 401:

```json
{
  "error": {
    "code": "unauthenticated",
    "message": "invalid or expired API key"
  }
}
```

The reason is in the [audit log](audit.md) as an `auth.api_key` event with outcome
`failure`, together with the key's prefix.

A valid key that is used from an address outside its `allowed_cidrs` gets 403 instead;
see the section on network ranges.

## How the secret is kept and compared

The key is in the answer that creates it and nowhere else: not in the list, not in the
audit log, not in the database. The database holds the SHA-256 hash. A request's key is
hashed, the record with that hash is looked up, and the two hashes are then compared
again with a constant-time comparison (`hmac.compare_digest`) before anything else is
decided.

## The first key

`TRAILGREP_ADMIN_API_KEY` creates the first administrator key when the server starts on an
empty database. It must have the format above. See [Administration](index.md) for the
steps. The key belongs to a service account named `admin`. It does not sign you in to the
web app: while nobody can sign in, the setup page asks for this key and creates the first
administrator; see [Authentication](authentication.md). After you have created your own
users and keys, revoke the bootstrap key and
remove the variable. If the variable stays set, the key is created again whenever it is
missing.

Several server processes may start on one empty data directory at the same moment with
the same variable, for example a server and a worker. One of them creates the `admin`
account and the key; the others find the key there and start as well.

## Limits

- A key cannot be limited to single endpoints. Limit it with roles and network ranges.
- The name, roles, expiry and network ranges of a key cannot be changed after it is
  created.
- There is no automatic rotation and no warning before a key expires.
- Keys are hashed with plain SHA-256, not a slow password hash. That is safe because a
  key is 128 random bits, which cannot be guessed, and it keeps every API request fast.
