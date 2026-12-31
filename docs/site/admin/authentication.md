---
title: Authentication
description: Sign in with a password, understand lockout and session lifetime, and change the sign-in settings.
order: 2
---

# Authentication

Authentication answers one question: who is making this request? Trailgrep accepts three
kinds of credential. A person signs in with a password or through
[single sign-on](sso.md) and gets a session. A program sends an [API key](api-keys.md).
This page covers passwords and sessions.

## The shortest example

Create a user, sign in, and check a permission.

```python
from trailgrep.auth import Auth
from trailgrep.store import Store

store = Store("data/trailgrep.db")
auth = Auth(store)

auth.create_user("alice@example.com", "correct horse battery staple", roles=["analyst"])
token, principal = auth.login("alice@example.com", "correct horse battery staple")

auth.access.authorize(principal, "alerts:write")   # returns True
auth.access.authorize(principal, "rules:write")    # raises Forbidden
```

The refusal carries this body, which the API returns with status 403:

```json
{
  "error": {
    "code": "forbidden",
    "message": "you do not have permission to do this (rules:write)",
    "permission": "rules:write"
  }
}
```

## The first administrator

A new install has nobody who can sign in. Until somebody can, the web app shows a setup
page that creates the first administrator, and `GET /v1/auth/status` says so:

```json
{
  "setup_required": true,
  "setup": {
    "required": true,
    "needs_bootstrap_key": true,
    "local_only": false,
    "allowed_from_this_address": true
  }
}
```

The answer holds more keys; these are the ones about setup.

| Key | Meaning |
|---|---|
| `required` | Nobody can sign in yet, so the first administrator still has to be created. `setup_required` holds the same value |
| `needs_bootstrap_key` | Setup asks for the admin API key the server was started with |
| `local_only` | Setup is taken only from the machine the server runs on |
| `allowed_from_this_address` | Whether a setup request from your address would pass the `local_only` rule |

Setup stays required until one of these exists:

- An active person with a password.
- A [single sign-on](sso.md) connection that is turned on and can let someone in.

The service account that `TRAILGREP_ADMIN_API_KEY` creates does not count, and neither do
accounts without a password, such as the people of the demo data. An API key is for
programs. It does not sign you in to the web app.

### Who may create the first administrator

Whoever runs setup becomes an administrator, so setup asks for proof that you own the
install.

| How the server was started | What setup asks for |
|---|---|
| With `TRAILGREP_ADMIN_API_KEY` | That key, from any address |
| Without it | Nothing more, when you are on the machine the server runs on. Any other address is refused |
| Without it, and with `TRAILGREP_SETUP_FROM_ANYWHERE=true` | Nothing. The first caller from any address becomes the administrator |

"On the machine" means that the request comes from a loopback address (`127.0.0.1` or
`::1`), or that the server listens on a loopback address only, which is the default.

The request must also be sent to a name of this server: `localhost`, a loopback
address, the host the server listens on when that is one host, or the host of
`public_url`. Open the page as `http://localhost:8280` or `http://127.0.0.1:8280`. A
web page of another site can point a name of its own at `127.0.0.1`, and a browser on
the server's machine then sends that page's requests from a loopback address; they
carry the other site's name as `Host`, and setup refuses them.

> **Warning** A reverse proxy on the same machine makes every request look local. Set
> `TRAILGREP_ADMIN_API_KEY` before you put a new install behind a proxy or bind it to another
> address, and leave `TRAILGREP_SETUP_FROM_ANYWHERE` unset unless the network is yours alone.
> With `trust_proxy` on, Trailgrep takes the caller's address from the proxy and refuses a
> remote caller; see [Configuration](../operations/configuration.md).

Setup stays closed while the workspace has an administrator. If nobody can sign in and
a service account with the `admin` role still has an API key that works, and the server
runs without `TRAILGREP_ADMIN_API_KEY`, the setup page is not shown: use that key to
create a user with a password. See
[The last administrator](roles-and-permissions.md#the-last-administrator).

### Create the first administrator

In the web app, open the server's URL. The setup page asks for a user name, a password
and, when the install has one, the admin API key. From a shell:

```bash
curl -X POST http://127.0.0.1:8280/v1/auth/setup \
  -H "Content-Type: application/json" \
  -d '{"username": "olive@example.com", "password": "nine quiet lanterns drift", "bootstrap_key": "'"$TRAILGREP_ADMIN_API_KEY"'"}'
```

| Field | Meaning |
|---|---|
| `username` | Required. The name you sign in with; an email address works. `admin` is taken by the service account of the key |
| `password` | Required. It must meet the [password policy](mfa.md) |
| `bootstrap_key` | The value of `TRAILGREP_ADMIN_API_KEY`, when the install has one. You may send it as `Authorization: Bearer <key>` instead |
| `email`, `name`, `workspace` | Optional: your email address, the name to show, and the name of the workspace |

The server answered 201, set the session cookie, and returned the same body as
`GET /v1/me` plus `csrf_token`. You are signed in. After that, setup is closed:

```json
{
  "error": {
    "code": "setup_done",
    "message": "Setup is already done. Sign in, or ask an administrator for an account."
  }
}
```

| Status | Code | When |
|---|---|---|
| 403 | `bootstrap_key_required` | The install has an admin API key and the request sent none |
| 403 | `bootstrap_key_invalid` | The key sent is not the one the server was started with |
| 403 | `setup_not_local` | The install has no admin API key and the request came from another machine, or was sent to a host name that is not this server's |
| 403 | `csrf_failed` | A browser sent the request from another site |
| 409 | `username_taken` | The name belongs to a service account |
| 409 | `setup_done` | Somebody can already sign in |
| 400 | `weak_password` | The password does not meet the policy; the message says what to fix |

Without the key, the same install answered:

```json
{
  "error": {
    "code": "bootstrap_key_required",
    "message": "This install is protected by an admin API key. Send the value of TRAILGREP_ADMIN_API_KEY to create the first administrator: as `bootstrap_key`, or in an `Authorization: Bearer` header.",
    "field": "bootstrap_key"
  }
}
```

A refusal that is about one field of the request names it in `field`, so a form can
show the message at that field: `bootstrap_key` for the two codes about the key,
`username` for `username_taken` and `password` for `weak_password`. `setup_not_local`,
`csrf_failed` and `setup_done` are about no field and carry none.

Every attempt is in the [audit log](audit.md) as `auth.setup`, with the outcome
`success` or `denied`. A success records the proof that was accepted in `detail.proof`:
`bootstrap_key`, `local` or `anywhere`.

You can also create the first administrator from a terminal on the server, on its data
directory:

```bash
printf '%s\n' 'nine quiet lanterns drift' | trailgrep users create olive@example.com \
  --role admin --email olive@example.com --password-stdin --data-dir /srv/trailgrep/data
```

A person created this way, or with `POST /v1/users` and the admin API key, ends the first
run just the same.

If you load the demo data first, its people have no password. Create the first
administrator as above and sign in; give a demo person a password only if you want to
sign in as them.

## Passwords

Trailgrep never stores a password. It stores a salted hash made with PBKDF2-HMAC-SHA256 from
the Python standard library, in a versioned text format:

```text
pbkdf2_sha256$v1$600000$<salt>$<hash>
```

- The default and the minimum is 600,000 rounds. You can raise it, never lower it.
- Each user has a random 16-byte salt.
- When you raise the round count, a user's hash is upgraded the next time they sign in.
- Comparison is constant-time.
- Passwords are normalized to Unicode NFKC first, so the same password typed on two
  keyboards gives the same hash.

A new password must be at least 12 characters and must use at least four different
characters. It is refused when it is the user name or contains it, and when it is on
the built-in list of common passwords. There are no rules about digits or symbols. Long
passphrases are better than short complicated passwords. The policy, its settings and
the answer a weak password gets are on [Two-step sign-in](mfa.md), under "Password
policy".

Setting a new password ends the user's other sessions.

A sign-in that was still being checked against the old password at that moment gets no
session and no half-finished sign-in either. The server reads the account again at the
moment it starts the session. If the password was replaced in between, it checks what
was typed against the new one: the old password is a wrong password by then, is
answered `invalid user name or password`, and counts as a failed sign-in. The same holds
for a password change that was started with the old password, and for an account that
was disabled or deleted while its sign-in was checked. Raising the round count is not a
new password: two sign-ins of one user at once both succeed while the hash is upgraded.

A password can be backed by a second step: a code from an authenticator app. A user
turns it on for their own account, and the setting `require_mfa` makes it mandatory for
everyone who signs in with a password. See [Two-step sign-in](mfa.md).

## What a failed sign-in tells the caller

Nothing useful. An unknown user, a wrong password, a disabled user and a user without a
password all get the same answer, and all take about the same time:

```json
{
  "error": {
    "code": "unauthenticated",
    "message": "invalid user name or password"
  }
}
```

The real reason is written to the [audit log](audit.md), where an administrator can read
it.

One refusal does say why, and only to someone who gave the right password. After
`trailgrep restore` into a data directory without a store, the accounts of the backup
are held until an administrator has released them, and the answer is status 401 with
the code `credentials_held` and a message that says how they are released. A wrong
password gets the answer above. See "Keys, users and sessions after a restore" in
[Backup and restore](../operations/backup-and-restore.md).

## Lockout

After five failed sign-ins in a row, the account locks for 15 minutes. While it is locked
even the right password is refused, with status 429 and a `Retry-After` header:

```json
{
  "error": {
    "code": "account_locked",
    "message": "too many failed sign-ins; try again later",
    "retry_after": 900
  }
}
```

A successful sign-in resets the count. An administrator can unlock an account at once
with `auth.unlock_user(user_id)`.

Sign-ins that are sent at the same time are answered in turn. Once the count reaches the
threshold, every sign-in that follows is answered 429: also the ones that reached the
server before the account locked, and also the one with the right password. Sending
many guesses at once gives no more guesses than sending them one after the other. A
late wrong password neither starts a new count nor makes the lockout longer. The second
step, and the current password asked for when changing a password or setting up the
second step, follow the same rule.

The count is kept in the metadata database and not in the memory of the server process.
Restarting the server does not give anyone a fresh set of guesses, and several server
processes on one data directory count together. That holds for every count there is:

| Count | Where it is kept |
|---|---|
| Wrong passwords for an account | On the user's record |
| Wrong codes and wrong recovery codes in the second step | On the user's record, the same count as wrong passwords. One sign-in also takes at most `mfa_challenge_attempts` wrong codes, counted on the record of that half-finished sign-in |
| Wrong current password when changing a password or setting up the second step | On the user's record, the same count |
| Wrong passwords for a name that belongs to no account | A record of its own, kept under a hash of the name |

A name without an account is counted and locks like a real one, so the answer does not
tell which user names exist. At most 10,000 such names are kept; the oldest go first.
There is no password reset by email, so there is no count for that.

> **Note** Lockout is per account, not per network address. Someone who knows a user name
> can keep that account locked by guessing wrong passwords. Accounts that sign in through
> single sign-on or API keys are not affected, because lockout only applies to passwords.

## Sessions

A successful sign-in creates a session and returns a session token that starts with
`pls_` and carries 256 bits of randomness. Only a SHA-256 hash of the token is stored, so
a copy of the database does not let anyone sign in.

A session ends when the first of these happens:

- 12 hours pass since sign-in, however active the user is.
- One hour passes without a request.
- The user signs out.
- An administrator ends it, disables the user, or deletes the user.
- The user's password changes.

Rights are not stored in the session. Every request reads the user's roles again, so
removing a role takes effect on the next request, not at the next sign-in.

A user can list their own sessions with `GET /v1/sessions`, end one, and end all the
others at once. Someone with `users:manage` can end the sessions of any user. The calls
are listed on [Two-step sign-in](mfa.md), under "Sessions".

## The session cookie and the CSRF token

The web app keeps the session token in a cookie that scripts cannot read:

```text
Set-Cookie: trailgrep_session=pls_...; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure
```

A browser attaches that cookie by itself, so another website could try to make your
browser send a request. To stop that, every request that changes something and is
authenticated by the cookie must also carry a CSRF token in the `X-CSRF-Token` header.
The token is an HMAC of the session token. The web app receives it in the sign-in
response and from `GET /v1/me`. A wrong or missing token is refused with status 403 and
code `csrf_failed`, and the refusal is audited.

Requests that send an API key in the `Authorization` header need no CSRF token. A browser
never adds that header by itself.

Signing out also needs the CSRF header, so another site cannot sign you out.

> **Note** The `Secure` flag means the browser only sends the cookie over HTTPS. The
> cookie helper can leave the flag out for plain-HTTP development on `localhost`. Do not
> do that anywhere else.

## Endpoints

| Endpoint | What it does |
|---|---|
| `GET /v1/auth/status` | What the sign-in page needs before anyone is signed in: whether setup is required and what it asks for, and which ways to sign in are on |
| `POST /v1/auth/setup` | Creates the first administrator and signs them in. See the section on the first administrator above |
| `POST /v1/auth/login` | Takes `username` and `password` as JSON. Sets the session cookie and returns the same body as `GET /v1/me` plus `csrf_token` |
| `POST /v1/auth/logout` | Ends the session and clears the cookie |
| `GET /v1/me` | Returns the caller: user, roles, permissions and data scope |

These are thin wrappers around `login_response`, `logout_response` and `session_payload`
in `trailgrep.auth.web`. The functions were tested directly. They were not tested through a
browser.

## Settings

Sign-in settings are stored as the setting named `auth`. Leave a key out to keep its
default. A value outside the allowed range is refused when you save it.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `password_min_length` | 12 | 8 to 128 | Shortest password accepted |
| `password_iterations` | 600,000 | 600,000 to 10,000,000 | PBKDF2 rounds for new password hashes |
| `lockout_threshold` | 5 | 1 to 100 | Failed sign-ins in a row before the account locks |
| `lockout_seconds` | 900 | 1 to 86,400 | How long a locked account stays locked |
| `session_ttl_seconds` | 43,200 | 300 to 2,592,000 | Longest life of a session, whatever the activity |
| `session_idle_seconds` | 3,600 | 60 to 2,592,000 | A session ends after this long without a request |
| `api_key_max_days` | 0 | 0 to 3,650 | Longest life of a new API key in days; 0 means no limit |
| `self_service_keys` | true | true or false | Signed-in users may create and revoke their own API keys |
| `password_login` | true | true or false | Allow sign-in with a password (turn off to require single sign-on) |

```python
store.set_setting("auth", {"lockout_threshold": 10, "session_idle_seconds": 1800},
                  actor=principal)
```

The same setting holds six more keys, described where they are used:

| Setting | Default | Where it is described |
|---|---|---|
| `require_mfa` | false | [Two-step sign-in](mfa.md) |
| `mfa_challenge_seconds`, `mfa_challenge_attempts` | 300, 5 | [Two-step sign-in](mfa.md) |
| `password_reject_common`, `password_reject_username` | true, true | [Two-step sign-in](mfa.md), under "Password policy" |
| `keys_for_other_people` | true | [API keys](api-keys.md), under "Who may manage keys" |

Turn `password_login` off once single sign-on works and you have tested it. Keep one
administrator API key in a safe place first, so you can still get in if the identity
provider is down.

## When nobody can get in

If single sign-on is down, or the only administrator is locked out or has lost their
second step, create a new administrator from a terminal on the machine that holds the
data directory. This needs no sign-in, only access to the files:

```bash
printf '%s\n' 'nine quiet lanterns drift' | trailgrep users create rescue@example.com \
  --admin --password-stdin --data-dir /srv/trailgrep/data
```

The new account signs in with its password even when every other account uses single
sign-on, as long as `password_login` is on. If you turned that off, make an API key the
same way instead and use it to turn the setting back on:

```bash
trailgrep keys create --name rescue --role admin --data-dir /srv/trailgrep/data
```

The same two commands are a way in while the accounts of a restored backup are held
(see [Backup and restore](../operations/backup-and-restore.md)): an account or a key
that is made after the restore is not held.

Both commands are written to the audit log, as `user.create` and `api_key.create` with
the actor `system` and `"source": "cli"` in the detail, so a rescue is visible
later. Whoever can run them can already read the database, so guard the machine and
the data directory accordingly. Delete the rescue account or key when the normal way in
works again.

## Disabling and deleting users

`auth.disable_user(user_id)` stops every way in at once: the user's sessions end, their
API keys are deleted, and password and single sign-on attempts are refused. The user's
record, roles and history stay. `auth.enable_user(user_id)` lets them sign in again, but
does not bring back the old sessions or keys.

`auth.delete_user(user_id)` also removes the record and the user's group memberships.
Audit events about the user remain.

A backup that was made before the deletion still holds the user. `trailgrep restore` of
that backup over the data directory keeps the user deleted, and names it. Restored into
an empty data directory, every user of the backup is held (no password and no single
sign-on signs them in) until an administrator has deleted again who should stay
deleted and released the rest. See "Keys, users and sessions after a restore" in
[Backup and restore](../operations/backup-and-restore.md).

## Limits

- The second factor for password sign-in is an authenticator app (TOTP) with recovery
  codes. There are no security keys, no push approval and no codes by text message. See
  [Two-step sign-in](mfa.md).
- There is no self-service password reset and no email. An administrator sets a new
  password.
- You cannot sign in to the web app with an API key.
- If every person with a password is deleted or disabled and no single sign-on connection
  is left, setup is required again, under the same rules as on a new install.
- Lockout counts failed passwords for one account, not for one network address. An
  address is held back by the rate limit instead: requests without a valid credential
  are limited to 120 a minute for each source address by default. See
  [Rate limits](../api/rate-limits.md).
- Password history and expiry are not enforced.
