---
title: Administration
description: Find out how people and programs sign in to Trailgrep, how you limit what they can do and see, and where every change is recorded.
order: 1
---

# Administration

This section is for the person who runs a Trailgrep workspace. It covers who can sign in, what
each person or program may do, which data they may read, how secrets are kept, and how you
review what happened afterward. Read it before you invite a second user.

## The shortest path to a working setup

1. Make a key for the first administrator. This prints a key in the right format:

```bash
python3 -c "import secrets; print('tgk_' + secrets.token_hex(16))"
```

2. Put that key in `TRAILGREP_ADMIN_API_KEY` and a long random value in `TRAILGREP_SECRET_KEY`
   in the environment of the server, then start it. On the first start Trailgrep creates a
   user named `admin` with the `admin` role and gives that user this key.
3. Open the web app. Nobody can sign in yet, so it shows the setup page: create the first
   administrator there. It asks for this key. See
   [Authentication](authentication.md).
4. Use the key to create more users, or set up [single sign-on](sso.md) so that users
   are created when they first sign in.
5. Give each user a role. Start with the built-in roles in
   [Roles and permissions](roles-and-permissions.md).

Step 2 was tested by calling the bootstrap function directly, not by starting a server:

```python
from trailgrep.auth import Auth
from trailgrep.store import Store

store = Store(":memory:", env={
    "TRAILGREP_SECRET_KEY": "an-example-key-of-at-least-32-characters",
    "TRAILGREP_ADMIN_API_KEY": "tgk_0123456789abcdef0123456789abcdef",
})
auth = Auth(store)
auth.bootstrap()          # creates the admin user and the key; does nothing the second time
principal = auth.authenticate(authorization="Bearer tgk_0123456789abcdef0123456789abcdef")
print(principal.username, auth.access.role_names(principal))
```

```text
admin ['admin']
```

> **Warning** The key above is an example. Never use a key that appears in documentation.

## How the pieces fit

- A **user** is a person or a service account. A user signs in with a password, through
  single sign-on, or acts through an API key.
- A **role** is a list of permissions plus a data scope: which indexes the role may read,
  an optional restriction filter, and optional masked fields.
- A user holds roles directly, through a **group**, or from a mapping of identity provider
  groups. Permissions add up across roles.
- Every change, every sign-in and every refusal is written to the **audit log**.

Nothing is allowed unless a role allows it. A permission name that Trailgrep does not know is
refused for everyone, including administrators.

## Pages in this section

| Page | Read it when you want to |
|---|---|
| [Authentication](authentication.md) | Understand passwords, lockout, sessions and the session cookie |
| [Two-step sign-in](mfa.md) | Require a code from an authenticator app, list and end sessions, and set the password policy |
| [Single sign-on](sso.md) | Let people sign in with Okta, Entra ID or Google through OpenID Connect |
| [SCIM provisioning](scim.md) | Let your identity provider create, update and remove users and groups |
| [Roles and permissions](roles-and-permissions.md) | Decide what each role may do and which data it may read |
| [Data scope](data-scope.md) | Know where a role's indexes, restriction filter and masked fields apply: searches, alerts, cases, Home, entity pages, AI tools, playbook runs, reports and compliance evidence |
| [API keys](api-keys.md) | Give a script, a pipeline or an agent its own credential, tie it to your network, and see who made each key |
| [Service accounts](service-accounts.md) | Give a program an identity of its own, with its own roles and a narrower data scope |
| [Secrets](secrets.md) | Store webhook URLs, tokens and client secrets safely |
| [Audit log](audit.md) | See who changed what, who signed in and what was refused |
| [Data lifecycle](data-lifecycle.md) | Set how long an index keeps events, place a legal hold, delete the events that match a filter and cap what is ingested in a month |

The wider picture, including where logs and indexes live, is on the
[security model](../overview/security-model.md) page.

## Where this data lives

Users, roles, groups, API key hashes, sessions, settings and single sign-on connections
are records in the metadata database, a SQLite file named `trailgrep.db` in the data
directory. Back up that file and you have backed up the whole administration setup. The
file holds password hashes and encrypted secrets, so protect it like a credential.

## How the examples in this section were tested

The Python examples call the same functions that the API server calls. Each one was run
while writing these pages. The HTTP endpoints named on these pages are served by the API
server, which is tested separately.

No real identity provider was contacted. Single sign-on was tested against an in-memory
provider that signs tokens with a test key, and SCIM was tested by calling the handler
with the requests that the standard describes. Expect to adjust details when you connect
a real provider, and report what you find.

## Limits

- The second factor for a password is an authenticator app with recovery codes; see
  [Two-step sign-in](mfa.md). For security keys or push approval, use single sign-on and
  enforce them at your identity provider.
- SAML is not supported. Use OpenID Connect, which Okta, Entra ID and Google all offer.
- There is one workspace per deployment. There are no tenants inside a workspace.
- The access-control code has not had an outside security review.
