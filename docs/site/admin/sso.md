---
title: Single sign-on
description: Let people sign in to Trailgrep with Okta, Entra ID or Google through OpenID Connect, create users on first sign-in, and map provider groups to roles.
order: 3
---

# Single sign-on

Single sign-on lets people use the account they already have with your identity provider.
You get one place to add and remove people, and the provider's multi-factor sign-in.
Trailgrep supports OpenID Connect (OIDC) with the authorization code flow and PKCE.

> **Warning** SAML is not supported. Checking XML signatures safely needs more than the
> Python standard library, which is all Trailgrep uses. Okta, Entra ID and Google all offer
> OIDC, and the setup steps are below. A connection with `type: saml` is refused with a
> message that says this.

> **Note** No real identity provider was contacted while building or testing this
> feature. The flow was tested against an in-memory provider that serves a discovery
> document and a key set and signs ID tokens with a test key. The provider-side steps on
> this page describe each provider's console as of late 2026 and were not run. Menu names
> change; the values you need do not.

## The shortest example

A connection is a record of kind `sso_connections`. This one creates users on first
sign-in, gives everyone the `reader` role, and gives members of the provider group
`secops` the `analyst` role as well.

```json
{
  "name": "okta",
  "issuer": "https://idp.example.com",
  "client_id": "trailgrep-client",
  "client_secret": "env:TRAILGREP_SECRET_OIDC",
  "default_roles": ["reader"],
  "group_role_map": {"secops": ["analyst"]}
}
```

```python
from trailgrep.auth.sso import SingleSignOn

store.create("sso_connections", connection, actor=principal)
sso = SingleSignOn(auth, transport)

url, state = sso.begin_login("okta", "https://trailgrep.example.com/v1/auth/oidc/callback")
# Redirect the browser to url. Keep state in a short-lived HttpOnly cookie.

result = sso.finish_login(callback_query, browser_state=state_cookie, ip=remote_ip)
result.principal        # the signed-in user
result.session_token    # goes into the session cookie
```

`transport` is any function that takes a request object and returns a response object.
The server passes one that makes real HTTPS calls. The tests pass a fake.

The URL that `begin_login` built in a test run looked like this (line breaks added):

```text
https://idp.example.com/authorize?response_type=code
  &client_id=trailgrep-client
  &redirect_uri=https%3A%2F%2Ftrailgrep.example.com%2Fv1%2Fauth%2Foidc%2Fcallback
  &scope=openid+email+profile
  &state=GIjKs4MXE0UXKIOrPXJvTEJ2OIIrO-VUzid2ov_iP-o
  &nonce=Qa4dWMe6pWAgF3p21I5nYe9XAgsyu-n0h_QEBWJvkIg
  &code_challenge=ecEZmdMPZRgO190kX_70c4rm-xgcTdCrmjq2pdkIsPw
  &code_challenge_method=S256
```

Through the API, the browser goes to `GET /v1/auth/oidc/start?connection=okta` and the
provider sends it back to `GET /v1/auth/oidc/callback`.

## The redirect URI

Every provider asks for a redirect URI. Use your Trailgrep address followed by
`/v1/auth/oidc/callback`, for example:

```text
https://trailgrep.example.com/v1/auth/oidc/callback
```

It must be HTTPS. Plain HTTP is accepted for `localhost` only.

## Set up Okta

1. In the Okta admin console, open **Applications**, choose **Create App Integration**,
   pick **OIDC - OpenID Connect** and then **Web Application**.
2. Turn on the **Authorization Code** grant. Enter the redirect URI above as the sign-in
   redirect URI.
3. Assign the application to the people or groups who should use Trailgrep.
4. Copy the client ID and the client secret.
5. To send groups, open the application's **Sign On** tab, edit the ID token section, and
   add a groups claim named `groups` with a filter that matches the groups you want to
   send.
6. Create the connection. The issuer is your Okta address. Ask for the `groups` scope.

```json
{
  "name": "okta",
  "issuer": "https://example.okta.com",
  "client_id": "0oa1example",
  "client_secret": "env:TRAILGREP_SECRET_OKTA",
  "scopes": ["openid", "email", "profile", "groups"],
  "default_roles": ["reader"],
  "group_role_map": {
    "trailgrep-analysts": ["analyst"],
    "trailgrep-detection": ["detection_engineer"],
    "trailgrep-admins": ["admin"]
  }
}
```

If you use an Okta custom authorization server, the issuer has a path, for example
`https://example.okta.com/oauth2/default`. The issuer in the connection must equal the
`iss` claim in the token exactly.

## Set up Entra ID

1. In the Microsoft Entra admin center, open **App registrations** and choose **New
   registration**. Pick the single-tenant account type. Add the redirect URI above with
   the **Web** platform.
2. Under **Certificates & secrets**, create a client secret and copy its value.
3. Under **Token configuration**, add a groups claim for security groups in the ID token.
4. Create the connection. The issuer contains your tenant ID.

```json
{
  "name": "entra",
  "issuer": "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0",
  "client_id": "11111111-1111-1111-1111-111111111111",
  "client_secret": "env:TRAILGREP_SECRET_ENTRA",
  "username_claim": "preferred_username",
  "default_roles": ["reader"],
  "group_role_map": {
    "22222222-2222-2222-2222-222222222222": ["analyst"],
    "33333333-3333-3333-3333-333333333333": ["admin"]
  }
}
```

Things that differ in Entra ID:

- Groups arrive as object IDs, not names. Use the IDs as the keys of `group_role_map`.
- Set `username_claim` to `preferred_username`. The `email` claim is optional in Entra ID
  and Microsoft does not verify it, so do not identify users by it.
- Use the tenant-specific issuer shown above, never the `common` or `organizations`
  endpoints. Trailgrep refuses a token whose issuer is not exactly the configured one.
- When a user is in more groups than fit in a token, Entra ID leaves the groups claim
  out. Trailgrep does not call Microsoft Graph to fetch them, so that user gets only
  `default_roles`. Assign the application to specific groups, or use application roles
  and set `groups_claim` to `roles`.

## Set up Google

1. In the Google Cloud console, open **APIs & Services**, then **Credentials**. Create an
   **OAuth client ID** of type **Web application**.
2. Add the redirect URI above as an authorized redirect URI.
3. If your organization uses Google Workspace, set the consent screen's user type to
   **Internal** so that only your organization can sign in.
4. Copy the client ID and the client secret, then create the connection.

```json
{
  "name": "google",
  "issuer": "https://accounts.google.com",
  "client_id": "1234567890-example.apps.googleusercontent.com",
  "client_secret": "env:TRAILGREP_SECRET_GOOGLE",
  "allowed_domains": ["example.com"],
  "default_roles": ["reader"]
}
```

Google does not put groups in the ID token. Everyone who signs in gets `default_roles`.
Give people more by assigning roles in Trailgrep, or use [SCIM](scim.md) groups.

Always set `allowed_domains` with Google. Without it, any Google account that can reach
the consent screen could sign in and receive the default roles.

## Connection settings

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Short name, used in the start URL |
| `issuer` | yes | The provider's issuer URL. Must be HTTPS and must equal the token's `iss` claim |
| `client_id` | yes | The client ID the provider gave you. Also the expected audience of the ID token |
| `client_secret` | no | A secret reference such as `env:TRAILGREP_SECRET_OIDC`, or an inline value that is encrypted at rest. See [Secrets](secrets.md) |
| `scopes` | no | Defaults to `openid`, `email`, `profile` |
| `default_roles` | no | Roles every user of this connection gets |
| `group_role_map` | no | Provider group name to a list of role names |
| `role_mappings` | no | A list of `{"claim", "value", "roles"}`: whoever's ID token has that claim with that value gets those roles. See below |
| `require_verified_email` | no | `true` refuses a sign-in unless the token says `email_verified: true`. Defaults to `false`, which refuses only `email_verified: false` |
| `groups_claim` | no | Claim that holds the groups. Defaults to `groups` |
| `username_claim` | no | Claim used as the user name. Without it: `email`, then `preferred_username`, then `upn`, then `sub` |
| `allowed_domains` | no | Only these email domains may sign in |
| `jit` | no | `false` stops users being created on first sign-in. Defaults to `true` |
| `link_local_users` | no | `true` lets a first sign-in adopt a local account with the same user name. Defaults to `false` |
| `id_token_alg` | no | `RS256` (default) or `HS256` |
| `token_auth_method` | no | `client_secret_basic` (default) or `client_secret_post` |
| `authorization_endpoint`, `token_endpoint`, `jwks_uri` | no | Set all three to skip discovery |
| `enabled` | no | `false` turns the connection off |

Without the three endpoint fields, Trailgrep reads
`<issuer>/.well-known/openid-configuration` and refuses a document whose `issuer` differs
from the configured one.

## Users and roles

On a successful sign-in Trailgrep looks for the user in this order:

1. A user already linked to this issuer and subject (`iss` and `sub`). This is the normal
   case after the first sign-in. A changed email address does not create a second user.
2. A user with the same user name that [SCIM](scim.md) created. The two are linked.
3. A local user with the same user name, only if `link_local_users` is `true`. Otherwise
   the sign-in is refused. A name match alone must not hand over a local account, such as
   the first administrator.
4. No match: a new user is created, unless `jit` is `false`.

Roles from the connection are recalculated at every sign-in from `default_roles`,
`group_role_map` and `role_mappings`. Remove someone from a provider group and they lose
the mapped role the next time they sign in. Roles an administrator assigned in Trailgrep are
kept separately and are not touched. A role name in a map that does not exist is ignored
until a role with that name is created. A role that a map names cannot be deleted: take
it out of the map first. See [Deleting a role](roles-and-permissions.md#deleting-a-role).

`group_role_map` reads one claim, the one named by `groups_claim`. `role_mappings` reads
any claim of the ID token:

```json
{
  "role_mappings": [
    {"claim": "groups", "value": "secops", "roles": ["analyst"]},
    {"claim": "department", "value": "detection", "roles": ["detection_engineer"]},
    {"claim": "clearance", "value": 3, "roles": ["soc-emea"]}
  ]
}
```

An entry matches when the claim equals `value`, or when the claim is a list that contains
it. Text is compared exactly, including capitals. A number matches the same number
written as text, and `"true"` or `"false"` match a claim that is a boolean. At most 200
entries; a faulty entry is refused when the connection is saved.

A service account is never adopted by a sign-in, even with `link_local_users`.

A user that is disabled in Trailgrep cannot sign in through the provider either.

### The last administrator

A sign-in does not take the `admin` role from the last administrator. When the provider
no longer gives the role (the person left the group, the claim changed, the map was
edited) and nobody else is an administrator, the sign-in goes through and the role
stays. The `auth.login` event of that sign-in lists it under `kept_roles`. Their other
mapped roles follow the provider as usual. The role goes at their first sign-in after
somebody else holds it. Two administrators who lost the mapping and sign in at the same
moment take turns, and the second one keeps the role.

A connection is not turned off, deleted or pointed at another issuer while that would
shut the last administrator out: the request answers 409 `last_admin` and changes
nothing. An account that is linked to a provider gets in through a connection to that
provider only, so a second connection to another provider does not let the first one
go. Give an administrator a password first, or give the `admin` role to someone who
signs in another way.

The rule, and its one exception for a server that runs with `TRAILGREP_ADMIN_API_KEY`,
is described under
[The last administrator](roles-and-permissions.md#the-last-administrator).

> **Note** Removing a person at the provider does not end a session that is already
> open. The session ends by itself within 12 hours, or after an hour without requests. To
> remove access at once, use [SCIM](scim.md), which revokes sessions and API keys when
> the provider deactivates the user, or disable the user in Trailgrep.

After `trailgrep restore` into a data directory without a store, the connections and
the users of the backup are held until an administrator has released them: a sign-in
through such a connection, or one that ends at such a user, is sent back to the sign-in
page with the reason, and no account is made or changed. A connection that was deleted
after the backup therefore lets nobody in before somebody has looked. See "Keys, users
and sessions after a restore" in [Backup and restore](../operations/backup-and-restore.md).

## What is checked

Every sign-in must pass all of these. A failure is audited with its reason and creates
no user and no session.

- The `state` value matches a sign-in that was started here less than ten minutes ago,
  and it has not been used before. With `browser_state`, it must also match the browser
  that started the sign-in.
- The authorization code is exchanged with the PKCE verifier (`S256`), which never leaves
  the server.
- The ID token's signature is valid for the algorithm configured on the connection. The
  token cannot choose its own algorithm: `alg: none` is refused, and so is an `HS256`
  token on an `RS256` connection. That blocks the attack where a token is signed with the
  provider's public key used as a shared secret.
- RS256 keys come from the provider's key set, must be at least 2,048 bits, and the
  signature check compares the whole padded block in constant time.
- `iss` equals the connection's issuer, `aud` contains the client ID, `exp` is in the
  future, `iat` is not in the future, and `nonce` equals the one from this sign-in. Clock
  differences of up to 60 seconds are tolerated.
- `email_verified` is not `false`, or is `true` when the connection sets
  `require_verified_email`. The email domain is in `allowed_domains` when that is set.

How the signature is checked, since Trailgrep uses no cryptography library: RS256 needs
only the public key, and checking it is one modular exponentiation, which Python's own
integers do. Trailgrep computes `signature ^ e mod n`, builds the one valid padded block for
the SHA-256 hash of the token (PKCS #1 v1.5), and compares the two byte strings whole.
Nothing is parsed out of the decrypted block. HS256 is an HMAC with the client secret,
which must be at least 32 bytes. The UserInfo endpoint is not used as a substitute for
checking the signature.

| Question | Answer |
|---|---|
| `state` | Checked, single use, ten minutes, compared in constant time |
| `nonce` | Checked against the ID token |
| PKCE | Always, with `S256` |
| ID token signature | RS256 and HS256, verified locally as described above |
| Just-in-time users | Yes, unless `jit` is `false` |
| Default role | `default_roles` |
| Group or claim to role | `group_role_map` and `role_mappings`, at every sign-in |
| Verified email | `email_verified: false` is always refused; `require_verified_email` asks for `true` |

The provider's keys are cached for an hour. When a token names a key that is not in the
cache, the keys are fetched again, at most once a minute, so a provider can rotate keys
without an outage and a flood of bad tokens does not become a flood of requests.

## Limits

- OIDC only. No SAML, no LDAP.
- The UserInfo endpoint is not called. Everything comes from the ID token.
- There is no single logout. Signing out of Trailgrep does not sign you out of the provider,
  and the reverse.
- Only RS256 and HS256 ID tokens are accepted. A provider that signs with ES256 or PS256
  does not work.
- Every enabled connection is trusted to name users. Do not add a connection to a
  provider where anyone can register an account unless you set `allowed_domains`.
- Not tested against a real Okta, Entra ID or Google tenant.
