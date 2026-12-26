---
title: Two-step sign-in
description: Require a code from an authenticator app at sign-in, manage sessions, and set the password policy for local accounts.
order: 9
---

# Two-step sign-in

Two-step sign-in adds a second proof to a password: a six-digit code from an
authenticator app on your phone. Trailgrep uses the standard time-based code (TOTP,
RFC 6238: SHA-1, six digits, a new code every 30 seconds), so any authenticator app
works. This page also covers sessions and the password policy, which share the same
settings.

Two-step sign-in applies to accounts that sign in with a password. People who come in
through [single sign-on](sso.md) are exempt, because the identity provider runs the
second step there. [API keys](api-keys.md) keep working as before.

> **Warning** Authenticator secrets are stored encrypted with the server's secret key.
> Set `TRAILGREP_SECRET_KEY` before you use this feature (see [Secrets](secrets.md)).
> Without the key, setting up an authenticator answers 503 `mfa_unavailable`, and the
> server refuses to turn on `require_mfa`, because nobody could sign in afterward.

## Turn it on for your account

Start the setup with your password. The answer holds the secret and an `otpauth://`
address. This is the only time the secret is shown.

```bash
curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
  -d '{"password": "your current password"}' \
  https://trailgrep.example.com/v1/auth/mfa/enroll
```

```json
{
  "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  "otpauth_uri": "otpauth://totp/Trailgrep%3Aana%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Trailgrep&algorithm=SHA1&digits=6&period=30",
  "issuer": "Trailgrep",
  "account": "ana@example.com",
  "algorithm": "SHA1",
  "digits": 6,
  "period": 30
}
```

Add the secret to your authenticator app, then confirm with the code it shows:

```bash
curl -b cookies.txt -H "X-CSRF-Token: $CSRF" -H "Content-Type: application/json" \
  -d '{"code": "492039"}' \
  https://trailgrep.example.com/v1/auth/mfa/enroll/confirm
```

The answer lists ten recovery codes. Store them somewhere safe. They are shown once, and
the server keeps only a salted hash of each. Your other sessions end; the one you used
stays signed in.

## Sign in with two steps

The password step answers 403 instead of starting a session:

```json
{
  "error": {
    "code": "mfa_required",
    "message": "enter the 6-digit code from your authenticator app to finish signing in",
    "expires_in": 300,
    "methods": ["totp", "recovery_code"]
  },
  "mfa": {
    "required": true,
    "step": "verify",
    "methods": ["totp", "recovery_code"],
    "expires_in": 300,
    "csrf_token": "5f0c...",
    "next": {"method": "POST", "path": "/v1/auth/mfa/verify"}
  }
}
```

The response sets a short-lived cookie named `trailgrep_mfa`. It is a half-session: the
browser sends it only to the paths under `/v1/auth/mfa`, never on a request another site
started, and no other route accepts it. Send the code with that cookie and the CSRF
token from the answer:

```bash
curl -b cookies.txt -c cookies.txt -H "X-CSRF-Token: $MFA_CSRF" \
  -H "Content-Type: application/json" -d '{"code": "492039"}' \
  https://trailgrep.example.com/v1/auth/mfa/verify
```

The answer is the same as a normal sign-in and sets the session cookie.

- A code is accepted for the current 30-second step and one step on either side, to
  allow for clock drift.
- A code works once. A code that was already accepted, or an older one, is refused.
- A recovery code works in place of a code, once. `GET /v1/auth/mfa` shows how many are
  left.
- A wrong code counts as a failed sign-in. Too many lock the account, as wrong passwords
  do. After `mfa_challenge_attempts` wrong codes the sign-in starts again with the
  password.

## Require it for everyone

Set `require_mfa` in the `auth` setting. You need the `settings:write` permission.

```bash
curl -X PUT -H "Authorization: Bearer $TRAILGREP_API_KEY" -H "Content-Type: application/json" \
  -d '{"value": {"require_mfa": true}}' \
  https://trailgrep.example.com/v1/settings/auth
```

The value replaces the whole `auth` setting, so include the other settings you changed.
From then on:

- A password account without an authenticator must set one up before anything else.
  The password step answers 403 `mfa_enrollment_required`. The sign-in page then calls
  `POST /v1/auth/mfa/setup` for the secret and `POST /v1/auth/mfa/setup/confirm` with
  the first code, which signs the user in and shows the recovery codes.
- Sessions that began with a password alone end at their next request.
- Nobody can turn their own two-step sign-in off.
- Creating an API key needs a session that passed the second step. Existing keys are
  not affected.

## See who has it on

`GET /v1/users` and `GET /v1/users/{id}` show each user's two-step sign-in to a caller
with `users:manage`. Each user carries:

```json
{
  "mfa": {
    "enabled": true,
    "methods": ["totp"],
    "enrolled_at": "2026-12-20T12:00:00.000000Z"
  }
}
```

`enabled` is true once the user has confirmed an authenticator. A set-up that was
started and not finished counts as off, with no methods and no date. `methods` lists
what is set up, which today can only be `totp`, and `enrolled_at` is when it was
confirmed. The answer holds no secret and no recovery code. A caller with `users:read`
alone gets the same list without `mfa`. Such a caller can still ask about one user at
a time: `GET /v1/users/{id}/sessions` says whether two-step sign-in is on for that
user.

Service accounts are in the same list, with `"type": "service"`. They never sign in, so
theirs is always off. `GET /v1/users?type=human` lists people only, and `?type=service`
the service accounts.

## Reset a lost authenticator

An administrator with `users:manage` removes a user's authenticator and recovery codes:

```bash
curl -X POST -H "Authorization: Bearer $TRAILGREP_API_KEY" -H "Content-Type: application/json" \
  -d '{"reason": "lost phone, identity checked by video call"}' \
  https://trailgrep.example.com/v1/users/usr_01hzy3v9k2m4n6p8q0r2s4t6v8/mfa/reset
```

Every session of that user ends. The reset is written to the [audit log](audit.md) as
`mfa.reset` with your name and the reason. Check who is asking before you do this: a
reset removes the second step for that account until the user sets it up again.

To turn off your own two-step sign-in, send a current code to
`POST /v1/auth/mfa/disable`. To replace your recovery codes, send a current code to
`POST /v1/auth/mfa/recovery-codes`.

## Sessions

Each sign-in creates a session. `GET /v1/sessions` lists yours: when each started and
was last used, the address and the browser. The one you are using is marked `current`.

| Request | What it does | Who |
|---|---|---|
| `GET /v1/sessions` | Lists your sessions | Anyone signed in |
| `DELETE /v1/sessions/{id}` | Ends one session | The owner, or `users:manage` |
| `POST /v1/auth/sessions/revoke-others` | Ends all your sessions except this one | Anyone signed in |
| `GET /v1/users/{id}/sessions` | Lists one user's sessions | `users:read` |
| `DELETE /v1/users/{id}/sessions` | Ends all of one user's sessions | `users:manage` |
| `POST /v1/auth/password` | Changes your password and ends your other sessions | Anyone signed in |

A session ends after `session_idle_seconds` without a request and, at the latest,
`session_ttl_seconds` after it started. A change to either setting applies to sessions
that already exist. Disabling a user ends their sessions and API keys at once.

`GET /v1/api-keys` shows `last_used_at` and `last_used_ip` for each key.

## Password policy

Trailgrep checks length and guessability. It has no composition rules: a long phrase is
accepted, and you are not asked for digits or symbols. A password is refused when it is

- shorter than `password_min_length`,
- made of fewer than four different characters,
- the user name, or contains it (`password_reject_username`),
- on the built-in list of common passwords (`password_reject_common`).

The answer says what to fix:

```json
{
  "error": {
    "code": "weak_password",
    "message": "password must be at least 12 characters long; this one has 9. Several unrelated words make a long password that is easy to remember",
    "field": "password"
  }
}
```

`field` names the field of the request that carried the password: `password` at setup
and when an administrator creates a user or sets a password, `new_password` when you
change your own with `POST /v1/auth/password`.

The policy applies when a user is created and when a password is changed. Existing
passwords are not checked again. `GET /v1/auth/status` returns the policy so a sign-up
form can show it.

## Settings

All of these live in the `auth` setting.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `password_min_length` | 12 | 8 to 128 | Shortest password accepted |
| `session_ttl_seconds` | 43,200 | 300 to 2,592,000 | Longest life of a session, whatever the activity |
| `session_idle_seconds` | 3,600 | 60 to 2,592,000 | A session ends after this long without a request |
| `mfa_challenge_seconds` | 300 | 60 to 900 | How long a sign-in may wait for its second step |
| `mfa_challenge_attempts` | 5 | 1 to 20 | Wrong codes accepted in one sign-in before it must start over |
| `keys_for_other_people` | true | true or false | Holders of keys:manage may create an API key for another person; a key for a service account is always allowed |
| `require_mfa` | false | true or false | Everyone who signs in with a password must use two-step sign-in |
| `password_reject_common` | true | true or false | Refuse passwords from the built-in list of common ones |
| `password_reject_username` | true | true or false | Refuse passwords that contain the user name |

The other sign-in settings are on the [Authentication](authentication.md) page.

## Limits

- The only second step is an authenticator app. Security keys (WebAuthn) and codes by
  text message or email are not offered.
- SAML is not offered; single sign-on uses OpenID Connect. See [Single sign-on](sso.md).
- These flows were tested by calling the server's request handler directly. They were
  not tested through a browser or with a physical phone.
