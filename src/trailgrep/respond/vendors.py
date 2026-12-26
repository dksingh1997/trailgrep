"""Identity and cloud actions, each built as plain HTTP requests.

    okta.user.suspend              POST   /api/v1/users/{id}/lifecycle/suspend
    okta.user.clear_sessions       DELETE /api/v1/users/{id}/sessions
    entra.user.disable             PATCH  graph /v1.0/users/{id}   {"accountEnabled": false}
    entra.user.revoke_sessions     POST   graph /v1.0/users/{id}/revokeSignInSessions
    google.user.suspend            PUT    admin directory users/{key}   {"suspended": true}
    aws.iam.deactivate_access_key  POST   iam  Action=UpdateAccessKey, Status=Inactive
    aws.iam.attach_deny_all        POST   iam  Action=AttachUserPolicy or AttachRolePolicy
    github.org.remove_member       DELETE /orgs/{org}/members/{username}

All of them are high risk, so each waits for approval. No vendor library is used: the
request is built here, signed here (SigV4 for AWS) and handed to the transport. Entra ID
and Google Workspace first ask for an access token; that request is shown in a dry run
too, with the client secret masked.

Not tested against the real services. The requests follow the public API references of
each vendor as read when this was written; the tests check the requests against those
shapes with a fake transport.
"""

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlencode

from trailgrep.aws.sigv4 import Credentials, sha256_hex, sign_headers

from .actions import (HIGH, USER_AGENT, Action, ActionError, Env, Param, ParamError,
                      check_url_template, register)

TOKEN_PLACEHOLDER = "access-token-from-the-request-above"
IAM_URL = "https://iam.amazonaws.com/"
IAM_VERSION = "2010-05-08"
DENY_ALL_ARN = "arn:aws:iam::aws:policy/AWSDenyAll"
GRAPH = "https://graph.microsoft.com/v1.0"
_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,99}\Z")
_ORG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
_ACCESS_KEY = re.compile(r"^[A-Z0-9]{16,128}\Z")
_USER_HELP = "a template, for example {{ alert.group.user }} or {{ input.user }}"


def _token(env: Env, url: str, form: List[Tuple[str, str]], what: str,
           ok: Tuple[int, ...] = (200,)) -> str:
    """Ask for an access token. In a dry run the request is shown and a placeholder is
    returned. The token is added to the mask before anything else can show it."""
    response = env.send("POST", url, {
        "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
        "User-Agent": USER_AGENT}, urlencode(form).encode("ascii"), ok=ok, what=what)
    if response is None:
        return TOKEN_PLACEHOLDER
    try:
        token = json.loads(bytes(response.body).decode("utf-8")).get("access_token")
    except (ValueError, AttributeError, UnicodeDecodeError):
        token = None
    if not isinstance(token, str) or not token:
        raise ActionError("%s did not return an access token." % what)
    env.mask.add(token)
    return token


def _json_headers(token: str, scheme: str = "Bearer") -> Dict[str, str]:
    return {"Authorization": "%s %s" % (scheme, token), "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": USER_AGENT}


class _Vendor(Action):
    risk = HIGH


# --------------------------------------------------------------------------- Okta

class _Okta(_Vendor):
    params = (
        Param("domain", "host", True, "your Okta domain, such as example.okta.com"),
        Param("api_token", "secret", True, "an Okta API token"),
        Param("user", "template", True, "the Okta user id or login; " + _USER_HELP),
    )
    binding = ("domain",)

    def target(self, env: Env) -> str:
        return "https://%s/api/v1/users/%s" % (env.params["domain"], env.segment("user"))


class OktaSuspend(_Okta):
    name = "okta.user.suspend"
    label = "Okta: suspend a user"
    about = ("Suspends an active Okta user, who can then no longer sign in. Okta refuses "
             "the request for a user who is not active, so it is not repeated.")

    def run(self, env: Env) -> Dict[str, Any]:
        url = self.target(env) + "/lifecycle/suspend"
        env.summary = "Suspend the Okta user %s in %s" % (env.need("user"), env.params["domain"])
        env.send("POST", url, _json_headers(env.params["api_token"], "SSWS"), what="Okta")
        return {"user": env.need("user"), "domain": env.params["domain"]}


class OktaClearSessions(_Okta):
    name = "okta.user.clear_sessions"
    label = "Okta: end a user's sessions"
    idempotent = True
    about = "Ends every Okta session of a user and, on request, revokes their OAuth tokens."
    params = _Okta.params + (
        Param("revoke_tokens", "bool", help="also revoke OpenID Connect and OAuth tokens"),)

    def run(self, env: Env) -> Dict[str, Any]:
        url = self.target(env) + "/sessions"
        if env.params.get("revoke_tokens") is True:
            url += "?oauthTokens=true"
        env.summary = "End the Okta sessions of %s in %s" % (env.need("user"),
                                                             env.params["domain"])
        env.send("DELETE", url, _json_headers(env.params["api_token"], "SSWS"), what="Okta")
        return {"user": env.need("user"), "domain": env.params["domain"]}


# ----------------------------------------------------------------------- Entra ID

class _Entra(_Vendor):
    idempotent = True
    params = (
        Param("tenant_id", "text", True, "the directory (tenant) id"),
        Param("client_id", "text", True, "the application (client) id"),
        Param("client_secret", "secret", True, "a client secret of that application"),
        Param("user", "template", True, "the object id or user principal name; " + _USER_HELP),
    )
    binding = ("tenant_id", "client_id")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        if not _TENANT.match(params["tenant_id"]):
            raise ParamError("tenant_id must be the directory id or its domain name",
                             "%s.tenant_id" % field)

    def token(self, env: Env) -> str:
        return _token(env, "https://login.microsoftonline.com/%s/oauth2/v2.0/token"
                      % env.params["tenant_id"], [
                          ("client_id", env.params["client_id"]),
                          ("client_secret", env.params["client_secret"]),
                          ("scope", "https://graph.microsoft.com/.default"),
                          ("grant_type", "client_credentials")], "Microsoft sign-in")


class EntraDisable(_Entra):
    name = "entra.user.disable"
    label = "Entra ID: disable a user"
    about = "Sets accountEnabled to false, which blocks new sign-ins for the user."

    def run(self, env: Env) -> Dict[str, Any]:
        user = env.segment("user")
        env.summary = "Disable the Entra ID user %s" % env.need("user")
        env.send("PATCH", "%s/users/%s" % (GRAPH, user), _json_headers(self.token(env)),
                 b'{"accountEnabled":false}', what="Microsoft Graph")
        return {"user": env.need("user")}


class EntraRevoke(_Entra):
    name = "entra.user.revoke_sessions"
    label = "Entra ID: revoke a user's sessions"
    about = "Invalidates the refresh tokens and session cookies issued to the user."

    def run(self, env: Env) -> Dict[str, Any]:
        user = env.segment("user")
        env.summary = "Revoke the Entra ID sessions of %s" % env.need("user")
        env.send("POST", "%s/users/%s/revokeSignInSessions" % (GRAPH, user),
                 _json_headers(self.token(env)), what="Microsoft Graph")
        return {"user": env.need("user")}


# --------------------------------------------------------------- Google Workspace

class GoogleSuspend(_Vendor):
    name = "google.user.suspend"
    label = "Google Workspace: suspend a user"
    idempotent = True
    about = ("Suspends a Google Workspace user through the Admin SDK. It signs in with an "
             "OAuth client and a refresh token of an administrator; a service account key "
             "is not supported.")
    params = (
        Param("client_id", "text", True, "the OAuth client id"),
        Param("client_secret", "secret", True, "the OAuth client secret"),
        Param("refresh_token", "secret", True, "a refresh token with the "
                                               "admin.directory.user scope"),
        Param("user", "template", True, "the primary email or the user id; " + _USER_HELP),
    )
    binding = ("client_id",)

    def run(self, env: Env) -> Dict[str, Any]:
        user = env.segment("user")
        env.summary = "Suspend the Google Workspace user %s" % env.need("user")
        token = _token(env, "https://oauth2.googleapis.com/token", [
            ("client_id", env.params["client_id"]),
            ("client_secret", env.params["client_secret"]),
            ("refresh_token", env.params["refresh_token"]),
            ("grant_type", "refresh_token")], "Google sign-in")
        env.send("PUT", "https://admin.googleapis.com/admin/directory/v1/users/%s" % user,
                 _json_headers(token), b'{"suspended":true}', what="The Google Admin SDK")
        return {"user": env.need("user")}


# ---------------------------------------------------------------------------- AWS

class _Aws(_Vendor):
    idempotent = True
    credentials = (
        Param("access_key_id", "text", True, "the access key id Trailgrep signs with"),
        Param("secret_access_key", "secret", True, "its secret access key"),
        Param("session_token", "secret", help="for temporary credentials"),
    )
    binding = ("access_key_id",)

    def call(self, env: Env, form: Dict[str, str]) -> None:
        body = urlencode(sorted(dict(form, Version=IAM_VERSION).items())).encode("ascii")
        signed = sign_headers(
            "POST", IAM_URL,
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
             "User-Agent": USER_AGENT},
            Credentials(env.params["access_key_id"], env.params["secret_access_key"],
                        env.params.get("session_token")),
            "us-east-1", "iam", payload_hash=sha256_hex(body),
            now=datetime.fromtimestamp(env.now, timezone.utc))
        env.send("POST", IAM_URL, signed, body, what="AWS IAM")


class AwsDeactivateKey(_Aws):
    name = "aws.iam.deactivate_access_key"
    label = "AWS: deactivate an access key"
    about = ("Sets an IAM access key to Inactive. The key is kept, so it can be switched "
             "on again in IAM.")
    params = _Aws.credentials + (
        Param("access_key", "template", True, "the access key id to deactivate, for example "
                                              "{{ alert.group.access_key }}"),
        Param("user_name", "template", help="the IAM user that owns the key; needed unless "
                                            "the key belongs to the signing user"),
    )

    def run(self, env: Env) -> Dict[str, Any]:
        key = env.need("access_key")
        if not _ACCESS_KEY.match(key):
            raise ActionError("`access_key` rendered to something that is not an access "
                              "key id.")
        form = {"Action": "UpdateAccessKey", "AccessKeyId": key, "Status": "Inactive"}
        user = env.text("user_name")
        if user:
            form["UserName"] = user
        env.summary = "Deactivate the AWS access key %s%s" % (
            key, " of the user %s" % user if user else "")
        self.call(env, form)
        return {"access_key": key, "user_name": user or None}


class AwsDenyAll(_Aws):
    name = "aws.iam.attach_deny_all"
    label = "AWS: attach the deny-all policy"
    about = ("Attaches the AWS managed policy AWSDenyAll to an IAM user or role. An "
             "explicit deny wins over every allow, so the identity can do nothing until "
             "the policy is detached.")
    params = _Aws.credentials + (
        Param("user_name", "template", help="the IAM user to block"),
        Param("role_name", "template", help="or the IAM role to block"),
    )

    def extra(self, params: Dict[str, Any], field: str) -> None:
        if ("user_name" in params) == ("role_name" in params):
            raise ParamError("set exactly one of user_name and role_name",
                             "%s.user_name" % field)

    def run(self, env: Env) -> Dict[str, Any]:
        kind = "user" if "user_name" in env.params else "role"
        name = env.need("%s_name" % kind, limit=128)
        env.summary = "Attach the deny-all policy to the AWS %s %s" % (kind, name)
        self.call(env, {"Action": "AttachUserPolicy" if kind == "user" else "AttachRolePolicy",
                        "UserName" if kind == "user" else "RoleName": name,
                        "PolicyArn": DENY_ALL_ARN})
        return {kind: name, "policy": DENY_ALL_ARN}


# ------------------------------------------------------------------------- GitHub

class GithubRemoveMember(_Vendor):
    name = "github.org.remove_member"
    label = "GitHub: remove an organization member"
    about = ("Removes a user from a GitHub organization. GitHub answers 404 for someone "
             "who is not a member, so it is not repeated.")
    params = (
        Param("org", "text", True, "the organization's login"),
        Param("token", "secret", True, "a token of an organization owner"),
        Param("username", "template", True, "the member's login; " + _USER_HELP),
        Param("api_url", "text", help="for GitHub Enterprise Server, such as "
                                      "https://github.example.com/api/v3"),
    )
    binding = ("api_url",)

    def extra(self, params: Dict[str, Any], field: str) -> None:
        if not _ORG.match(params["org"]):
            raise ParamError("org must be the organization's login", "%s.org" % field)
        if "api_url" in params:
            check_url_template(params["api_url"], "%s.api_url" % field)

    def run(self, env: Env) -> Dict[str, Any]:
        base = (env.params.get("api_url") or "https://api.github.com").rstrip("/")
        url = "%s/orgs/%s/members/%s" % (base, env.params["org"], env.segment("username"))
        env.summary = "Remove %s from the GitHub organization %s" % (env.need("username"),
                                                                    env.params["org"])
        env.send("DELETE", url, {
            "Authorization": "Bearer %s" % env.params["token"],
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": USER_AGENT}, ok=(204,), what="GitHub")
        return {"org": env.params["org"], "username": env.need("username")}


for _action in (OktaSuspend(), OktaClearSessions(), EntraDisable(), EntraRevoke(),
                GoogleSuspend(), AwsDeactivateKey(), AwsDenyAll(), GithubRemoveMember()):
    register(_action)
