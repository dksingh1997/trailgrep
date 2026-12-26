"""Short-lived access tokens for collectors.

Many vendors do not accept a long-lived key on their data API. The collector first swaps
its credentials for an access token and sends that as `Authorization: Bearer <token>`.
`BearerAuth` holds what those collectors share:

- the token is kept in memory only (never in the cursor) until shortly before it expires;
- a 401 on a request that carried a token which had worked before means the token was
  revoked or expired early, so it is replaced once and the request is sent again;
- a 401 on a brand-new token is a real authentication failure and is raised;
- the token counts as a secret, so it is removed from error text like the credentials.

Use it as the first base class: `class ExampleCollector(BearerAuth, WindowCollector)`.
"""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

from .base import json_body
from .errors import AuthError, CollectorError, HttpError, RateLimited
from .transport import Request, Response

_FORM = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}


class BearerAuth:
    """Mixin that caches an access token and renews it when it expires or is refused."""

    token_margin_seconds = 60.0       # renew this long before the token expires
    token_lifetime_seconds = 3600.0   # assumed when the vendor does not say

    _token: Optional[str] = None
    _token_expires = 0.0
    _token_proven = False

    # -- what a subclass provides -------------------------------------------------------

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        """Ask for a new token. Returns `(token, lifetime in seconds or None)`.

        A lifetime of 0 means "do not cache": the token is fetched again for each request.
        """
        raise NotImplementedError

    # -- token handling -----------------------------------------------------------------

    def access_token(self) -> str:
        """A valid access token, from the cache when it has one."""
        if self._token and self.clock() < self._token_expires:
            return self._token
        token, lifetime = self.fetch_token()
        if not isinstance(token, str) or not token:
            raise AuthError(401, "%s: the token response holds no access token"
                            % self.source_type)
        if lifetime is None:
            lifetime = self.token_lifetime_seconds
        if token != self._token:
            self._token_proven = False
        self._token = token
        # Renew early, but never spend more than a quarter of a short-lived token.
        self._token_expires = self.clock() + lifetime - min(self.token_margin_seconds,
                                                             lifetime / 4.0)
        return token

    def forget_token(self) -> None:
        """Drop the cached token, so the next request fetches a new one."""
        self._token_expires = 0.0

    def bearer(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Request headers with the access token."""
        headers = {"Authorization": "Bearer %s" % self.access_token(),
                   "Accept": "application/json"}
        headers.update(extra or {})
        return headers

    def secret_values(self) -> List[str]:
        values = super().secret_values()  # type: ignore[misc]
        if self._token:
            values.append(self._token)
        return values

    def send(self, request: Request) -> Response:
        """Send a request; replace a token that stopped working and try once more."""
        sent_with = self._token
        carries_token = bool(sent_with) and (
            request.headers.get("Authorization") == "Bearer %s" % sent_with)
        try:
            response = super().send(request)  # type: ignore[misc]
        except AuthError as err:
            if err.status != 401 or not carries_token or not self._token_proven:
                raise
            self.forget_token()
            renewed = self.access_token()
            if renewed == sent_with:
                raise
            headers = dict(request.headers)
            headers["Authorization"] = "Bearer %s" % renewed
            response = super().send(  # type: ignore[misc]
                dataclasses.replace(request, headers=headers))
        if carries_token or request.headers.get("Authorization") == "Bearer %s" % self._token:
            self._token_proven = True
        return response

    # -- the usual ways to get a token --------------------------------------------------

    def token_request(self, request: Request) -> Dict[str, Any]:
        """Send a token request and return its JSON object.

        Any refusal by the token endpoint is an `AuthError`: OAuth servers answer 400
        (`invalid_client`) as often as 401 for bad credentials.
        """
        try:
            answer = json_body(super().send(request))  # type: ignore[misc]
        except RateLimited:
            raise
        except HttpError as err:
            if 400 <= err.status < 500 and not isinstance(err, AuthError):
                raise AuthError(err.status, str(err).split(": ", 1)[-1])
            raise
        if not isinstance(answer, dict):
            raise AuthError(401, "%s: the token response is not an object" % self.source_type)
        return answer

    def client_credentials(self, url: str, client_id: str, client_secret: str,
                           extra: Optional[Dict[str, str]] = None
                           ) -> Tuple[str, Optional[float]]:
        """The OAuth 2.0 client-credentials grant, with the credentials in the form body."""
        form = {"grant_type": "client_credentials", "client_id": client_id,
                "client_secret": client_secret}
        form.update(extra or {})
        answer = self.token_request(Request(
            "POST", url, dict(_FORM), urlencode(form).encode("utf-8"),
            timeout=self.request_timeout))
        return answer.get("access_token"), lifetime_of(answer.get("expires_in"))


class ProvidedToken(BearerAuth):
    """For collectors that are handed a token provider instead of credentials.

    The provider is called for every request and is expected to do its own caching. When
    a request is refused with 401 the provider is asked once more; the request is sent
    again only if it returns a different token.
    """

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        if self.token_provider is None:
            raise AuthError(401, "%s needs a token_provider" % self.source_type)
        try:
            token = self.token_provider()
        except CollectorError:
            raise
        except Exception as err:  # noqa: BLE001 - the provider is caller-supplied code
            raise AuthError(401, "token provider failed: %s" % type(err).__name__)
        if not isinstance(token, str) or not token:
            raise AuthError(401, "token provider returned no access token")
        return token, 0.0


def lifetime_of(value: Any) -> Optional[float]:
    """A token lifetime in seconds from an `expires_in` value; None when it is unusable."""
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    return seconds if seconds > 0 else None
