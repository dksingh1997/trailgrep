"""Microsoft identity platform sign-in shared by the Microsoft collectors.

Documentation:
https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow

`POST https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token` with
`grant_type=client_credentials`, the application (client) ID, a client secret and
`scope=<resource>/.default` gives a bearer token for the application permissions that
an administrator has consented to. Certificate credentials are not supported.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

from .base import ConfigField, clean_base_url
from .errors import ConfigError
from .oauth import BearerAuth

_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

TENANT = ConfigField("tenant_id", "Directory (tenant) ID",
                     help="The GUID of the Microsoft Entra tenant.")
CLIENT_ID = ConfigField("client_id", "Application (client) ID")
LOGIN_URL = ConfigField("login_url", "Sign-in URL", required=False,
                        default="https://login.microsoftonline.com",
                        help="Change only for a national cloud, for example "
                             "`https://login.microsoftonline.us`.")


def guid(value: object, field_name: str) -> str:
    """A lower-case GUID, or a ConfigError naming the field."""
    text = str(value).strip().lower()
    if not _GUID.match(text):
        raise ConfigError("%s must be a GUID such as 00001111-aaaa-2222-bbbb-3333cccc4444"
                          % field_name)
    return text


class MicrosoftAppAuth(BearerAuth):
    """Client-credentials tokens for one resource (`resource_url`) of one tenant."""

    resource_url = ""

    def configure_auth(self) -> None:
        """Check the tenant and derive the token URL. Call from `configure`."""
        self.tenant_id = guid(self.config["tenant_id"], "tenant_id")
        login = clean_base_url(self.config["login_url"], "login_url")
        self.token_url = "%s/%s/oauth2/v2.0/token" % (login, self.tenant_id)

    def fetch_token(self) -> Tuple[str, Optional[float]]:
        return self.client_credentials(
            self.token_url, self.config["client_id"], self.config["client_secret"],
            {"scope": self.resource_url + "/.default"})
