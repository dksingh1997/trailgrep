"""Snowflake login history (`snowflake:login`), rows of `ACCOUNT_USAGE.LOGIN_HISTORY`.

Documentation:
https://docs.snowflake.com/en/sql-reference/account-usage/login_history
https://docs.snowflake.com/en/sql-reference/account-usage
https://docs.snowflake.com/en/user-guide/programmatic-access-tokens
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, ecs, ip, safe, text

_YES = ("yes", "true", "1")
_NO = ("no", "false", "0")


def column(event: Dict[str, Any], name: str) -> Any:
    """A column value by name. Snowflake returns upper-case names; accept lower case too."""
    value = event.get(name)
    return value if value is not None else event.get(name.lower())


def setup_notes(source_id: str, view: str, database_role: str, extra: str) -> str:
    """Setup steps shared by the Snowflake sources; only the view and its role differ."""
    return """\
1. As an account administrator, create a role that can read only what this source
   needs, and let it use a warehouse (X-Small with a short auto-suspend is enough):

       CREATE ROLE TRAILGREP_READER;
       GRANT DATABASE ROLE SNOWFLAKE.%(role)s TO ROLE TRAILGREP_READER;
       GRANT USAGE ON WAREHOUSE <warehouse> TO ROLE TRAILGREP_READER;

   `SNOWFLAKE.%(role)s` is the database role Snowflake lists for
   `ACCOUNT_USAGE.%(view)s`. It grants SELECT on a set of views and nothing else. Do
   not grant IMPORTED PRIVILEGES on the SNOWFLAKE database; that is far broader.
2. Create a service user for the collector:

       CREATE USER TRAILGREP_COLLECTOR TYPE = SERVICE DEFAULT_ROLE = TRAILGREP_READER
         DEFAULT_WAREHOUSE = <warehouse>;
       GRANT ROLE TRAILGREP_READER TO USER TRAILGREP_COLLECTOR;

3. A service user can use a programmatic access token only when a network policy
   applies to it. Create one that allows the address Trailgrep connects from and set it
   on the user (`ALTER USER TRAILGREP_COLLECTOR SET NETWORK_POLICY = <policy>`).
4. Generate the token, limited to the role, and copy the secret; it is shown once:

       ALTER USER TRAILGREP_COLLECTOR ADD PROGRAMMATIC ACCESS TOKEN TRAILGREP_TOKEN
         ROLE_RESTRICTION = 'TRAILGREP_READER' DAYS_TO_EXPIRY = 90;

   The source stops when the token expires, so plan to rotate it.
5. In Trailgrep add a pull source of type `%(source)s` with the account identifier (for
   example `myorg-myaccount`), the token and the warehouse. One user and token can
   serve all Snowflake sources if the role holds the database roles of each.
6. Key-pair (JWT) authentication is not supported. An OAuth access token works in
   place of the programmatic access token, but Trailgrep cannot renew it by itself.
7. %(extra)s
8. Every poll runs one query on the warehouse, which Snowflake bills, so there is
   little point in polling more often than every 15 to 30 minutes.
""" % {"role": database_role, "view": view, "source": source_id, "extra": extra}


def _outcome(value: Any) -> str:
    if isinstance(value, bool):
        return SUCCESS if value else FAILURE
    found = (text(value) or "").lower()
    if found in _YES:
        return SUCCESS
    return FAILURE if found in _NO else UNKNOWN


def _client(event: Dict[str, Any]) -> Optional[str]:
    parts = [part for part in (text(column(event, "REPORTED_CLIENT_TYPE")),
                               text(column(event, "REPORTED_CLIENT_VERSION"))) if part]
    return " ".join(parts) or None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one login history row to the `ecs` object."""
    outcome = _outcome(column(event, "IS_SUCCESS"))
    failed = outcome == FAILURE
    action = text(column(event, "EVENT_TYPE"))
    if action is None and column(event, "EVENT_ID") is None:
        return {}
    return ecs({
        "event.action": action or "LOGIN",
        "event.outcome": outcome,
        "event.provider": "snowflake",
        "user.name": text(column(event, "USER_NAME")),
        "source.ip": ip(column(event, "CLIENT_IP")),
        "user_agent.original": _client(event),
        "error.code": text(column(event, "ERROR_CODE")) if failed else None,
        "error.message": text(column(event, "ERROR_MESSAGE")) if failed else None,
    })


SETUP = setup_notes(
    "snowflake:login", "LOGIN_HISTORY", "SECURITY_VIEWER",
    "Snowflake fills this view up to 2 hours late, so Trailgrep only asks for logins\n"
    "   older than that. Expect events about 2 hours after they happen.")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "EVENT_ID": "24518190371",
        "EVENT_TIMESTAMP": "2026-12-20 08:14:22.317 +0000",
        "EVENT_TYPE": "LOGIN",
        "USER_NAME": "JSMITH",
        "CLIENT_IP": "198.51.100.17",
        "REPORTED_CLIENT_TYPE": "SNOWFLAKE_UI",
        "REPORTED_CLIENT_VERSION": "9.38.2",
        "FIRST_AUTHENTICATION_FACTOR": "PASSWORD",
        "SECOND_AUTHENTICATION_FACTOR": "PASSKEY",
        "IS_SUCCESS": "YES",
        "ERROR_CODE": None,
        "ERROR_MESSAGE": None,
        "RELATED_EVENT_ID": "0",
        "CONNECTION": None,
        "CLIENT_PRIVATE_LINK_ID": None,
        "FIRST_AUTHENTICATION_FACTOR_ID": None,
        "SECOND_AUTHENTICATION_FACTOR_ID": None,
        "LOGIN_DETAILS": None,
        "AUTHORIZING_INTEGRATION_NAME": None,
    },
    {
        "EVENT_ID": "24518190944",
        "EVENT_TIMESTAMP": "2026-12-20 08:20:05.902 +0000",
        "EVENT_TYPE": "LOGIN",
        "USER_NAME": "ETL_LOADER",
        "CLIENT_IP": "203.0.113.54",
        "REPORTED_CLIENT_TYPE": "PYTHON_DRIVER",
        "REPORTED_CLIENT_VERSION": "3.12.4",
        "FIRST_AUTHENTICATION_FACTOR": "PASSWORD",
        "SECOND_AUTHENTICATION_FACTOR": None,
        "IS_SUCCESS": "NO",
        "ERROR_CODE": "390100",
        "ERROR_MESSAGE": "INCORRECT_USERNAME_PASSWORD",
        "RELATED_EVENT_ID": "0",
        "CONNECTION": None,
        "CLIENT_PRIVATE_LINK_ID": None,
        "FIRST_AUTHENTICATION_FACTOR_ID": None,
        "SECOND_AUTHENTICATION_FACTOR_ID": None,
        "LOGIN_DETAILS": None,
        "AUTHORIZING_INTEGRATION_NAME": None,
    },
)

SOURCE = register(SourceType(
    id="snowflake:login",
    title="Snowflake login history",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("EVENT_TIMESTAMP", "event_timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
