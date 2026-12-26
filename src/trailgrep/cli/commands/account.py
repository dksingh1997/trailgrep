"""`auth` and `usage`.

`auth` is about sign-in: a user's own password, sessions and two-step sign-in, and what
an administrator does for someone else. The server lets only a signed-in user act on
their own account, never an API key, so those commands sign in: `--username` names the
user, and the password (and the code of an account with two-step sign-in) is asked for
on the terminal without being shown, or read from standard input, one value per line.
The session is ended when the command is done.

`usage quote` prints what a steady ingest would cost: the figures of
`GET /v1/usage/quote`.
"""

from typing import Any, Dict, List, Optional

from .. import output
from ..context import Context, interactive
from ..errors import CliError, UsageError
from ..parser import group, leaf

PROFILES = ("full", "lean", "compact", "slim")
STDIN_ORDER = ("Standard input, one value per line: the password of --username, then the "
               "sign-in code when the account has two-step sign-in%s.")


def register(commands: Any, common: Any) -> None:
    auth = group(commands, common, "auth", "Passwords, sessions and two-step sign-in")
    mfa = group(auth, common, "mfa", "Two-step sign-in (an authenticator app)")
    status = leaf(mfa, common, "status", mfa_status,
                  "Show whether two-step sign-in is on, for you or for another user",
                  epilog="Without --username or --user this shows the user of the API key. "
                         + STDIN_ORDER % "")
    _username(status, required=False)
    status.add_argument("--user", metavar="USER",
                        help="another user, by username or id (an administrator's view)")
    disable = leaf(mfa, common, "disable", mfa_disable,
                   "Turn your own two-step sign-in off",
                   epilog="Refused while the workspace requires two-step sign-in. "
                          + STDIN_ORDER % ", then a second code or a recovery code to "
                                          "confirm (a code works once)")
    _username(disable)
    codes = leaf(mfa, common, "recovery-codes", mfa_recovery_codes,
                 "Replace your recovery codes and print the ten new ones",
                 epilog="The old codes stop working. " + STDIN_ORDER
                        % ", then a second code from the authenticator to confirm (a code "
                          "works once)")
    _username(codes)
    reset = leaf(mfa, common, "reset", mfa_reset,
                 "Remove a user's authenticator and recovery codes (administrators)",
                 epilog="For someone who lost both. Their sessions end, and they set up a "
                        "new authenticator at the next sign-in when the workspace "
                        "requires one.")
    reset.add_argument("user", help="a username or a user id")
    reset.add_argument("--reason", metavar="TEXT", help="why, for the audit log")
    reset.add_argument("--yes", action="store_true", help="do not ask for confirmation")

    password = leaf(auth, common, "password", auth_password, "Change your own password",
                    epilog="Your other sessions end. " + STDIN_ORDER
                           % ", then the new password. An administrator sets someone "
                             "else's password in the web app or with PATCH /v1/users/{id}")
    _username(password)

    sessions = leaf(auth, common, "sessions", auth_sessions,
                    "List the sessions of a user, or end them",
                    epilog="With --user an administrator lists that user's sessions, and "
                           "--revoke ends them all. With --username you sign in and "
                           "--revoke-others ends every session of yours but this one. "
                           + STDIN_ORDER % "")
    _username(sessions, required=False)
    sessions.add_argument("--user", metavar="USER",
                          help="the user whose sessions to list, by username or id")
    sessions.add_argument("--revoke", action="store_true",
                          help="with --user, end every session of that user")
    sessions.add_argument("--revoke-others", action="store_true",
                          help="with --username, end your sessions on other devices")

    usage = group(commands, common, "usage", "Usage and cost")
    quote = leaf(usage, common, "quote", usage_quote,
                 "Quote what a steady ingest would cost",
                 epilog="The figures are those of GET /v1/usage/quote: one index, a year of "
                        "365 days in 12 equal months, under the workspace's price table. The "
                        "base fee of a month is its own line, beside the amount for the GB.")
    quote.add_argument("--gb-per-day", required=True, metavar="N",
                       help="the GB of logs a day, for example 250")
    quote.add_argument("--profile", choices=PROFILES,
                       help="how much of each event is indexed (default lean); the list "
                            "price is the same for every profile")
    quote.add_argument("--retention-days", type=int, metavar="N",
                       help="how long events are kept, in days (default 30)")
    quote.add_argument("--hosted-index", action="store_true",
                       help="the hosted service keeps the index instead of your bucket")
    from . import lifecycle
    lifecycle.register_usage(usage, common)     # the ingest budget


def _username(parser: Any, required: bool = True) -> None:
    parser.add_argument("--username", required=required, metavar="NAME",
                        help="the user to sign in as; the password is asked for, or read "
                             "from standard input")


# -- signing in --------------------------------------------------------------------------


class _Session(object):
    """A signed-in client for the length of a `with` block."""

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.client = None  # type: Any
        #: The password that signed in. Changing it asks the server to check it again.
        self.password = ""

    def __enter__(self) -> Any:
        from trailgrep.sdk import ApiError
        ctx = self.ctx
        name = ctx.args.username
        client = ctx.session_client()
        password = ctx.secret("Password for %s" % name)
        try:
            client.login(name, password)
        except ApiError as err:
            if err.code == "mfa_enrollment_required":
                raise CliError("This workspace requires two-step sign-in and %s has no "
                               "authenticator yet. Sign in to the web app once to set one "
                               "up, then run this again." % name)
            if err.code != "mfa_required":
                raise
            client.auth.mfa_verify(ctx.secret("Code from the authenticator app"))
        self.client, self.password = client, password
        return client

    def __exit__(self, *exc: Any) -> None:
        if self.client is not None:
            try:
                self.client.logout()
            except Exception as err:  # noqa: BLE001 - signing out must not hide the outcome
                self.ctx.log("sign-out failed: %s: %s" % (type(err).__name__, err))


def _find_user(client: Any, wanted: str) -> Dict[str, Any]:
    for user in client.users.iter():
        if wanted in (user.get("id"), user.get("username")):
            return user
    raise CliError("No user has the username or id %s. `trailgrep users list` shows the "
                   "users." % wanted)


def _both(ctx: Context) -> None:
    if ctx.args.username and ctx.args.user:
        raise UsageError("Give --username to sign in and see your own, or --user to see "
                         "someone else's as an administrator, not both.")


# -- two-step sign-in --------------------------------------------------------------------


def _mfa_pairs(found: Dict[str, Any], who: Optional[str]) -> List[Any]:
    state = "on" if found.get("enabled") else "being set up" if found.get("pending") else "off"
    pairs = [("user", who)] if who else []  # type: List[Any]
    pairs += [
        ("two-step sign-in", state), ("method", found.get("method")),
        ("required by the workspace", "yes" if found.get("required") else "no"),
        ("recovery codes left", found.get("recovery_codes_left")),
        ("set up", output.short_time(found.get("confirmed_at"))),
        ("last used", output.short_time(found.get("last_used_at"))),
    ]
    if "session_passed" in found:
        pairs.append(("this sign-in passed it", "yes" if found.get("session_passed") else "no"))
    if found.get("exempt"):
        pairs.append(("exempt", "yes: no password sign-in to protect"))
    return pairs


def mfa_status(ctx: Context) -> None:
    _both(ctx)
    args = ctx.args
    if args.user:
        client = ctx.client()
        user = _find_user(client, args.user)
        found = dict((client.users.sessions(user["id"]) or {}).get("mfa") or {})
        ctx.emit_record(dict(found, user_id=user["id"], username=user.get("username")),
                        _mfa_pairs(found, user.get("username") or user["id"]))
        return
    if args.username:
        with _Session(ctx) as client:
            found = client.auth.mfa_status()
        ctx.emit_record(found, _mfa_pairs(found, args.username))
        return
    if not ctx.remote:
        raise UsageError("Say whose: --user NAME for any user of this data directory, or "
                         "--username NAME to sign in and see your own.")
    found = ctx.client().auth.mfa_status()
    ctx.emit_record(found, _mfa_pairs(found, None))


def mfa_disable(ctx: Context) -> None:
    with _Session(ctx) as client:
        done = client.auth.mfa_disable(ctx.secret("A new code, or a recovery code, to "
                                                  "confirm"))
    ctx.emit(dict(done or {}, username=ctx.args.username),
             "Two-step sign-in is off for %s." % ctx.args.username)


def mfa_recovery_codes(ctx: Context) -> None:
    with _Session(ctx) as client:
        found = client.auth.mfa_recovery_codes(ctx.secret("A new code from the authenticator "
                                                          "app to confirm"))
    codes = [str(code) for code in (found or {}).get("recovery_codes") or []]
    if ctx.json:
        ctx.write(output.to_json({"recovery_codes": codes}))
    else:
        for code in codes:
            ctx.write(code)
    ctx.note("Store these %d codes now: they are not shown again, and the old ones no "
             "longer work. Each signs you in once when the authenticator is not at hand."
             % len(codes))


def mfa_reset(ctx: Context) -> None:
    args = ctx.args
    client = ctx.client()
    user = _find_user(client, args.user)
    name = user.get("username") or user["id"]
    if not args.yes:
        if not interactive(ctx.stdin):
            raise UsageError("This removes the authenticator and the recovery codes of %s "
                             "and ends their sessions. Pass --yes to go ahead." % name)
        if not ctx.confirm("Remove the authenticator and recovery codes of %s and end their "
                           "sessions? Type the username to confirm:" % name, str(name)):
            raise CliError("Nothing was changed: the name did not match.")
    done = client.users.reset_mfa(user["id"], reason=args.reason)
    ctx.emit(done, "Removed the authenticator of %s and ended their sessions." % name
             if (done or {}).get("reset")
             else "%s had no authenticator. Nothing was changed." % name)


# -- password and sessions ---------------------------------------------------------------


def auth_password(ctx: Context) -> None:
    session = _Session(ctx)
    with session as client:
        done = client.auth.change_password(session.password, ctx.secret("New password"))
    ended = int((done or {}).get("sessions_ended") or 0)
    ctx.emit(dict(done or {}, username=ctx.args.username),
             "Changed the password of %s. %d other session%s ended."
             % (ctx.args.username, ended, "" if ended == 1 else "s"))


SESSION_COLUMNS = [
    ("id", "id"), ("started", lambda row: output.short_time(row.get("started_at")
                                                              or row.get("created_at"))),
    ("last used", lambda row: output.short_time(row.get("last_seen_at")
                                                or row.get("last_used_at"))),
    ("expires", lambda row: output.short_time(row.get("expires_at"))),
    ("from", lambda row: row.get("ip") or row.get("remote_ip")),
    ("with", lambda row: row.get("user_agent")), ("via", "via"),
]


def auth_sessions(ctx: Context) -> None:
    _both(ctx)
    args = ctx.args
    if args.user:
        if args.revoke_others:
            raise UsageError("--revoke-others ends your own other sessions and goes with "
                             "--username. For --user, --revoke ends all of that user's.")
        client = ctx.client()
        user = _find_user(client, args.user)
        name = user.get("username") or user["id"]
        if args.revoke:
            done = client.users.revoke_sessions(user["id"])
            ended = int((done or {}).get("revoked") or 0)
            ctx.emit(done, "Ended %d session%s of %s." % (ended, "" if ended == 1 else "s",
                                                           name))
            return
        found = client.users.sessions(user["id"]) or {}
        ctx.emit_list(found.get("items") or [], SESSION_COLUMNS,
                      "%s has no session: nobody is signed in as them." % name,
                      extra={"user_id": user["id"], "mfa": found.get("mfa")})
        return
    if not args.username:
        raise UsageError("Say whose: --user NAME to list or end a user's sessions as an "
                         "administrator, or --username NAME with --revoke-others to end "
                         "your own sessions on other devices.")
    if args.revoke:
        raise UsageError("--revoke ends every session of a user and goes with --user. For "
                         "your own, --revoke-others keeps the one you are using.")
    if not args.revoke_others:
        raise UsageError("With --username this command ends your sessions on other "
                         "devices: add --revoke-others. To list a user's sessions, use "
                         "--user NAME.")
    with _Session(ctx) as client:
        done = client.auth.revoke_other_sessions()
    ended = int((done or {}).get("revoked") or 0)
    ctx.emit(dict(done or {}, username=args.username),
             "Ended %d other session%s of %s." % (ended, "" if ended == 1 else "s",
                                                  args.username))


# -- usage -------------------------------------------------------------------------------


def _amount(value: Any, currency: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return output.EMPTY
    return "%s %s" % (format(value, ",.2f"), currency or "")


def _gb(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return output.EMPTY
    return "%s GB" % format(value, ",.2f")


def _rate(value: Any, currency: Any) -> str:
    """A rate per GB: every digit it has, and at least two decimal places."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return output.EMPTY
    whole, _, rest = format(value, ".6f").partition(".")
    return "%s.%s %s" % (whole, rest.rstrip("0").ljust(2, "0"), currency or "")


def usage_quote(ctx: Context) -> None:
    args = ctx.args
    try:
        if not float(args.gb_per_day) >= 0:
            raise ValueError(args.gb_per_day)
    except ValueError:
        raise UsageError("--gb-per-day: %r is not a number of GB a day, for example 250."
                         % args.gb_per_day)
    if args.retention_days is not None and args.retention_days < 1:
        raise UsageError("--retention-days must be 1 or more.")
    found = ctx.client().usage.quote(args.gb_per_day, profile=args.profile,
                                     retention_days=args.retention_days,
                                     hosted_index=True if args.hosted_index else None)
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    month, year = found.get("month") or {}, found.get("year") or {}
    currency = found.get("currency")
    ctx.write(output.record([
        ("ingest", "%s a day" % _gb(found.get("gb_per_day"))),
        ("profile", found.get("profile")),
        ("retention", "%s days" % found.get("retention_days")),
        ("index kept by", "the hosted service" if found.get("hosted_index")
         else "your bucket"),
        ("price basis", {"hosted_price": "the hosted list price",
                         "price_table": "this workspace's price table"}.get(
                             found.get("basis"), found.get("basis"))),
        ("base fee a month", _amount(found.get("base_per_month"), currency)),
        ("rate per GB", _rate(found.get("rate_per_gb"), currency)),
    ] + ([("free each month", _gb(found.get("free_gb_per_month")))]
         if found.get("free_gb_per_month") else []) + [
        ("month", "%s ingested, %s billable" % (_gb(month.get("gb")),
                                                _gb(month.get("billable_gb")))),
        ("month usage", _amount(month.get("usage_amount"), currency)),
        ("month base fee", _amount(month.get("base_amount"), currency)),
        ("month amount", _amount(month.get("amount"), currency)),
        ("year", "%s ingested" % _gb(year.get("gb"))),
        ("year usage", _amount(year.get("usage_amount"), currency)),
        ("year base fee", _amount(year.get("base_amount"), currency)),
        ("year amount", _amount(year.get("amount"), currency)),
        ("effective rate per GB", "%s %s" % (found.get("effective_rate_per_gb"), currency or "")
         if found.get("effective_rate_per_gb") is not None else None),
    ]))
    for line in found.get("assumptions") or []:
        ctx.note(line)
    if found.get("note"):
        ctx.note(found["note"])
