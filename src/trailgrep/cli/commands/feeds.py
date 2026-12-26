"""`trailgrep feeds`: threat-intelligence feeds.

    trailgrep feeds list [--presets]
    trailgrep feeds show <name>
    trailgrep feeds add --preset NAME [--every DURATION] [--expire-after DURATION|never]
                     [--max-age DURATION]
    trailgrep feeds add <name> --url URL --type plain|csv|misp|stix|taxii [--title TEXT]
                     [--table NAME] [--option NAME=VALUE ...] [--every DURATION]
                     [--expire-after DURATION|never] [--max-age DURATION]
                     [--header "NAME: VALUE" ...] [--username NAME] [--password] [--token]
                     [--secret-header NAME ...] [--allow-http] [--allow-private]
    trailgrep feeds refresh <name>
    trailgrep feeds test <name> | --preset NAME | --url URL --type TYPE [the options of add]
    trailgrep feeds remove <name>

A feed is a list of indicators somebody else publishes. The server fetches it on a
schedule and writes it to a lookup table (`/v1/threat-feeds`). `add`, `refresh` and
`test` make the server fetch the feed: with `--api-url` that is the server, with
`--data-dir` this command.

A password, a token and the value of a `--secret-header` are never taken from the
command line, where the shell history and the process list would keep them. They are
asked for without being shown, or read from standard input, one per line: the password,
the token, then each secret header in the order given. No answer of the server carries
them, so nothing here prints them either.

A fetch that fails is exit status 1 with the server's reason: for `add` the feed is
saved all the same, for `refresh` the lookup table is as it was, for `test` nothing is
saved in either case.
"""

import json
import re
from typing import Any, Dict, List
from urllib.parse import urlsplit, urlunsplit

from .. import output
from ..context import Context
from ..errors import CliError, UsageError
from ..parser import group, leaf

TYPES = ("plain", "csv", "misp", "stix", "taxii")
_DURATION = re.compile(r"^(\d+)\s*([smhdw]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_FEED_PREFIX = re.compile(r"^feed [A-Za-z0-9_-]+: ", re.IGNORECASE)
#: The options that define a feed of your own; a built-in feed takes none of them.
_OWN = (("url", "--url"), ("type", "--type"), ("title", "--title"), ("table", "--table"),
        ("option", "--option"), ("header", "--header"), ("username", "--username"),
        ("password", "--password"), ("token", "--token"),
        ("secret_header", "--secret-header"), ("allow_http", "--allow-http"),
        ("allow_private", "--allow-private"))
_SCHEDULE = (("every", "--every"), ("expire_after", "--expire-after"),
             ("max_age", "--max-age"))


def register_feeds(commands: Any, common: Any) -> None:
    feeds = group(commands, common, "feeds", "Manage threat-intelligence feeds")
    listing = leaf(feeds, common, "list", feeds_list,
                   "List the threat feeds with their status and indicator counts")
    listing.add_argument("--presets", action="store_true",
                         help="list the built-in feeds with their licence instead")
    show = leaf(feeds, common, "show", feeds_show,
                "Show one feed: its schedule, last refresh, indicators and last error")
    show.add_argument("name", help="the name of the feed")

    add = leaf(feeds, common, "add", feeds_add,
               "Turn on a built-in feed, or add a feed of your own",
               epilog="The feed is fetched once as it is added, so its lookup table is "
                      "there at once. Try a feed of your own with `trailgrep feeds test` "
                      "first. Secrets are asked for, or read from standard input one per "
                      "line: the password, the token, then each --secret-header. Write "
                      "${NAME} in the URL or a header to have the server read that part "
                      "from its own environment.")
    add.add_argument("name", nargs="?",
                     help="the name of your feed; its lookup table gets the same name")
    add.add_argument("--preset", metavar="NAME",
                     help="a built-in feed: cisa_kev, tor_exit_nodes or feodo_tracker "
                          "(`trailgrep feeds list --presets` shows them)")
    _definition_options(add)

    refresh = leaf(feeds, common, "refresh", feeds_refresh,
                   "Fetch a feed now, due or not, and write its lookup table")
    refresh.add_argument("name", help="the name of the feed")

    test = leaf(feeds, common, "test", feeds_test,
                "Fetch and parse a feed once and show its first indicators; saves nothing",
                epilog="Name a saved feed, a built-in feed with --preset, or a feed that "
                       "is not saved yet with --url and --type. A saved feed with more "
                       "options tries those changes on it.")
    test.add_argument("name", nargs="?", help="the name of a saved feed")
    test.add_argument("--preset", metavar="NAME", help="a built-in feed")
    _definition_options(test)

    remove = leaf(feeds, common, "remove", feeds_remove,
                  "Stop fetching a feed. Its lookup table stays")
    remove.add_argument("name", help="the name of the feed")


def _definition_options(command: Any) -> None:
    command.add_argument("--url", metavar="URL",
                         help="the https address of the feed; for taxii the API root, for "
                              "misp the feed's base address")
    command.add_argument("--type", choices=TYPES,
                         help="plain (one indicator on each line), csv, misp, stix or taxii")
    command.add_argument("--title", metavar="TEXT", help="shown in lists (default: the name)")
    command.add_argument("--table", metavar="NAME",
                         help="another name for the lookup table (default: the feed's name)")
    command.add_argument("--option", action="append", default=[], metavar="NAME=VALUE",
                         help="a setting of the type, such as collection=NAME for taxii or "
                              "mapping='{\"indicator\": \"ip\"}' for csv; a value that is "
                              "JSON is sent as JSON; repeat for more")
    command.add_argument("--every", metavar="DURATION",
                         help="how often the feed is fetched: seconds, or 30m, 12h, 1d "
                              "(default 1h; a built-in feed has its own)")
    command.add_argument("--expire-after", metavar="DURATION",
                         help="drop an indicator this long after the feed last listed it "
                              "(default 30d); `never` keeps it for ever")
    command.add_argument("--max-age", metavar="DURATION",
                         help="also drop listed indicators that are older than this")
    command.add_argument("--header", action="append", default=[], metavar='"NAME: VALUE"',
                         help="an extra request header; repeat for more. For a secret "
                              "value use --secret-header")
    command.add_argument("--username", metavar="NAME", help="HTTP basic authentication")
    command.add_argument("--password", action="store_true",
                         help="ask for the password of --username")
    command.add_argument("--token", action="store_true",
                         help="ask for a token, sent as `Authorization: Bearer`")
    command.add_argument("--secret-header", action="append", default=[], metavar="NAME",
                         help="ask for the value of this request header, for example "
                              "X-Api-Key; repeat for more")
    command.add_argument("--allow-http", action="store_true",
                         help="fetch over plain http (needs settings:write)")
    command.add_argument("--allow-private", action="store_true",
                         help="fetch from an address on the server's own network (needs "
                              "settings:write)")


# -- what the options say ----------------------------------------------------------------


def _seconds(option: str, text: str) -> int:
    found = _DURATION.match(text.strip().lower())
    if not found or int(found.group(1)) < 1:
        raise UsageError("%s: %r is not a duration. Write seconds, or 30m, 12h, 1d, 2w."
                         % (option, text))
    return int(found.group(1)) * _UNITS[found.group(2)]


def _schedule(args: Any) -> Dict[str, Any]:
    """The schedule options that were given. `--expire-after never` is sent as null."""
    out = {}  # type: Dict[str, Any]
    if args.every is not None:
        out["interval_seconds"] = _seconds("--every", args.every)
    if args.expire_after is not None:
        never = args.expire_after.strip().lower() == "never"
        out["expire_after_seconds"] = None if never else _seconds("--expire-after",
                                                                  args.expire_after)
    if args.max_age is not None:
        out["max_age_seconds"] = _seconds("--max-age", args.max_age)
    return out


def _given(args: Any, options: Any) -> List[str]:
    return [flag for name, flag in options if getattr(args, name)]


def _definition(ctx: Context) -> Dict[str, Any]:
    """The fields of a feed of your own that the options give. Every option is checked
    before the first secret is asked for."""
    args = ctx.args
    body = {}  # type: Dict[str, Any]
    for name in ("url", "type", "title", "table", "username"):
        if getattr(args, name):
            body[name] = getattr(args, name)
    options = {}  # type: Dict[str, Any]
    for item in args.option:
        name, sign, value = item.partition("=")
        if not sign or not name.strip():
            raise UsageError("--option takes NAME=VALUE, for example --option "
                             "collection=indicators.")
        try:
            options[name.strip()] = json.loads(value)
        except ValueError:
            options[name.strip()] = value
    if options:
        body["options"] = options
    headers = {}  # type: Dict[str, str]
    for item in args.header:
        name, sign, value = item.partition(":")
        if not sign or not name.strip() or not value.strip():
            raise UsageError("--header takes \"NAME: VALUE\", for example --header "
                             "\"Accept: text/plain\".")
        headers[name.strip()] = value.strip()
    for name in args.secret_header:
        if not name.strip() or ":" in name:
            raise UsageError("--secret-header takes the name of the header only; its "
                             "value is asked for.")
    if args.password and not args.username:
        raise UsageError("--password goes with --username NAME.")
    if args.allow_http:
        body["allow_http"] = True
    if args.allow_private:
        body["allow_private"] = True
    body.update(_schedule(args))
    if args.password:
        body["password"] = ctx.secret("Password of %s for the feed" % args.username)
    if args.token:
        body["bearer_token"] = ctx.secret("Bearer token for the feed")
    for name in args.secret_header:
        headers[name.strip()] = ctx.secret("Value of the header %s" % name.strip())
    if headers:
        body["headers"] = headers
    return body


# -- how a feed is shown -----------------------------------------------------------------


def _every(seconds: Any) -> Any:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1:
        return None
    for unit in ("w", "d", "h", "m"):
        if seconds % _UNITS[unit] == 0:
            return "%d%s" % (seconds // _UNITS[unit], unit)
    return "%ds" % seconds


def _kinds(by_kind: Any) -> str:
    if not isinstance(by_kind, dict) or not by_kind:
        return ""
    return ", ".join("%s %s" % (count, kind) for kind, count in sorted(by_kind.items()))


def _indicators(feed: Dict[str, Any]) -> str:
    found = feed.get("indicators") or {}
    kinds = _kinds(found.get("by_kind"))
    return "%s%s" % (found.get("total", 0), " (%s)" % kinds if kinds else "")


def _last_refresh(feed: Dict[str, Any]) -> str:
    return output.short_time((feed.get("last_refresh") or {}).get("at"))


def _error(feed: Dict[str, Any]) -> str:
    return output.one_line((feed.get("last_error") or {}).get("message") or "")


def _credentials(feed: Dict[str, Any]) -> str:
    """What the server keeps secret for the feed, in words. The values are never sent."""
    kept = []
    if feed.get("url_has_credentials"):
        kept.append("a key or a user name in the URL")
    if feed.get("has_password"):
        kept.append("a password")
    if feed.get("has_bearer_token"):
        kept.append("a bearer token")
    masked = sorted(name for name, value in (feed.get("headers") or {}).items()
                    if value == "***")
    if masked:
        kept.append("the header%s %s" % ("" if len(masked) == 1 else "s", ", ".join(masked)))
    return ", ".join(kept) or "none"


FEED_COLUMNS = [
    ("name", "id"), ("type", "type"), ("every", "schedule.every"), ("status", "status"),
    ("indicators", "indicators.total"), ("last refresh", _last_refresh),
    ("table", "table"), ("managed by", "managed_by"),
]
PRESET_COLUMNS = [
    ("preset", "id"), ("what", "title"),
    ("every", lambda row: _every(row.get("interval_seconds"))),
    ("on", lambda row: "yes" if row.get("enabled") else "no"),
    ("needs a key", lambda row: "yes" if row.get("needs_key") else "no"),
]
INDICATOR_COLUMNS = [
    ("indicator", "indicator"), ("type", "type"),
    ("first seen", lambda row: output.short_time(row.get("first_seen"))),
    ("last seen", lambda row: output.short_time(row.get("last_seen"))),
    ("confidence", "confidence"), ("tags", "tags"),
]


def _pairs(feed: Dict[str, Any]) -> List[Any]:
    schedule = feed.get("schedule") or {}
    change = feed.get("last_change")
    expire = feed.get("expire_after_seconds")
    pairs = [
        ("name", feed.get("id")), ("title", feed.get("title")), ("type", feed.get("type")),
        ("url", feed.get("url")), ("credentials", _credentials(feed)),
        ("table", feed.get("table")), ("managed by", feed.get("managed_by")),
        ("fetched", "every %s" % (schedule.get("every")
                                  or _every(schedule.get("interval_seconds")) or "?")),
        ("next refresh", output.short_time(schedule.get("next_refresh_at"))),
        ("status", feed.get("status")), ("last refresh", _last_refresh(feed)),
        ("indicators", _indicators(feed)),
    ]
    if isinstance(change, dict):
        pairs.append(("last change", "%s added, %s updated, %s removed, %s listed, at %s" % (
            change.get("added", 0), change.get("updated", 0), change.get("removed", 0),
            change.get("listed", 0), output.short_time(change.get("at")))))
    pairs.append(("expires", "never" if expire is None else
                  "%s after the feed last listed an indicator" % (_every(expire) or expire)))
    if feed.get("max_age_seconds"):
        pairs.append(("max age", _every(feed["max_age_seconds"])))
    if feed.get("options"):
        pairs.append(("options", feed["options"]))
    if feed.get("licence"):
        pairs.append(("licence", feed["licence"]))
    if feed.get("terms_url"):
        pairs.append(("terms", feed["terms_url"]))
    if feed.get("allow_http") or feed.get("allow_private"):
        pairs.append(("may fetch", " and ".join(
            words for flag, words in (("allow_http", "over plain http"),
                                      ("allow_private", "from a private address"))
            if feed.get(flag))))
    if _error(feed):
        pairs.append(("last error", "%s (at %s)" % (
            _error(feed), output.short_time((feed.get("last_error") or {}).get("at")))))
    return pairs


def _reason(text: Any) -> str:
    """The server's reason as one sentence, without the `feed NAME:` it starts with:
    the sentence around it names the feed already."""
    reason = _FEED_PREFIX.sub("", output.one_line(text or "")).rstrip(".")
    return (reason or "the server gave no reason") + "."


def _shown_url(url: str) -> str:
    """An address without its user name, password and query string, as the server
    shows it: any of them may be a key."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:
            host = "[%s]" % host
        if parts.port:
            host = "%s:%d" % (host, parts.port)
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return url.split("?", 1)[0]


# -- the commands ------------------------------------------------------------------------


def feeds_list(ctx: Context) -> None:
    found = ctx.client().threat_feeds.list()
    presets = [item for item in found.get("presets") or [] if isinstance(item, dict)]
    if ctx.args.presets:
        ctx.emit_list(presets, PRESET_COLUMNS, "The server has no built-in feed.", limit=None)
        if not presets or ctx.json:
            return
        # A licence is a sentence and an address: too long for a column, too important
        # to cut.
        ctx.write("")
        ctx.write("The licence of each feed, as its publisher stated it on the day shown:")
        width = max(len(str(preset.get("id"))) for preset in presets)
        for preset in presets:
            ctx.write("%s  %s" % (str(preset.get("id")).ljust(width),
                                  output.cell(preset.get("licence"), None)))
            ctx.write("%s  %s%s" % (" " * width, output.cell(preset.get("terms_url"), None),
                                    " (read on %s)" % preset["terms_read_on"]
                                    if preset.get("terms_read_on") else ""))
        ctx.note("Turn one on with: trailgrep feeds add --preset NAME. Publishers change "
                 "their terms, so read them again before you rely on a feed.")
        return
    items = [item for item in found.get("items") or [] if isinstance(item, dict)]
    ctx.emit_list(items, FEED_COLUMNS,
                  "No threat feed yet. Turn on a built-in one with: trailgrep feeds add "
                  "--preset cisa_kev (`trailgrep feeds list --presets` shows them all).",
                  extra={"presets": presets, "types": found.get("types") or []})
    if ctx.json:
        return
    for item in items:
        if item.get("status") in ("failed", "invalid") and _error(item):
            ctx.note("%s is %s: %s" % (item.get("id"), item.get("status"), _error(item)))


def feeds_show(ctx: Context) -> None:
    feed = ctx.client().threat_feeds.get(ctx.args.name)
    ctx.emit_record(feed, _pairs(feed))


def _preset_only(args: Any, what: str) -> None:
    """A built-in feed is named by --preset alone and takes no definition."""
    if args.name:
        raise UsageError("A built-in feed keeps its own name: leave %s out, or leave "
                         "--preset out for a feed of your own." % args.name)
    own = _given(args, _OWN)
    if own:
        raise UsageError("A built-in feed %s, not %s. Add a feed of your own to change "
                         "more: trailgrep feeds add <name> --url URL --type TYPE."
                         % (what, own[0]))


def feeds_add(ctx: Context) -> None:
    args = ctx.args
    if args.preset:
        _preset_only(args, "takes only its schedule (--every, --expire-after, --max-age)")
        body = dict(_schedule(args), preset=args.preset)
    else:
        if not args.name:
            raise UsageError("Name the feed and say where it is: trailgrep feeds add <name> "
                             "--url URL --type TYPE. A built-in feed is turned on with: "
                             "trailgrep feeds add --preset cisa_kev.")
        missing = [flag for name, flag in _OWN[:2] if not getattr(args, name)]
        if missing:
            raise UsageError("A feed of your own needs %s: trailgrep feeds add %s --url URL "
                             "--type %s." % (" and ".join(missing), args.name,
                                             "|".join(TYPES)))
        body = dict(_definition(ctx), name=args.name)
    feed = ctx.client().threat_feeds.create(body)
    name = feed.get("id") or args.preset or args.name
    title = feed.get("title")
    status = feed.get("status")
    text = "Added the feed %s%s, fetched every %s into the lookup table %s." % (
        name, " (%s)" % title if title and title != name else "",
        (feed.get("schedule") or {}).get("every") or "?", feed.get("table") or name)
    if status == "fresh":
        found = feed.get("indicators") or {}
        kinds = _kinds(found.get("by_kind"))
        text += " The first fetch found %s indicator%s%s." % (
            found.get("total", 0), "" if found.get("total") == 1 else "s",
            " (%s)" % kinds if kinds else "")
    ctx.emit(feed, text)
    if feed.get("licence") and not ctx.json:
        ctx.note("Licence: %s. The publisher states it at %s. Read the terms before you "
                 "rely on the feed." % (str(feed["licence"]).rstrip("."),
                                        feed.get("terms_url") or "its own site"))
    if status in ("failed", "invalid"):
        raise CliError("The feed %s is saved but its first fetch failed: %s The server "
                       "tries again when the feed is due. `trailgrep feeds refresh %s` tries "
                       "now and `trailgrep feeds remove %s` takes the feed out."
                       % (name, _reason(_error(feed)), name, name))
    if status == "never_fetched" and not ctx.json:
        ctx.note("The feed has not been fetched yet. `trailgrep feeds refresh %s` fetches it "
                 "now." % name)


def feeds_refresh(ctx: Context) -> None:
    name = ctx.args.name
    done = ctx.client().threat_feeds.refresh(name)
    result = done.get("result") or {}
    table = result.get("table") or (done.get("feed") or {}).get("table") or name
    if not done.get("ok"):
        if ctx.json:
            ctx.write(output.to_json(done))
        raise CliError("The feed %s could not be fetched: %s Its lookup table is as it "
                       "was." % (name, _reason(done.get("error"))))
    if result.get("not_modified"):
        text = ("The feed %s has not changed since the last fetch: %s indicators in the "
                "lookup table %s." % (name, result.get("total", 0), table))
    else:
        text = ("Refreshed the feed %s: %s indicators in the lookup table %s (%s listed, "
                "%s added, %s updated, %s expired)."
                % (name, result.get("total", 0), table, result.get("fetched", 0),
                   result.get("added", 0), result.get("updated", 0),
                   result.get("expired", 0)))
    ctx.emit(done, text)


def feeds_test(ctx: Context) -> None:
    args = ctx.args
    if args.preset:
        _preset_only(args, "is tested as it is")
        given = _given(args, _SCHEDULE)
        if given:
            raise UsageError("A test fetches the feed once, so %s has no meaning for a "
                             "built-in feed. Leave it out." % given[0])
        label = "The built-in feed %s" % args.preset
        found = ctx.client().threat_feeds.test(preset=args.preset)
    elif args.name:
        label = "The feed %s" % args.name
        found = ctx.client().threat_feeds.test(_definition(ctx) or None, feed_id=args.name)
    else:
        missing = [flag for name, flag in _OWN[:2] if not getattr(args, name)]
        if missing:
            raise UsageError("Say which feed to test: the name of a saved feed, --preset "
                             "NAME for a built-in one, or --url URL --type TYPE for a feed "
                             "that is not saved yet.")
        label = "The feed at %s" % _shown_url(args.url)
        found = ctx.client().threat_feeds.test(_definition(ctx))
    if not found.get("ok"):
        if ctx.json:
            ctx.write(output.to_json(found))
        raise CliError("%s could not be fetched or parsed: %s Nothing was saved."
                       % (label, _reason(found.get("error"))))
    if ctx.json:
        ctx.write(output.to_json(found))
        return
    counts = found.get("counts") or {}
    total = counts.get("total", 0)
    kinds = _kinds(counts.get("by_kind"))
    ctx.write("%s can be fetched and parsed: %s indicator%s%s. Nothing was saved."
              % (label, total, "" if total == 1 else "s", " (%s)" % kinds if kinds else ""))
    shown = [item for item in found.get("indicators") or [] if isinstance(item, dict)]
    if shown:
        ctx.write(output.table(shown, INDICATOR_COLUMNS, limit=None))
    if isinstance(total, int) and total > len(shown):
        ctx.note("Showing the first %d of %d indicators." % (len(shown), total))


def feeds_remove(ctx: Context) -> None:
    name = ctx.args.name
    gone = ctx.client().threat_feeds.delete(name)
    table = gone.get("table") or name
    if gone.get("table_kept"):
        text = ("Removed the feed %s. Its lookup table %s stays, because rules and "
                "enrichment steps may read it. `trailgrep lookup rm %s` deletes the table."
                % (name, table, table))
    else:
        text = "Removed the feed %s. It had written no lookup table." % name
    ctx.emit(gone, text)
