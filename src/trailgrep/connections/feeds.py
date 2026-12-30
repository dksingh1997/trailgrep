"""Threat-intelligence feeds as the API shows and changes them.

Feeds come from two places and are refreshed the same way:

- the configuration: the `threat_feeds` setting of the server (file or environment).
  These are listed with `managed_by: "configuration"` and are changed there;
- the API: the stored setting of the same name, `threat_feeds`, holds the same list
  (built-in names and feed definitions) for the feeds made through `/v1/threat-feeds`.
  Its passwords, tokens, header values and any query string of the URL are encrypted
  by the settings store, and no reply carries them.

    list_feeds(svc)                    every feed, as a view
    create_feed(svc, body, actor)      a preset (`{"preset": "cisa_kev"}`) or a definition;
                                       fetches it once, so its table is there at once
    update_feed(svc, name, body, actor)
    delete_feed(svc, name, actor)      the lookup table stays
    refresh_feed(svc, name)            fetch now, write the table
    test_feed(svc, body)               fetch and parse, write nothing

The fetching itself is `trailgrep.enrich.threatintel`; the tick refreshes what is due
(`scheduled.Configured.refresh_feeds`).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from trailgrep.collect import safeurl
from trailgrep.store.errors import SecretError
from trailgrep.store.secrets import (ENV_PREFIX, SecretPolicy, is_encrypted, is_marker,
                                     is_reference)

from .errors import ConnectionsError, bad, conflict
from .metering import rfc3339

SETTING = "threat_feeds"
BY_API, BY_CONFIGURATION = "api", "configuration"
TEST_SHOWN = 20
REFRESH_WAIT_SECONDS = 30.0
MASK = "***"
# The five kinds a feed of your own can have, and what the built-in parsers read.
TYPES = ("plain", "csv", "misp", "stix", "taxii")
_FAMILY = {"feodo": "csv", "tor_exits": "plain", "cisa_kev": "json"}
_SECRETS = ("password", "bearer_token")
_PLAIN_HEADERS = ("accept", "user-agent", "content-type")
_SCHEDULE = ("interval_seconds", "expire_after_seconds", "max_age_seconds")
_PLACEHOLDER = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_SECRET_WORDS = {"password": "password", "bearer_token": "token",
                 "header_secrets": "headers", "url_secret": "URL"}
_UNITS = ((86400, "d"), (3600, "h"), (60, "m"), (1, "s"))


def _intel() -> Any:
    from trailgrep.enrich import threatintel
    return threatintel


def _missing(name: Any) -> ConnectionsError:
    return ConnectionsError("There is no threat feed named %s. GET /v1/threat-feeds lists "
                            "them." % (name,), "not_found", 404)


# -- what is stored ----------------------------------------------------------------------


def _policy(svc: Any) -> Tuple[Any, Any]:
    """`(policy, environment)` that decide what a `${NAME}` of a feed may read: those of
    the store, so that a placeholder is under the one rule of secret references."""
    store = getattr(svc, "store", None)
    policy = getattr(store, "policy", None)
    return (policy, getattr(store, "env", None)) if policy is not None \
        else (SecretPolicy.from_env(), None)


def secrets(svc: Any) -> Any:
    """What a fetch reads a `${NAME}` with (`threatintel.refresh(..., secrets=)`)."""
    policy, env = _policy(svc)
    return lambda name: policy.resolve(ENV_PREFIX + name, env)


def refused_placeholder(svc: Any, feed: Any) -> Optional[str]:
    """Why the feed is not fetched as it is written: the first `${NAME}` in it that a
    secret reference may not name, in words. None when every one may be read."""
    policy, _env = _policy(svc)
    for where, name in _intel().placeholders(feed):
        try:
            policy.check(ENV_PREFIX + name)
        except SecretError as err:
            return ("The feed's %s names ${%s}: %s. The feed is not fetched until the "
                    "name is allowed or the placeholder is taken out."
                    % (where, name, err.message.rstrip(".")))
    return None


def _stored(svc: Any) -> Tuple[List[Any], Dict[int, str]]:
    """`(items, unreadable)`: the list the API keeps, with its secrets, and for each
    position whose secret cannot be read why not, in words that name the reference.

    All feeds are one record. One secret of one feed that cannot be read (a reference
    whose variable is gone, whose name is no longer allowed or whose file is missing, a
    value under another key) must not make the others unreadable, so the secrets that
    cannot be read are collected: that item keeps the secret as it is stored."""
    store = getattr(svc, "store", None)
    if store is None or not store.exists("settings", SETTING):
        return [], {}
    unread: Dict[Any, Any] = {}
    value = store.reveal("settings", SETTING, unread=unread).body.get("value")
    if isinstance(value, str):
        value = [part.strip() for part in value.split(",") if part.strip()]
    problems: Dict[int, str] = {}
    for path, err in sorted(unread.items(), key=lambda pair: str(pair[0])):
        if len(path) > 2 and isinstance(path[1], int):
            problems.setdefault(path[1], "The feed's %s cannot be read: %s. Give the feed "
                                "that secret again, or make it readable; the feed is not "
                                "fetched until then." % (
                                    _SECRET_WORDS.get(str(path[2]), str(path[2])),
                                    str(getattr(err, "message", err)).rstrip(".")))
    return (list(value) if isinstance(value, (list, tuple)) else []), problems


def stored_items(svc: Any) -> List[Any]:
    """The list the API keeps, with its secrets: built-in names and definitions."""
    return _stored(svc)[0]


def _save(svc: Any, items: List[Any], actor: Any) -> None:
    """Write the list. `items` came from `stored_items`, where a reference is already
    read; a password or token that is stored as a reference and was not changed is
    written as that reference again, so that writing one feed never turns the
    reference of a feed (this one or another) into a copy of what it stood for."""
    store = svc.store
    shown = store.get_setting(SETTING) if store.exists("settings", SETTING) else None
    held: Dict[Any, Dict[str, str]] = {}
    for item in shown if isinstance(shown, list) else []:
        if isinstance(item, dict):
            held[_item_name(item)] = {
                field: value["ref"] for field, value in item.items()
                if isinstance(value, dict) and is_reference(value.get("ref"))}
    policy, env = _policy(svc)
    out = []
    for item in items:
        for field, reference in (held.get(_item_name(item)) or {}).items() \
                if isinstance(item, dict) else ():
            try:
                same = item.get(field) == policy.resolve(reference, env)
            except SecretError:
                same = False  # not readable: the item holds the reference itself
            if same:
                item = dict(item, **{field: reference})
        out.append(item)
    store.set_setting(SETTING, out, actor)


def _item_name(item: Any) -> Optional[str]:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        name = item.get("preset") or item.get("name")
        return name if isinstance(name, str) else None
    return None


def to_feed(item: Any) -> Any:
    """A stored or configured entry as a `Feed`. Raises FeedError."""
    intel = _intel()
    if isinstance(item, str) or (isinstance(item, dict) and item.get("preset")):
        name = item if isinstance(item, str) else item["preset"]
        if name not in intel.FEEDS:
            raise intel.FeedError("there is no built-in feed named %s (the built-in feeds "
                                  "are %s)" % (name, ", ".join(sorted(intel.FEEDS))))
        base = intel.FEEDS[name]
        if isinstance(item, str):
            return base
        values = {field: getattr(base, field) for field in intel.Feed.FIELDS}
        values.update({key: item[key] for key in _SCHEDULE if key in item})
        return intel.Feed.from_dict(values)
    if not isinstance(item, dict):
        raise intel.FeedError("a feed definition must be an object")
    values = dict(item)
    hidden = values.pop("header_secrets", None)
    if isinstance(hidden, str) and hidden:
        try:
            values["headers"] = json.loads(hidden)
        except ValueError:
            raise intel.FeedError("the stored headers of the feed cannot be read")
    whole = values.pop("url_secret", None)
    if isinstance(whole, str) and whole:
        values["url"] = whole
    return intel.Feed.from_dict(values)


def _to_stored(feed: Any) -> Dict[str, Any]:
    """A definition as the setting keeps it. The key names matter: the settings store
    encrypts what is under a name that says secret, token or password."""
    intel = _intel()
    out: Dict[str, Any] = {}
    for field in intel.Feed.FIELDS:
        value = getattr(feed, field)
        if field != "expire_after_seconds" and (
                value is None or value is False or value == "" or value == {}):
            continue  # the default; `expire_after_seconds: null` means "never"
        out[field] = value
    headers = out.pop("headers", None)
    if headers:
        out["header_secrets"] = json.dumps(headers, sort_keys=True)
    shown = shown_url(feed.url)
    if shown != feed.url:
        out["url"], out["url_secret"] = shown, feed.url
    return out


def all_entries(svc: Any, configured: Any = None) -> List[Tuple[str, str, Any, Optional[str]]]:
    """`(name, managed_by, Feed or None, problem)` for every feed, configured ones
    first. A name the configuration has wins over a stored one. `configured` is the
    service's `scheduled.Configured` when the caller already holds it."""
    intel = _intel()
    found: List[Tuple[str, str, Any, Optional[str]]] = []
    seen = set()
    configured = configured if configured is not None else svc.configured
    stored, unreadable = _stored(svc)
    for managed_by, items in ((BY_CONFIGURATION, configured.configured_items()),
                              (BY_API, stored)):
        for position, item in enumerate(items):
            name = _item_name(item) or str(item)[:64]
            if name in seen:
                continue
            seen.add(name)
            if managed_by == BY_API and position in unreadable:
                found.append((name, managed_by, None, unreadable[position]))
                continue
            try:
                found.append((name, managed_by, to_feed(item), None))
            except (intel.FeedError, TypeError, ValueError) as err:
                found.append((name, managed_by, None, str(err)))
    return found


def feeds_to_refresh(svc: Any) -> List[Any]:
    """Every usable feed as a `Feed`, for the tick."""
    return [feed for _name, _by, feed, _problem in all_entries(svc) if feed is not None]


# -- views ---------------------------------------------------------------------------------


def shown_url(url: str) -> str:
    """A URL without credentials: no user name, password or query string."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:
            host = "[%s]" % host
        if parts.port:
            host = "%s:%d" % (host, parts.port)
    except ValueError:
        return url.split("?", 1)[0]
    if not parts.query and "@" not in parts.netloc:
        return url
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def _every(seconds: int) -> str:
    for size, unit in _UNITS:
        if seconds >= size and seconds % size == 0:
            return "%d%s" % (seconds // size, unit)
    return "%ds" % seconds


def _table_facts(svc: Any, feed: Any) -> Dict[str, Any]:
    """What the feed's lookup table says about the last fetch that wrote it."""
    from trailgrep.enrich.tables import LookupTableError, LookupTableMissing
    intel = _intel()
    files = svc.configured.lookup_store()
    # One look, not a question whether the table is there and then a look: the table
    # can be deleted between the two, and a feed that has no table is not an error.
    try:
        info = files.info(feed.table)
    except LookupTableError:
        return {}
    extra = dict(info.extra or {})
    if extra.get("feed") != feed.name:
        return {"foreign": True}
    if "by_type" not in extra:  # written before the types were counted
        try:
            extra["by_type"] = intel.count_types(files.get(feed.table).rows())
        except LookupTableMissing:
            return {}           # deleted since the look
    extra["total"] = sum(extra["by_type"].values())
    # The fetch wrote the file at `fetched_at`; queries read the table from when the
    # lookups service took it up, which a refresh makes happen before it returns.
    extra["readable_at"] = svc.configured.table_written_at(feed.table, extra.get("fetched_at"))
    return extra


def view(svc: Any, name: str, managed_by: str, feed: Any, problem: Optional[str],
         now: Optional[float] = None) -> Dict[str, Any]:
    """One feed as the API shows it. No secret is in it: a URL comes without its query
    string, a header as its name, a password or token as true or false."""
    status = dict(svc.configured.feed_status(name))
    if feed is None:
        return {"id": name, "name": name, "managed_by": managed_by, "status": "invalid",
                "last_error": {"at": status.get("at"), "message": problem}}
    intel = _intel()
    facts = _table_facts(svc, feed)
    counts = facts.get("counts") or {}
    fetched_at = facts.get("fetched_at")
    failed = status.get("status") == "failed"
    out: Dict[str, Any] = {
        "id": name, "name": name, "title": feed.title, "managed_by": managed_by,
        "preset": name in intel.FEEDS and feed.url == intel.FEEDS[name].url,
        "type": _FAMILY.get(feed.format, feed.format), "format": feed.format,
        "url": shown_url(feed.url), "source": feed.source, "table": feed.table,
        "licence": feed.licence or None, "terms_url": feed.terms_url or None,
        "schedule": {"interval_seconds": feed.interval_seconds,
                     "every": _every(feed.interval_seconds), "next_refresh_at": None},
        "expire_after_seconds": feed.expire_after_seconds,
        "max_age_seconds": feed.max_age_seconds,
        "options": dict(feed.options),
        "headers": {key: (value if key.lower() in _PLAIN_HEADERS
                          or _PLACEHOLDER.search(str(value)) else MASK)
                    for key, value in feed.headers.items()},
        "username": feed.username,
        "has_password": bool(feed.password), "has_bearer_token": bool(feed.bearer_token),
        "url_has_credentials": shown_url(feed.url) != feed.url,
        "allow_private": feed.allow_private, "allow_http": feed.allow_http,
        "status": "failed" if failed else ("fresh" if fetched_at else "never_fetched"),
        "last_refresh": {
            "at": status.get("at") if status.get("at") and not failed else fetched_at,
            "wrote_table_at": facts.get("readable_at"),
            "changed": status.get("changed"),
        },
        "indicators": {"total": facts.get("total", 0), "by_kind": facts.get("by_type") or {}},
        "last_change": {"added": counts.get("added", 0), "removed": counts.get("expired", 0),
                        "updated": counts.get("updated", 0),
                        "listed": counts.get("fetched", 0), "at": fetched_at}
        if fetched_at else None,
        "last_error": {"at": status.get("at"), "message": status.get("error")}
        if failed else None,
    }
    refused = refused_placeholder(svc, feed)
    if refused:
        out["status"] = "failed"
        out["last_error"] = {"at": status.get("at") if failed else None, "message": refused}
    if facts.get("foreign"):
        out["status"] = "failed"
        out["last_error"] = {"at": None, "message": "The lookup table %s exists and was not "
                             "written by this feed. Give the feed another `table`."
                             % (feed.table,)}
    last = _seconds(fetched_at)
    if last is not None:
        out["schedule"]["next_refresh_at"] = rfc3339(last + feed.interval_seconds)
    elif now is not None:
        out["schedule"]["next_refresh_at"] = rfc3339(now)
    return out


def _seconds(text: Any) -> Optional[float]:
    if not text:
        return None
    try:
        from trailgrep.core import parse_time
        return parse_time(text).timestamp()
    except Exception:  # noqa: BLE001 - an unreadable time is no time
        return None


def presets() -> List[Dict[str, Any]]:
    """The built-in feeds: free to use, no key, each with its licence and where the
    publisher states it."""
    intel = _intel()
    return [{"id": name, "title": feed.title, "type": _FAMILY.get(feed.format, feed.format),
             "format": feed.format, "url": feed.url, "licence": feed.licence,
             "terms_url": feed.terms_url, "interval_seconds": feed.interval_seconds,
             "needs_key": False, "terms_read_on": intel.TERMS_READ_ON}
            for name, feed in sorted(intel.FEEDS.items())]


def list_feeds(svc: Any) -> Dict[str, Any]:
    now = svc.now()
    items = [view(svc, name, by, feed, problem, now)
             for name, by, feed, problem in all_entries(svc)]
    used = {item["id"] for item in items}
    offered = [dict(preset, enabled=preset["id"] in used) for preset in presets()]
    return {"items": items, "next": None, "total": len(items), "presets": offered,
            "types": list(TYPES)}


def _entry(svc: Any, name: str) -> Tuple[str, str, Any, Optional[str]]:
    for entry in all_entries(svc):
        if entry[0] == name:
            return entry
    raise _missing(name)


def get_feed(svc: Any, name: str) -> Dict[str, Any]:
    return view(svc, *_entry(svc, name), now=svc.now())


# -- changes -------------------------------------------------------------------------------


def _scrub(feed: Any, text: str) -> str:
    """`text` without anything the feed keeps secret."""
    secrets = [feed.password, feed.bearer_token] + [
        value for key, value in feed.headers.items() if key.lower() not in _PLAIN_HEADERS]
    query = urlsplit(feed.url).query if "?" in feed.url else ""
    secrets.extend(part.split("=", 1)[-1] for part in query.split("&") if part)
    for secret in secrets:
        if isinstance(secret, str) and len(secret) >= 4 and not _PLACEHOLDER.search(secret):
            text = text.replace(secret, "[redacted]")
    return text


def _unchanged(value: Any) -> bool:
    return value is None or value == MASK or is_marker(value)


def _definition(body: Mapping[str, Any], saved: Any = None, name: Optional[str] = None) -> Any:
    """The `Feed` a request body asks for. With `saved`, what the body leaves out, or
    sends back as it was shown (a masked secret, the URL without its query), is kept."""
    intel = _intel()
    known = intel.Feed.FIELDS + ("type", "schedule", "id", "preset")
    for key in body:
        if key not in known:
            raise bad("A threat feed has no field named %s. The fields are: %s."
                      % (key, ", ".join(intel.Feed.FIELDS)), field=str(key))
    values: Dict[str, Any] = {}
    if saved is not None:
        values = {field: getattr(saved, field) for field in intel.Feed.FIELDS}
    given = {key: value for key, value in body.items() if key not in ("id", "preset")}
    kind = given.pop("type", None)
    if kind is not None:
        if given.get("format") not in (None, kind):
            raise bad("`type` and `format` name different formats; send one of them.",
                      field="type")
        given["format"] = kind
    schedule = given.pop("schedule", None)
    if isinstance(schedule, dict) and schedule.get("interval_seconds") is not None:
        given.setdefault("interval_seconds", schedule["interval_seconds"])
    for key, value in given.items():
        if key in _SECRETS:
            if _unchanged(value):
                continue
            values[key] = value or None
        elif key == "headers":
            if value is None:
                continue
            if not isinstance(value, dict):
                raise bad("`headers` must be an object of header names and values.",
                          field="headers")
            kept = dict(values.get("headers") or {})
            headers = {}
            for header, text in value.items():
                if _unchanged(text):
                    if header not in kept:
                        raise bad("Send the value of the header %s; only a header that "
                                  "is already saved can be left as %s." % (header, MASK),
                                  field="headers.%s" % (header,))
                    text = kept[header]
                headers[str(header)] = str(text)
            values["headers"] = headers
        elif key == "url":
            if saved is not None and value == shown_url(saved.url):
                continue  # sent back as it was shown: the saved query string stays
            values["url"] = value
        elif value is not None or key in _SCHEDULE:
            values[key] = value
    if name is not None:
        if values.get("name") not in (None, name):
            raise bad("A feed's name is its id and cannot change. Delete the feed and "
                      "create it again under the new name; its lookup table is named "
                      "after it.", field="name")
        values["name"] = name
    for needed in ("name", "url", "format"):
        if not values.get(needed):
            raise bad("A threat feed needs `%s`.%s" % (needed, {
                "format": " One of: %s." % (", ".join(TYPES),),
                "url": " The https address the feed is fetched from.",
                "name": " Letters, digits, _ and -; it also names the lookup table."}[needed]),
                field="type" if needed == "format" else needed)
    try:
        feed = intel.Feed.from_dict(values)
    except (intel.FeedError, TypeError) as err:
        raise bad(_sentence(str(err)))
    # A `${NAME}` does not excuse the URL from its check. What is written out is
    # checked now, with a stand-in where a placeholder is; a host that is itself a
    # placeholder is not known yet. The expanded URL is checked whole at every fetch.
    host = feed.url.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    if "@" in host or not _PLACEHOLDER.search(host):
        try:
            safeurl.check(_PLACEHOLDER.sub("x", feed.url), feed.allow_private,
                          feed.allow_http, "feed")
        except safeurl.Refused as err:
            raise bad("The feed's URL cannot be used. %s" % (err,), field="url")
    return feed


def _sentence(text: str) -> str:
    text = text.strip()
    return (text[:1].upper() + text[1:]).rstrip(".") + "."


def _may_open_network(feed: Any, admin: bool, saved: Any = None) -> None:
    flags = [flag for flag in ("allow_private", "allow_http")
             if getattr(feed, flag, False) or getattr(saved, flag, False)]
    if flags and not admin:
        raise ConnectionsError(
            "A feed with %s may be fetched from the Trailgrep server's own network, so "
            "setting it, or changing such a feed, needs the settings:write permission "
            "(the admin role has it)." % (" and ".join(flags),), "forbidden", 403,
            permission="settings:write", fields=flags)


def _may_read(svc: Any, feed: Any) -> None:
    """Refuse a feed with a `${NAME}` that a secret reference may not name, with the
    answer a refused reference gets. The message names the placeholder, never a value."""
    refused = refused_placeholder(svc, feed)
    if refused:
        raise SecretError(refused.split(" The feed is not fetched", 1)[0])
    _readable(svc, feed)


def _readable(svc: Any, feed: Any) -> Any:
    """The feed as it is fetched: a password or token given as a secret reference
    (`env:NAME`, `file:/path`) read, as the store reads it once the feed is saved. A
    reference that cannot be read now raises SecretError, before anything is saved or
    sent, so a draft never goes out with the text of a reference as its token."""
    policy, env = _policy(svc)
    read = {field: policy.resolve(getattr(feed, field), env) for field in _SECRETS
            if is_reference(getattr(feed, field))}
    if not read:
        return feed
    values = {field: getattr(feed, field) for field in _intel().Feed.FIELDS}
    values.update(read)
    return _intel().Feed.from_dict(values)


def _read_only(name: str) -> ConnectionsError:
    return conflict("The feed %s comes from the server's configuration (the threat_feeds "
                    "setting), so it is changed there. The API changes the feeds it made."
                    % (name,), code="managed_by_configuration")


def create_feed(svc: Any, body: Any, actor: Any = None, admin: bool = True) -> Dict[str, Any]:
    intel = _intel()
    if not isinstance(body, dict):
        raise bad("Send a JSON object: a feed definition, or {\"preset\": \"cisa_kev\"}.")
    preset = body.get("preset")
    if preset:
        if preset not in intel.FEEDS:
            raise bad("There is no built-in feed named %s. The built-in feeds are: %s."
                      % (preset, ", ".join(sorted(intel.FEEDS))), field="preset")
        extra = {key: body[key] for key in _SCHEDULE if key in body}
        unknown = sorted(set(body) - set(_SCHEDULE) - {"preset"})
        if unknown:
            raise bad("A built-in feed takes only its schedule (%s); %s cannot be set. "
                      "Define a feed of your own to change more."
                      % (", ".join(_SCHEDULE), unknown[0]), field=unknown[0])
        item = dict(extra, preset=preset) if extra else preset  # type: Any
        try:
            feed = to_feed(item)
        except intel.FeedError as err:
            raise bad(_sentence(str(err)))
    else:
        feed = _definition(body)
        _may_open_network(feed, admin)
        _may_read(svc, feed)
        item = _to_stored(feed)
    for name, _by, other, _problem in all_entries(svc):
        if name == feed.name:
            raise conflict("There is already a threat feed named %s." % (feed.name,),
                           code="name_taken", field="name")
        if other is not None and other.table == feed.table:
            raise conflict("The feed %s already writes the lookup table %s. Give this "
                           "feed another `table`." % (name, feed.table), field="table")
    _save(svc, stored_items(svc) + [item], actor)
    # The first fetch, now: the table is there for queries and rules when this returns.
    # A feed that cannot be fetched is still made; its status and last error say why,
    # and the tick tries again.
    svc.configured.refresh_one(feed if preset else _readable(svc, feed), svc.now(),
                               REFRESH_WAIT_SECONDS)
    return get_feed(svc, feed.name)


def update_feed(svc: Any, name: str, body: Any, actor: Any = None,
                admin: bool = True) -> Dict[str, Any]:
    intel = _intel()
    if not isinstance(body, dict):
        raise bad("Send a JSON object with the fields to change.")
    _name, managed_by, saved, _problem = _entry(svc, name)
    if managed_by == BY_CONFIGURATION:
        raise _read_only(name)
    items = stored_items(svc)
    position = [index for index, item in enumerate(items) if _item_name(item) == name][0]
    current = items[position]
    if isinstance(current, str) or (isinstance(current, dict) and current.get("preset")):
        unknown = sorted(set(body) - set(_SCHEDULE) - {"preset", "id", "name"})
        if unknown:
            raise bad("A built-in feed takes only its schedule (%s); %s cannot be changed. "
                      "Define a feed of your own to change more."
                      % (", ".join(_SCHEDULE), unknown[0]), field=unknown[0])
        kept = dict(current) if isinstance(current, dict) else {"preset": name}
        kept.update({key: body[key] for key in _SCHEDULE if key in body})
        try:
            to_feed(kept)
        except intel.FeedError as err:
            raise bad(_sentence(str(err)))
        items[position] = kept
    else:
        feed = _definition(body, saved, name)
        _may_open_network(feed, admin, saved)
        _may_read(svc, feed)
        items[position] = _to_stored(feed)
    _save(svc, items, actor)
    svc.configured.forget_feed(name)
    return get_feed(svc, name)


def delete_feed(svc: Any, name: str, actor: Any = None) -> Dict[str, Any]:
    """Stop fetching a feed. Its lookup table stays, because rules and enrichment may
    read it; delete the table with the lookup tables when it is no longer wanted."""
    _name, managed_by, feed, _problem = _entry(svc, name)
    if managed_by == BY_CONFIGURATION:
        raise _read_only(name)
    items, unreadable = _stored(svc)
    position = [index for index, item in enumerate(items) if _item_name(item) == name][0]
    for later in sorted(index for index in unreadable if index > position):
        # An encrypted value is bound to its place in the list and cannot be read to be
        # written to another place: moving it would lose it for good.
        if any(is_encrypted(value) for value in items[later].values()):
            raise conflict(
                "The feed %s, saved after this one, has a secret this server cannot "
                "read, and deleting %s now would lose it. Delete %s first, or make "
                "its secret readable." % (_item_name(items[later]), name,
                                          _item_name(items[later])), code="secret_unread")
    _save(svc, items[:position] + items[position + 1:], actor)
    svc.configured.forget_feed(name)
    table = feed.table if feed is not None else name
    return {"deleted": True, "id": name, "table": table,
            "table_kept": bool(svc.configured.lookup_store().exists(table))}


def refresh_feed(svc: Any, name: str) -> Dict[str, Any]:
    """Fetch one feed now. `{"ok", "result", "error", "feed"}`; a feed that cannot be
    fetched is `ok: false` with the reason, not an HTTP error."""
    intel = _intel()
    _name, _by, feed, problem = _entry(svc, name)
    if feed is None:
        raise bad(_sentence(problem or "The feed's definition cannot be used"))
    result = svc.configured.refresh_one(feed, svc.now(), REFRESH_WAIT_SECONDS)
    if result is None:
        raise conflict("Another refresh is still running. Try again in a moment.",
                       code="refresh_running")
    failed = isinstance(result, intel.FeedError)
    return {"ok": not failed, "result": None if failed else result.to_dict(),
            "error": _scrub(feed, str(result)) if failed else None,
            "feed": get_feed(svc, name)}


def test_feed(svc: Any, body: Any, admin: bool = True) -> Dict[str, Any]:
    """Fetch and parse a feed without saving anything: the first indicators and counts.
    `{"id": name}` tests a saved feed; more fields beside it try a change to it."""
    intel = _intel()
    if not isinstance(body, dict):
        raise bad("Send a JSON object: a feed definition, {\"preset\": name} or "
                  "{\"id\": name}.")
    saved = None
    if body.get("id"):
        saved, problem = _entry(svc, str(body["id"]))[2:]
        if saved is None and set(body) == {"id"}:
            raise bad(_sentence(problem or "The feed's definition cannot be used"))
    if body.get("preset"):
        if body["preset"] not in intel.FEEDS:
            raise bad("There is no built-in feed named %s." % (body["preset"],),
                      field="preset")
        feed = intel.FEEDS[body["preset"]]
    else:
        changes = {key: value for key, value in body.items() if key != "id"}
        if saved is None:
            changes.setdefault("name", "test")
        feed = _definition(changes, saved, saved.name if saved is not None else None) \
            if changes or saved is None else saved
        _may_open_network(feed, admin, saved if changes else None)
        _may_read(svc, feed)
    from trailgrep.core import parse_time, to_rfc3339
    now = to_rfc3339(parse_time(rfc3339(svc.now())))  # spelled as a refresh writes it
    if not body.get("preset"):
        feed = _readable(svc, feed)
    try:
        found = intel.fetch(feed, getattr(svc.clients, "feed_transport", None), now,
                            secrets(svc))
        rows, counts = intel.merge({}, found, feed.source, now, None)
    except intel.FeedError as err:
        return {"ok": False, "error": _scrub(feed, _sentence(str(err))), "indicators": [],
                "counts": {"total": 0, "listed": 0, "by_kind": {}}, "shown": 0}
    first = [{"indicator": row["indicator"], "type": row["type"],
              "first_seen": row["first_seen"], "last_seen": row["last_seen"],
              "confidence": row["confidence"] or None,
              "tags": [tag for tag in row["tags"].split(",") if tag]}
             for row in list(rows.values())[:TEST_SHOWN]]
    return {"ok": True, "error": None, "indicators": first, "shown": len(first),
            "counts": {"total": len(rows), "listed": counts["fetched"],
                       "by_kind": intel.count_types(rows.values())}}


__all__ = ["BY_API", "BY_CONFIGURATION", "SETTING", "TYPES", "all_entries", "create_feed",
           "delete_feed", "feeds_to_refresh", "get_feed", "list_feeds", "presets",
           "refresh_feed", "refused_placeholder", "secrets", "shown_url", "stored_items",
           "test_feed", "to_feed", "update_feed", "view"]
