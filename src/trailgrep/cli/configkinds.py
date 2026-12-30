"""Configuration as code: the kinds of configuration object and how each is read from
and written to a server through the public API.

`trailgrep config export` writes one YAML document, `trailgrep config diff` and `trailgrep
config apply` compare it with a server and change the server to match. The document
holds what is configuration and not data:

    version: 1
    roles:            custom roles (the built-in ones are not configuration)
    indexes:          name, profile, retention, description (never the events)
    lookups:          table definitions: columns, key column, key type (never the rows)
    sinks:            alert destinations with their routing (severity, tags, rule ids)
    storage_accounts, connections, index_rules, collect_rules
    saved_queries, dashboards, playbooks, reports (schedules, compliance evidence)
    settings

Detection rules are not in it: they are files of their own, see `trailgrep rules sync`.
Users, API keys, sessions and single sign-on connections are not in it either.

Three things make a document portable from one server to another:

- an object is known by its `name`, never by its id;
- an id of another object inside a body is written `{ref: "<kind>/<name>"}`;
- a secret is never written. A stored secret is written `{secret_ref: "<NAME>"}`, and
  `apply` reads the value from `--secrets-file` or from the environment variable
  `TRAILGREP_CONFIG_SECRET_<NAME>`. A secret the server keeps as a reference (`env:NAME`,
  `file:/path`) is written as that reference, which is not a secret.
"""

import re
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .errors import CliError

VERSION = 1
REDACTED = "********"
SECRET_ENV_PREFIX = "TRAILGREP_CONFIG_SECRET_"
_NAME = re.compile(r"[^A-Za-z0-9]+")
_REF = re.compile(r"^[a-z_]+/.+\Z")


class Problem(CliError):
    """One object could not be read, compared or written. The message names it."""


# -------------------------------------------------------------------------- body helpers


def is_marker(value: Any) -> bool:
    """True for what the API shows in place of a stored secret."""
    return value == REDACTED or (isinstance(value, dict) and value.get("has_secret") is True
                                 and "redacted" in value)


def is_secret_ref(value: Any) -> bool:
    return isinstance(value, dict) and set(value) == {"secret_ref"}


def is_ref(value: Any) -> bool:
    return isinstance(value, dict) and set(value) == {"ref"}


def secret_name(kind: str, key: str, path: Iterable[Any]) -> str:
    """The name of one secret: kind, object name and field path, as `A_B_C`."""
    words = [kind, key] + [str(part) for part in path]
    return "_".join(_NAME.sub("_", word).strip("_") for word in words).upper()


def ordered(value: Any, first: Tuple[str, ...] = ()) -> Any:
    """A copy with mapping keys in a fixed order (`first`, then by name), so that two
    exports of the same configuration are the same text."""
    if isinstance(value, dict):
        names = [name for name in first if name in value] + \
            sorted(name for name in value if name not in first)
        return {name: ordered(value[name]) for name in names}
    if isinstance(value, (list, tuple)):
        return [ordered(item) for item in value]
    return value


def pick(view: Mapping[str, Any], fields: Iterable[str]) -> Dict[str, Any]:
    return {name: view[name] for name in fields if name in view}


def without(view: Mapping[str, Any], dropped: Iterable[str]) -> Dict[str, Any]:
    gone = set(dropped)
    return {name: value for name, value in view.items() if name not in gone}


# ----------------------------------------------------------------------------- the kinds

_ROLE = ("name", "description", "permissions", "data_scope")
_INDEX = ("name", "profile", "retention_days", "description")
_LOOKUP = ("name", "columns", "key_column", "key_type", "description", "refresh")
_LOOKUP_REFRESH = ("url", "every", "format")
_SINK_VIEW = ("id", "kind", "status", "routes", "last_delivery_at", "failures_24h",
              "last_error", "last_error_at", "created_at", "updated_at", "created_by",
              "updated_by", "deliveries", "breaker", "version")
_STORED = ("id", "created_at", "updated_at", "created_by", "updated_by", "version")
_INDEX_RULE = ("name", "source_type", "index", "storage_account_id", "prefix", "format",
               "compression", "key_regex", "transforms", "enabled")
_COLLECT_RULE = ("name", "source_type", "mode", "enabled", "interval", "index", "config")
_CONNECTION = ("name", "source_type", "method", "index", "retention_days", "interval",
               "transforms", "expected_cadence", "config", "storage_account_id", "prefix",
               "format", "compression", "key_regex", "keep_rejects", "state")
_CONNECTION_STATES = ("active", "paused")
_SHARING = ("visibility", "shared_with_roles", "editors")
_SAVED = ("name", "description", "query", "start", "end", "tags") + _SHARING
_DASHBOARD = ("name", "description", "tags", "range", "refresh_seconds", "variables",
              "panels") + _SHARING
_PLAYBOOK = ("name", "description", "trigger", "match", "steps", "enabled",
             "max_runs_per_hour", "approvals_required")
_STEP = ("id", "name", "action", "params", "timeout_seconds", "requires_approval")
_REPORT = ("name", "description", "schedule", "timezone", "format", "delivery", "enabled",
           "range", "sections")


class Kind(object):
    """One kind of configuration object.

    name: the key in the document and in a reference (`sinks`).
    one: the word for one of them in a message.
    group: the name of the SDK group that lists, creates, updates and deletes it.
    prune: False when deleting one would delete data (events, rows), so `--prune` never
        does it.
    """

    name = ""
    one = ""
    group = ""
    prune = True
    id_field = "id"

    @property
    def many(self) -> str:
        return self.name.replace("_", " ")

    # -- reading ---------------------------------------------------------------------

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        """The objects on the server, each as the API shows it in full."""
        return list(getattr(client, self.group).iter())

    def key(self, view: Mapping[str, Any]) -> str:
        return str(view.get("name"))

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        """The part of a view that is configuration."""
        return without(view, _STORED)

    # -- writing ---------------------------------------------------------------------

    def create(self, client: Any, body: Dict[str, Any], options: Mapping[str, Any]) -> Any:
        return getattr(client, self.group).create(body)

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        """Write `body` (the whole object as it should be) over the object `view`.
        `changed` names the fields that differ."""
        return getattr(client, self.group).update(str(view[self.id_field]), body)

    def delete(self, client: Any, view: Mapping[str, Any]) -> Any:
        return getattr(client, self.group).delete(str(view[self.id_field]))


class Roles(Kind):
    name, one, group, id_field = "roles", "role", "roles", "name"

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        return [role for role in client.roles.list().get("items") or []
                if not role.get("builtin")]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, _ROLE)


class Indexes(Kind):
    name, one, group, id_field, prune = "indexes", "index", "indexes", "name", False

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        return [index for index in client.indexes.iter() if not index.get("builtin")]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, _INDEX)

    def create(self, client: Any, body: Dict[str, Any], options: Mapping[str, Any]) -> Any:
        return client.indexes.create(body["name"], profile=body.get("profile"),
                                     retention_days=body.get("retention_days"),
                                     description=body.get("description"))

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        if "profile" in changed:
            raise Problem("the index %s has the profile %s and an index keeps its profile "
                          "for life; create an index with another name for %s"
                          % (view["name"], view.get("profile"), body.get("profile")))
        from trailgrep.sdk import ApiError
        changes = {name: body.get(name) for name in changed}
        try:
            return client.indexes.update(str(view["name"]), **changes)
        except ApiError as err:
            if err.code != "confirm_required":
                raise
            raise Problem("a retention of %s days for the index %s is shorter than the one "
                          "in force, so events would be removed, which `config` does not "
                          "do; run `trailgrep index retention %s --days %s`"
                          % (body.get("retention_days"), view["name"], view["name"],
                             body.get("retention_days")))


class Lookups(Kind):
    name, one, group, id_field, prune = "lookups", "lookup table", "lookups", "name", False

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        return [table for table in client.lookups.iter()
                if not table.get("builtin") and table.get("format") != "mmdb"]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        body = pick(view, _LOOKUP)
        if isinstance(body.get("refresh"), dict):
            body["refresh"] = pick(body["refresh"], _LOOKUP_REFRESH)
        return body

    def create(self, client: Any, body: Dict[str, Any], options: Mapping[str, Any]) -> Any:
        columns = body.get("columns") or []
        if not columns:
            raise Problem("the lookup table %s needs `columns`: the table is created "
                          "with no rows, fill it with `trailgrep lookup put`" % body["name"])
        import csv
        import io
        head = io.StringIO()
        csv.writer(head, lineterminator="\n").writerow([str(name) for name in columns])
        made = client.lookups.create(body["name"], data=head.getvalue(), format="csv",
                                     key_column=body.get("key_column"),
                                     key_type=body.get("key_type"),
                                     description=body.get("description"))
        if body.get("refresh"):
            made = client.lookups.update(body["name"], refresh=body["refresh"])
        return made

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        if "columns" in changed:
            raise Problem("the columns of the lookup table %s are its content, which "
                          "`config` does not write; upload the table with `trailgrep lookup "
                          "put`" % view["name"])
        return client.lookups.update(str(view["name"]),
                                     **{name: body.get(name) for name in changed})


class Sinks(Kind):
    name, one, group = "sinks", "sink", "sinks"

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return without(view, _SINK_VIEW)


class StorageAccounts(Kind):
    name, one, group = "storage_accounts", "storage account", "storage_accounts"


class Connections(Kind):
    """A connection, with the two things a person sets on one that are not part of
    what it reads: whether the text of rejected records is kept (`keep_rejects`) and
    whether it is paused (`state`: `active` or `paused`). Both are always written, so
    that a change of either on the server is a difference from the file."""

    name, one, group = "connections", "connection", "connections"

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        return [client.connections.get(str(item["id"])) for item in client.connections.iter()]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return {name: value for name, value in pick(view, _CONNECTION).items()
                if value is not None}

    @staticmethod
    def _state(body: Mapping[str, Any]) -> Optional[str]:
        """`state` of a document entry: None when it does not say."""
        if "state" not in body:
            return None
        state = body["state"]
        if state not in _CONNECTION_STATES:
            raise Problem("the connection %s has the state %r in the file; a connection "
                          "is `active` or `paused`" % (body.get("name"), state))
        return state

    def create(self, client: Any, body: Dict[str, Any], options: Mapping[str, Any]) -> Any:
        paused = self._state(body) == "paused"
        made = client.connections.create(
            dict(body, skip_checks=True) if options.get("skip_checks") else body)
        if paused and isinstance(made, dict) and made.get("state") != "paused" \
                and made.get("id"):
            # A server that does not create a connection paused: pause it at once.
            client.connections.pause(str(made["id"]))
        return made

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        """The state is not a field of the change request: pausing and resuming are
        requests of their own. A connection is paused before anything else about it
        changes, and resumed after."""
        ident = str(view["id"])
        state = self._state(body) if "state" in changed else None
        done = None  # type: Any
        if state == "paused":
            done = client.connections.pause(ident)
        if state is None or len(changed) > 1:
            done = client.connections.update(ident, without(body, ("state",)))
        if state == "active":
            done = client.connections.resume(ident)
        return done

    def delete(self, client: Any, view: Mapping[str, Any]) -> Any:
        return client.connections.delete(str(view["id"]), {"name": view.get("name")})


class _Owned(Kind):
    """Index rules and collect rules. The ones a connection made belong to it and are
    written with it, so they are not listed on their own."""

    owner_field = ""
    fields = ()  # type: Tuple[str, ...]

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        owned = set(str(view.get(self.owner_field))
                    for view in book.views("connections", force=True))
        return [rule for rule in getattr(client, self.group).iter()
                if str(rule.get("id")) not in owned]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, self.fields)


class IndexRules(_Owned):
    name, one, group = "index_rules", "index rule", "index_rules"
    owner_field, fields = "index_rule_id", _INDEX_RULE


class CollectRules(_Owned):
    name, one, group = "collect_rules", "collect rule", "collect_rules"
    owner_field, fields = "collect_rule_id", _COLLECT_RULE


class SavedQueries(Kind):
    name, one, group = "saved_queries", "saved query", "saved_queries"

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, _SAVED)


class _Replaced(Kind):
    """Kinds whose list is a summary and whose update replaces the object."""

    fields = ()  # type: Tuple[str, ...]

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        group = getattr(client, self.group)
        return [group.get(str(item["id"])) for item in group.iter()]

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, self.fields)

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        return getattr(client, self.group).replace(str(view["id"]), body)


class Dashboards(_Replaced):
    name, one, group, fields = "dashboards", "dashboard", "dashboards", _DASHBOARD


class Playbooks(_Replaced):
    name, one, group, fields = "playbooks", "playbook", "playbooks", _PLAYBOOK

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        body = pick(view, self.fields)
        body["steps"] = [pick(step, _STEP) if isinstance(step, dict) else step
                         for step in body.get("steps") or []]
        return body


class Reports(_Replaced):
    name, one, group, fields = "reports", "report", "reports", _REPORT


class Settings(Kind):
    name, one, group, id_field, prune = "settings", "setting", "settings", "name", False

    def views(self, client: Any, book: "Book") -> List[Dict[str, Any]]:
        found = []  # type: List[Dict[str, Any]]
        cursor = None  # type: Optional[str]
        while True:
            page = client.settings.list(limit=200, cursor=cursor)
            found.extend(page.get("items") or [])
            cursor = page.get("next")
            if not cursor:
                return found

    def body(self, view: Mapping[str, Any]) -> Dict[str, Any]:
        return pick(view, ("name", "value"))

    def create(self, client: Any, body: Dict[str, Any], options: Mapping[str, Any]) -> Any:
        return client.settings.put(body["name"], body.get("value"))

    def update(self, client: Any, view: Mapping[str, Any], body: Dict[str, Any],
               changed: List[str], options: Mapping[str, Any]) -> Any:
        return client.settings.put(str(view["name"]), body.get("value"))


#: In the order they are created: what a kind may refer to comes before it.
KINDS = (Roles(), Indexes(), Lookups(), Sinks(), StorageAccounts(), Connections(),
         IndexRules(), CollectRules(), SavedQueries(), Dashboards(), Playbooks(), Reports(),
         Settings())  # type: Tuple[Kind, ...]
KIND_NAMES = tuple(kind.name for kind in KINDS)


def kind_named(name: str) -> Kind:
    for kind in KINDS:
        if kind.name == name:
            return kind
    raise KeyError(name)


# ------------------------------------------------------------------------------ the book


class Book(object):
    """What one server holds, read once for each kind: the views, and which name stands
    for which id."""

    def __init__(self, client: Any, note: Optional[Callable[[str], None]] = None):
        self.client = client
        self.note = note or (lambda text: None)
        self._views = {}  # type: Dict[str, List[Dict[str, Any]]]
        self._refused = {}  # type: Dict[str, str]

    def views(self, kind: str, force: bool = False) -> List[Dict[str, Any]]:
        """The objects of a kind. A kind the caller may not read is empty, with a note,
        unless `force`."""
        if kind not in self._views:
            from trailgrep.sdk import ApiError
            try:
                self._views[kind] = kind_named(kind).views(self.client, self)
            except ApiError as err:
                if err.status not in (403, 404):
                    raise
                self._views[kind] = []
                self._refused[kind] = err.message
        if kind in self._refused and not force:
            raise Problem("The %s cannot be read: %s" % (kind.replace("_", " "),
                                                         self._refused[kind]))
        return self._views[kind]

    def forget(self, kind: str) -> None:
        self._views.pop(kind, None)
        self._refused.pop(kind, None)

    def by_key(self, kind: str) -> Dict[str, Dict[str, Any]]:
        """`{name: view}`. Two objects with one name cannot be told apart by name."""
        spec = kind_named(kind)
        found = {}  # type: Dict[str, Dict[str, Any]]
        for view in self.views(kind):
            key = spec.key(view)
            if key in found:
                raise Problem("Two %s are named %s. `trailgrep config` knows an object by "
                              "its name: rename one of them, or leave the kind out with "
                              "--kinds." % (spec.many, key))
            found[key] = view
        return found

    def names(self) -> Dict[str, str]:
        """`{id: "<kind>/<name>"}` for every object that has an id of its own."""
        found = {}  # type: Dict[str, str]
        for spec in KINDS:
            if spec.id_field != "id":
                continue
            for view in self.views(spec.name, force=True):
                if view.get("id"):
                    found[str(view["id"])] = "%s/%s" % (spec.name, spec.key(view))
        return found

    def ids(self) -> Dict[str, str]:
        """`{"<kind>/<name>": id}`."""
        return {name: ident for ident, name in self.names().items()}


# ------------------------------------------------------------------- server form to file


def portable(kind: str, key: str, body: Any, names: Mapping[str, str],
             taken: Optional[Dict[str, Tuple[str, ...]]] = None) -> Any:
    """A body as the document holds it: ids as references, stored secrets as
    `secret_ref`, secret references as they are."""
    def walk(value: Any, path: Tuple[Any, ...]) -> Any:
        if is_marker(value):
            if isinstance(value, dict) and value.get("ref"):
                return value["ref"]
            return {"secret_ref": _unique(secret_name(kind, key, path), (kind, key) + path,
                                          taken)}
        if isinstance(value, dict):
            out = {name: walk(item, path + (name,)) for name, item in value.items()
                   if name != "secret_fields"}
            for name in value.get("secret_fields") or [] \
                    if isinstance(value.get("secret_fields"), list) else []:
                out[name] = {"secret_ref": _unique(secret_name(kind, key, path + (name,)),
                                                   (kind, key) + path + (name,), taken)}
            return out
        if isinstance(value, list):
            return [walk(item, path + (number,)) for number, item in enumerate(value)]
        if isinstance(value, str) and value in names and path:
            return {"ref": names[value]}
        return value
    return walk(body, ())


def _unique(name: str, field: Tuple[Any, ...], taken: Optional[Dict[str, Tuple[str, ...]]]
            ) -> str:
    """`name`, or `name_2` ... when another field of the document has it already.
    `field` says which field this is: kind, object name and path."""
    if taken is None:
        return name
    where = tuple(str(part) for part in field)
    found, number = name, 1
    while found in taken and taken[found] != where:
        number += 1
        found = "%s_%d" % (name, number)
    taken[found] = where
    return found


def export(client: Any, kinds: Optional[Iterable[str]] = None,
           note: Optional[Callable[[str], None]] = None) -> Dict[str, Any]:
    """The configuration of a server as a document."""
    book = Book(client, note)
    wanted = [name for name in KIND_NAMES if kinds is None or name in set(kinds)]
    names = book.names()
    document = {"version": VERSION}  # type: Dict[str, Any]
    taken = {}  # type: Dict[str, Tuple[str, ...]]
    refused = []  # type: List[str]
    for name in wanted:
        spec = kind_named(name)
        try:
            found = book.by_key(name)
        except Problem as err:
            if name not in book._refused or kinds is not None:
                raise      # two objects with one name, or a kind that was asked for
            refused.append(str(err.message))
            if note:
                note("%s They are left out." % err.message)
            continue
        document[name] = [
            ordered(portable(name, key, spec.body(found[key]), names, taken), ("name",))
            for key in sorted(found)]
    if wanted and len(refused) == len(wanted):
        raise Problem("No configuration could be read. %s" % refused[0])
    return document
