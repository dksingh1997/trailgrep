"""Configuration as code: read a document, compare it with a server, change the server.

    document = load(text)                       # checked: kinds, names, version
    changes = plan(client, document, prune)     # what differs, object by object
    done = apply(client, changes, secrets)      # through the public API, in order

Comparing. An object in the document is compared with the object of the same name on
the server, field by field, over the fields the document names: a field the document
leaves out is left as the server has it. A value is compared whole. A `secret_ref` is
equal to any stored secret, because a stored secret cannot be read back.

Changing. Objects are created and updated kind by kind in the order of
`configkinds.KINDS`, so that what an object refers to exists before it; an object whose
reference is not there yet is tried again after the others. Deleting (`prune`) runs
last, in the opposite order, and never touches a kind that holds data (indexes, lookup
tables) or one that is not in the document.
"""

from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

import yaml

from .configkinds import (KIND_NAMES, KINDS, REDACTED, SECRET_ENV_PREFIX, VERSION, Book,
                          Problem, is_ref, is_secret_ref, kind_named, ordered, portable)
from .errors import UsageError

CREATE, UPDATE, DELETE, SAME, KEPT = "create", "update", "delete", "same", "kept"
_NOT_HERE = {
    "rules": "Detection rules are files of their own: use `trailgrep rules sync`.",
    "users": "Users are not configuration as code: use `trailgrep users` or single sign-on.",
    "api_keys": "API keys are secrets and are not in a configuration file: use `trailgrep "
                "keys`.",
    "keys": "API keys are secrets and are not in a configuration file: use `trailgrep keys`.",
}


class Change(object):
    """What `apply` would do to one object."""

    def __init__(self, kind: str, key: str, action: str, fields: Optional[List[str]] = None,
                 desired: Optional[Dict[str, Any]] = None,
                 current: Optional[Dict[str, Any]] = None,
                 view: Optional[Dict[str, Any]] = None, why: Optional[str] = None):
        self.kind = kind
        self.key = key
        self.action = action
        self.fields = list(fields or [])
        self.desired = desired      # the object as the document has it
        self.current = current      # the object on the server, in the document's form
        self.view = view            # the object on the server, as the API shows it
        self.why = why              # for `kept`: why it is not deleted
        self.error = None  # type: Optional[str]

    @property
    def label(self) -> str:
        return "%s/%s" % (self.kind, self.key)

    def shown(self) -> Dict[str, Any]:
        found = {"kind": self.kind, "name": self.key, "action": self.action}
        if self.fields:
            found["fields"] = self.fields
        if self.why:
            found["note"] = self.why
        if self.error:
            found["error"] = self.error
        return found


# ------------------------------------------------------------------------------- reading


def load(text: str, source: str = "the file") -> Dict[str, Any]:
    """Parse and check a document. Raises UsageError that says what is wrong."""
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as err:
        mark = getattr(err, "problem_mark", None)
        where = " (line %d)" % (mark.line + 1) if mark is not None else ""
        raise UsageError("%s is not YAML%s: %s." % (source, where,
                                                    getattr(err, "problem", None) or err))
    if not isinstance(document, dict):
        raise UsageError("%s is not a configuration document: it must be a mapping with "
                         "`version: %d` and one list for each kind (%s)."
                         % (source, VERSION, ", ".join(KIND_NAMES)))
    if document.get("version") != VERSION:
        raise UsageError("%s: `version` must be %d, found %r." % (
            source, VERSION, document.get("version")))
    for name, value in document.items():
        if name == "version":
            continue
        if name not in KIND_NAMES:
            raise UsageError("%s: `%s` is not a kind of configuration. %s" % (
                source, name, _NOT_HERE.get(str(name)) or "The kinds are: %s."
                % ", ".join(KIND_NAMES)))
        if value is None:
            document[name] = value = []
        if not isinstance(value, list):
            raise UsageError("%s: `%s` must be a list of objects." % (source, name))
        seen = set()  # type: set
        for number, item in enumerate(value):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str) \
                    or not item["name"]:
                raise UsageError("%s: %s[%d] must be an object with a `name`." % (
                    source, name, number))
            if item["name"] in seen:
                raise UsageError("%s: two objects of %s are named %s." % (
                    source, name, item["name"]))
            seen.add(item["name"])
    return document


def dump(document: Mapping[str, Any]) -> str:
    """A document as YAML text."""
    head = ("# Trailgrep configuration, written by `trailgrep config export`.\n"
            "# No secret is in this file: a stored secret is {secret_ref: NAME}, and\n"
            "# `trailgrep config apply` reads its value from --secrets-file or from the\n"
            "# environment variable %sNAME.\n" % SECRET_ENV_PREFIX)
    return head + yaml.safe_dump(dict(document), sort_keys=False, default_flow_style=False,
                                 allow_unicode=True, width=100)


def load_secrets(text: str, source: str) -> Dict[str, str]:
    """`{NAME: value}` from a secrets file: a YAML or JSON mapping of names to values."""
    try:
        found = yaml.safe_load(text)
    except yaml.YAMLError:
        raise UsageError("%s is not YAML. Write one `NAME: value` line for each secret."
                         % source)       # the text of the error may quote a secret
    if found is None:
        return {}
    if not isinstance(found, dict) or not all(
            isinstance(name, str) and isinstance(value, (str, int, float))
            and not isinstance(value, bool) for name, value in found.items()):
        raise UsageError("%s must be a mapping of secret names to values: one `NAME: "
                         "value` line for each secret." % source)
    return {name: str(value) for name, value in found.items()}


class Secrets(object):
    """Where `apply` finds the value of a `secret_ref`: the secrets file first, then the
    environment variable `TRAILGREP_CONFIG_SECRET_<NAME>`. No other variable is ever read,
    so a document cannot name one that belongs to something else."""

    def __init__(self, given: Optional[Mapping[str, str]] = None,
                 env: Optional[Mapping[str, str]] = None):
        self.given = dict(given or {})
        self.env = env or {}

    def get(self, name: Any) -> Optional[str]:
        if not isinstance(name, str) or not name:
            return None
        if self.given.get(name):
            return self.given[name]
        return self.env.get(SECRET_ENV_PREFIX + name) or None


# ----------------------------------------------------------------------------- comparing


def same(wanted: Any, found: Any) -> bool:
    """True when the server's value is what the document asks for."""
    if is_secret_ref(wanted):
        return is_secret_ref(found)
    if isinstance(wanted, dict):
        return isinstance(found, dict) and set(wanted) == set(found) and all(
            same(wanted[name], found[name]) for name in wanted)
    if isinstance(wanted, list):
        return isinstance(found, list) and len(wanted) == len(found) and all(
            same(one, other) for one, other in zip(wanted, found))
    if isinstance(wanted, bool) or isinstance(found, bool):
        return wanted is found
    return wanted == found


def secret_refs(value: Any) -> List[str]:
    """The names of the secrets a body refers to."""
    if is_secret_ref(value):
        return [str(value["secret_ref"])]
    found = []  # type: List[str]
    for item in (value.values() if isinstance(value, dict) else
                 value if isinstance(value, list) else []):
        found.extend(secret_refs(item))
    return found


def plan(client: Any, document: Mapping[str, Any], prune: bool = False,
         secrets: Optional[Secrets] = None, update_secrets: bool = False,
         book: Optional[Book] = None) -> List[Change]:
    """The changes that make the server match the document, in the order of the kinds."""
    book = book or Book(client)
    names = book.names()
    changes = []  # type: List[Change]
    for spec in KINDS:
        if spec.name not in document:
            continue
        views = book.by_key(spec.name)
        current = {key: ordered(portable(spec.name, key, spec.body(view), names), ("name",))
                   for key, view in views.items()}
        wanted = {item["name"]: item for item in document[spec.name]}
        for key in sorted(wanted):
            if key not in current:
                changes.append(Change(spec.name, key, CREATE, desired=wanted[key]))
                continue
            fields = [name for name in wanted[key]
                      if name != "name" and not same(wanted[key][name], current[key].get(name))]
            action = UPDATE if fields else SAME
            if not fields and update_secrets and secrets is not None and any(
                    secrets.get(name) for name in secret_refs(wanted[key])):
                action, fields = UPDATE, ["secrets"]
            changes.append(Change(spec.name, key, action, fields, wanted[key], current[key],
                                  views[key]))
        if not prune:
            continue
        for key in sorted(current):
            if key in wanted:
                continue
            if spec.prune:
                changes.append(Change(spec.name, key, DELETE, current=current[key],
                                      view=views[key]))
            else:
                changes.append(Change(
                    spec.name, key, KEPT, current=current[key], view=views[key],
                    why="not in the file; `config` never deletes %s" % (
                        "an index, which would delete its events" if spec.name == "indexes"
                        else "a lookup table, which would delete its rows"
                        if spec.name == "lookups" else "a setting")))
    return changes


def summary(changes: List[Change]) -> Dict[str, int]:
    found = {CREATE: 0, UPDATE: 0, DELETE: 0, SAME: 0, KEPT: 0}
    for change in changes:
        found[change.action] += 1
    return found


def differs(changes: List[Change]) -> bool:
    return any(change.action in (CREATE, UPDATE, DELETE) for change in changes)


# ------------------------------------------------------------------------------ changing


class _Missing(Problem):
    """A reference names an object that is not on the server (yet)."""


def wire(change: Change, body: Any, ids: Mapping[str, str], secrets: Secrets,
         creating: bool) -> Any:
    """A body as the API takes it: references as ids, secrets as their values. When an
    object that exists is updated and a secret has no value given, the secret is sent
    as the marker that means `keep what is stored`."""
    if is_ref(body):
        target = str(body["ref"])
        if target not in ids:
            raise _Missing("%s refers to %s, which is not on the server and was not "
                           "created" % (change.label, target))
        return ids[target]
    if is_secret_ref(body):
        value = secrets.get(body["secret_ref"])
        if value is not None:
            return value
        if creating:
            raise Problem("%s needs the secret %s: give it in --secrets-file or set the "
                          "environment variable %s%s" % (change.label, body["secret_ref"],
                                                         SECRET_ENV_PREFIX,
                                                         body["secret_ref"]))
        return REDACTED
    if isinstance(body, dict):
        return {name: wire(change, value, ids, secrets, creating)
                for name, value in body.items()}
    if isinstance(body, list):
        return [wire(change, item, ids, secrets, creating) for item in body]
    return body


def _one(client: Any, change: Change, ids: Dict[str, str], secrets: Secrets,
         options: Mapping[str, Any]) -> None:
    spec = kind_named(change.kind)
    if change.action == CREATE:
        made = spec.create(client, wire(change, change.desired, ids, secrets, True), options)
        if isinstance(made, dict) and made.get("id") and spec.id_field == "id":
            ids[change.label] = str(made["id"])
    elif change.action == UPDATE:
        whole = dict(change.current or {}, **(change.desired or {}))
        spec.update(client, change.view or {}, wire(change, whole, ids, secrets, False),
                    [name for name in change.fields if name != "secrets"], options)
    elif change.action == DELETE:
        spec.delete(client, change.view or {})


def apply(client: Any, changes: List[Change], secrets: Optional[Secrets] = None,
          options: Optional[Mapping[str, Any]] = None,
          said: Optional[Callable[[Change], None]] = None,
          book: Optional[Book] = None) -> List[Change]:
    """Carry the changes out. Each change that fails keeps its reason in `error` and the
    others still run. Returns the changes that failed."""
    from trailgrep.sdk import ApiError
    secrets = secrets or Secrets()
    options = options or {}
    ids = (book or Book(client)).ids()
    order = {name: number for number, name in enumerate(KIND_NAMES)}
    writes = sorted((change for change in changes if change.action in (CREATE, UPDATE)),
                    key=lambda change: (order[change.kind], change.key))
    deletes = sorted((change for change in changes if change.action == DELETE),
                     key=lambda change: (-order[change.kind], change.key))
    failed = []  # type: List[Change]

    def run(change: Change, last: bool) -> bool:
        """True when the change is settled: done, or failed for good."""
        try:
            _one(client, change, ids, secrets, options)
        except _Missing as err:
            if not last:
                return False
            change.error = str(err.message)
        except Problem as err:
            change.error = str(err.message)
        except ApiError as err:
            change.error = "%s (%s)" % (err.message, err.code) if err.code else err.message
        if change.error:
            failed.append(change)
        if said:
            said(change)
        return True

    waiting = [change for change in writes if not run(change, False)]
    for change in waiting:
        run(change, True)
    for change in deletes:
        run(change, True)
    return failed


def lines(changes: List[Change]) -> Tuple[List[str], str]:
    """The plan as text: one line for each object that changes, and the closing line."""
    signs = {CREATE: "+ create", UPDATE: "~ update", DELETE: "- delete", KEPT: "  keep  "}
    shown = []  # type: List[str]
    for change in changes:
        if change.action == SAME:
            continue
        extra = ""
        if change.action == UPDATE:
            extra = "  (%s)" % ", ".join(change.fields)
        elif change.action == KEPT:
            extra = "  (%s)" % change.why
        shown.append("%s  %s%s" % (signs[change.action], change.label, extra))
    count = summary(changes)
    return shown, "%d to create, %d to update, %d to delete, %d unchanged." % (
        count[CREATE], count[UPDATE], count[DELETE], count[SAME])
