"""The access a restored store gives: keys, users, roles, sessions.

    found = restoreaccess.prepare(copy, "/var/lib/trailgrep/trailgrep.db",
                                  backup_made_at="2026-12-24T10:00:00Z",
                                  backup="trailgrep-2026-12-24.tar.gz", now=time.time(),
                                  by="operator@example.com")
    restoreaccess.summary(store)            # what the last restore did, or None
    restoreaccess.waiting(store)            # None, or what an administrator has to look at
    restoreaccess.acknowledge(store, actor)

A backup holds the store as it was when the backup was written, and with it every API
key, user, role and session of that time. What was taken away since is not in it: a key
that was revoked because it leaked, a colleague who left and was deleted, a role that
was narrowed. Put back as it is, the store lets all of them in again.

So `trailgrep restore` (`trailgrep.server.backup.restore`) calls `prepare` on the copy of
the store while it is still in the work folder, before anything in the data directory
is touched. In one transaction of that copy:

- **What took access away since the backup stays taken away.** The store that is in
  the data directory now is read (it is only read; the restore sets it aside
  afterwards). An API key, a user, a role, a group, a SCIM token or a single sign-on
  connection that the backup has and that store no longer has is removed from the
  copy. A user that is disabled now is disabled, a role a user, a group or a key lost
  is taken off it, a role or the data scope of a service account that was narrowed is
  narrowed, an expiry that was moved earlier and address ranges that were narrowed
  stay so. A password that was changed and an authenticator that was set up or
  replaced stay as they are now: the old ones do not come back. Each such change is a
  change of the store like any other, with its audit event, and the command lists it.
- **Every session of the backup is ended**, and every half-finished sign-in with it.
  People sign in again.
- **The restore is recorded**: one audit event `workspace.restored`, the note of the
  restore that the parts of the server share (`trailgrep.server.restored`) and what
  was done with access (`summary`). The summary is kept in a table of its own,
  `restore_access`, not as a setting: `GET /v1/settings` lists every setting and
  `trailgrep config export` writes them all into its book, and the record of one
  workspace's restores must not travel to another with `config apply`.

Nothing of this waits for a server: a server never opens a restored store in which it
is not done, two processes that start on it together find nothing left to do twice,
and a restore that is killed before the copy has its place leaves the data directory
as it was.

**When there is something to compare with.** Only a store that is this backup's
workspace at a later time says what was taken away since. A store of another
workspace, or an earlier state of this one (it was itself restored from an older
backup), lacks keys and users of the backup because it never had them, and taking it
at its word would remove them all. `_apart` decides, and says why:

- the restores the two went through. Each restore adds `restored_at` and
  `backup_made_at` to the `lineage` of the summary, which is in the store and so in
  every later backup of it. The store that is there must have the backup's lineage,
  or continue it with a restore of a backup made no earlier than this one;
- the rows each table has handed out (`sqlite_sequence`): a later state has handed
  out as many as the backup or more, in every table;
- the records themselves: where both hold a row in the same place of a table whose
  ids the server makes, it is the same record, and at least one record is in both.

A store restored by a release from before the lineage, from an older backup than the
one restored now, and used more since than the line it left: nothing in the two files
tells that from a later state. The command lists every removal, the store that was
replaced is kept in `replaced-<time>`, and the flag below brings everything back.

**When there is nothing to compare with** (no store in the data directory, one that
cannot be read, or one that `_apart` turns down), and **when the operator asks for the
backup's state** (`as_of_backup`, the flag `--credentials-as-of-backup`, for someone
who restores in order to get a deleted user back): keys, users and roles are as of the
backup. The command says so and counts them; with the flag it lists what came back.
The part `credentials` of the shared note then stays open: `GET /v1/status` is
`degraded` with the reason `restore.access` and Home lists it, until an administrator
has looked and acknowledged it (`acknowledge`).

What is never carried over, and is named when it differs (`differs` of the result):
the sign-in settings (the setting `auth`), the role mapping of SCIM (the setting
`scim`) and what a single sign-on connection gives. They are instructions an
administrator wrote, not something a person holds, and two of them cannot be made
into one. They are as of the backup; the command names the ones to look at.
"""

import ipaddress
import json
import os
import sqlite3
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

__all__ = ["RestoreAccessError", "TABLE", "PART", "ACTION", "ACKNOWLEDGED", "MODES",
           "is_store", "unopenable", "prepare", "summary", "waiting", "acknowledge",
           "lines", "attention_item"]

#: The table of the store that keeps the summary of the last restore, in one row.
TABLE = "restore_access"
#: The part of the shared note of a restore that this module settles.
PART = "credentials"
#: The audit event of a restore, and of the acknowledgement of what it gave back.
ACTION = "workspace.restored"
ACKNOWLEDGED = "workspace.restore_acknowledged"
#: What a restore did with access: it compared and carried over what was taken away;
#: it was asked for the backup's state; it had nothing to compare with.
CARRIED, AS_OF_BACKUP, NOT_COMPARED = "carried_over", "as_of_backup", "not_compared"
MODES = (CARRIED, AS_OF_BACKUP, NOT_COMPARED)
#: The tables every store has had since its first schema version. A database under the
#: store's name without them is not a store (and holds nobody's access).
_STORE_TABLES = ("settings", "schema_version")
#: The kinds that are compared record by record.
_KINDS = ("api_keys", "users", "roles", "groups", "scim_tokens", "sso_connections")
#: The tables whose ids the server makes, with 80 random bits each: the same id in the
#: same place of two files is the same record, and two workspaces share none.
_PLACED = ("users", "api_keys", "groups", "sessions", "scim_tokens", "sso_connections")
_FACTORS, _CHALLENGES, _SSO_LOGINS = "mfa_factors", "mfa_challenges", "sso_logins"
_ROLE_FIELDS = ("roles", "sso_roles", "scim_roles")
#: What a single sign-on connection gives, by field.
_SSO_GIVES = ("enabled", "default_roles", "group_role_map", "role_mappings",
              "allowed_domains")
_COLUMNS = "seq, id, ukey, body, version, created_at, updated_at, created_by"
#: How each kind is called in a sentence: one, several.
_WORDS = (("api_keys", "API key", "API keys"), ("users", "user", "users"),
          ("roles", "role", "roles"), ("groups", "group", "groups"),
          ("scim_tokens", "SCIM token", "SCIM tokens"),
          ("sso_connections", "single sign-on connection", "single sign-on connections"))


class RestoreAccessError(Exception):
    """The store of a backup could not be made ready for its place. The text says why;
    nothing in the data directory was touched."""


# --------------------------------------------------------------- the shared note


class _Standin(object):
    """`trailgrep.server.restored`, as far as this module uses it, for a tree that does
    not have that module yet: the same setting, the same value, the same answers."""

    SETTING = "server.restored"

    @classmethod
    def _last(cls, store: Any) -> Optional[Dict[str, Any]]:
        value = store.get_setting(cls.SETTING, None)
        return dict(value) if isinstance(value, dict) else None

    @classmethod
    def note(cls, store: Any, *, backup_made_at: Any, backup: Any, by: Any
             ) -> Dict[str, Any]:
        from trailgrep.store import timestamp
        value = {"restored_at": timestamp(store.now()), "backup_made_at": backup_made_at,
                 "backup": backup, "by": by, "open": [PART], "settled": []}
        store.set_setting(cls.SETTING, value)
        return {name: value[name] for name in value if name != "settled"}

    @classmethod
    def waits(cls, store: Any, part: str) -> bool:
        found = cls._last(store)
        return found is not None and part in (found.get("open") or [])

    @classmethod
    def settle(cls, store: Any, part: str) -> bool:
        from trailgrep.store import timestamp
        with store.transaction():
            found = cls._last(store)
            if found is None or part not in (found.get("open") or []):
                return False
            found["open"] = [name for name in found["open"] if name != part]
            found["settled"] = list(found.get("settled") or []) + [
                {"part": part, "at": timestamp(store.now())}]
            store.set_setting(cls.SETTING, found)
        return True


def _notes() -> Any:
    """The note of a restore that the parts of the server share."""
    try:
        from . import restored
    except ImportError:
        return _Standin
    return restored


# ------------------------------------------------------------ reading a store file


class _Row(object):
    """One record of a store file, as the file has it."""

    __slots__ = ("seq", "id", "ukey", "text", "version", "created_at", "updated_at",
                 "created_by", "body")

    def __init__(self, row: Sequence[Any]):
        (self.seq, self.id, self.ukey, self.text, self.version, self.created_at,
         self.updated_at, self.created_by) = row
        body = json.loads(self.text)
        self.body = body if isinstance(body, dict) else {}  # type: Dict[str, Any]

    def columns(self) -> Tuple[Any, ...]:
        return (self.id, self.ukey, self.text, self.version, self.created_at,
                self.updated_at, self.created_by)


class _Seen(object):
    """What a store file holds of access, read in one look and without a write: the
    records of `_KINDS` and the authenticators by id, where every row of `_PLACED`
    sits, how many rows each table has handed out, and the settings this module reads.
    """

    def __init__(self, path: str, read_only: bool = False):
        address = "file:%s%s" % (urllib.parse.quote(os.path.abspath(path)),
                                 "?mode=ro" if read_only else "")
        conn = sqlite3.connect(address, uri=True, isolation_level=None)
        try:
            conn.execute("BEGIN")
            self.tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}  # type: Set[str]
            self.rows = {}  # type: Dict[str, Dict[str, _Row]]
            for table in _KINDS + (_FACTORS,):
                self.rows[table] = {}
                if table in self.tables:
                    for row in conn.execute("SELECT %s FROM %s ORDER BY seq"
                                            % (_COLUMNS, table)):
                        self.rows[table][row[1]] = _Row(row)
            self.places = {}  # type: Dict[str, Dict[int, str]]
            for table in _PLACED:
                self.places[table] = dict(conn.execute(
                    "SELECT seq, id FROM %s" % table)) if table in self.tables else {}
            self.handed_out = dict(conn.execute(
                "SELECT name, seq FROM sqlite_sequence")) \
                if "sqlite_sequence" in self.tables else {}  # type: Dict[str, int]
            self.kept = _kept(conn)
            self.settings = {}  # type: Dict[str, Any]
            if "settings" in self.tables:
                for name in ("auth", "scim"):
                    row = conn.execute("SELECT body FROM settings WHERE id = ?",
                                       (name,)).fetchone()
                    if row is not None:
                        body = json.loads(row[0])
                        self.settings[name] = body.get("value") \
                            if isinstance(body, dict) else None
            conn.execute("ROLLBACK")
        finally:
            conn.close()

    def is_store(self) -> bool:
        return all(name in self.tables for name in _STORE_TABLES)

    def lineage(self) -> List[Dict[str, Any]]:
        """The restores this store went through, oldest first."""
        found = self.kept.get("lineage") if self.kept is not None else None
        return [{"restored_at": item.get("restored_at"),
                 "backup_made_at": item.get("backup_made_at")}
                for item in (found if isinstance(found, list) else [])
                if isinstance(item, dict)]

    def factors(self) -> Dict[str, _Row]:
        """The authenticators, by the user they belong to."""
        return {str(row.body.get("user_id")): row for row in self.rows[_FACTORS].values()}


def _has(conn: Any, table: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
                        (table,)).fetchone() is not None


def _kept(conn: Any) -> Optional[Dict[str, Any]]:
    """The summary a store file keeps of its last restore, or None."""
    if not _has(conn, TABLE):
        return None
    row = conn.execute("SELECT body FROM %s WHERE one = 1" % TABLE).fetchone()
    value = json.loads(row[0]) if row is not None else None
    return value if isinstance(value, dict) else None


def _keep(conn: Any, value: Mapping[str, Any]) -> None:
    """Write the summary, in the transaction of the caller."""
    conn.execute("CREATE TABLE IF NOT EXISTS %s (one INTEGER PRIMARY KEY CHECK (one = 1), "
                 "body TEXT NOT NULL)" % TABLE)
    conn.execute("INSERT OR REPLACE INTO %s (one, body) VALUES (1, ?)" % TABLE,
                 (json.dumps(value, separators=(",", ":"), sort_keys=True),))


def is_store(path: str) -> bool:
    """Whether a database file is a metadata store. Raises `sqlite3.Error` for a file
    that cannot be read as a database."""
    conn = sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(os.path.abspath(path)),
                           uri=True)
    try:
        found = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()
    return all(name in found for name in _STORE_TABLES)


def _open(path: str, now: float) -> Any:
    """The copy of a store, opened as the store it is: under the tenant it is bound to
    and without a secret key (nothing written here is a secret). Opening it brings it to
    the schema of this build, as its first start would."""
    from trailgrep.core.tenancy import TENANT_ID
    from trailgrep.store import Store
    from trailgrep.store.schema import database_tenant
    conn = sqlite3.connect(path)
    try:
        owner = database_tenant(conn)
    finally:
        conn.close()
    return Store(path, env={TENANT_ID: owner} if owner else {}, clock=lambda: now)


def unopenable(path: str) -> Optional[str]:
    """Why this build cannot open a copy of a store, in words, or None when it can or
    when the file is no store. `trailgrep restore --check` asks it of a scratch copy, so
    that it says what a restore would: the copy is opened and brought to this build's
    schema, as `prepare` does."""
    from trailgrep.store import StoreError
    try:
        if not is_store(path):
            return None
        _open(path, 0.0).close()
    except (StoreError, sqlite3.Error, ValueError) as err:
        return str(err)
    return None


def _one_file(path: str) -> None:
    """Make the copy one plain file again, as the copy in the backup is: the store
    opened it in WAL mode, and only the file itself gets its place in the data
    directory. Leaving that mode writes the whole log into the file."""
    conn = sqlite3.connect(path)
    try:
        mode = str(conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0])
    finally:
        conn.close()
    beside = [end for end in ("-wal", "-journal") if os.path.exists(path + end)]
    if mode.lower() != "delete" or beside:
        raise RestoreAccessError(
            "The store of the backup could not be made one file again after it was made "
            "ready (journal mode %s%s)."
            % (mode, "".join(", %s is beside it" % end for end in beside)))
    try:
        os.remove(path + "-shm")        # some builds leave the index of the log behind
    except OSError:
        pass


# ------------------------------------------------- is there something to compare with


def _apart(present: _Seen, staged: _Seen, backup_made_at: str) -> Optional[str]:
    """Why the store that is there does not say what was taken away since the backup,
    in words that finish "The store that was there ..."; None when it is this backup's
    workspace at a later time (see the top of this file)."""
    if not present.is_store():
        return "is not a store of Trailgrep"
    mine, theirs = staged.lineage(), present.lineage()
    if theirs[:len(mine)] != mine:
        return ("went through other restores than the workspace of this backup: it is "
                "another line of the workspace")
    if len(theirs) > len(mine):
        went_on = theirs[len(mine)]
        if str(went_on.get("backup_made_at") or "") < backup_made_at:
            return ("was itself restored, on %s, from a backup made %s, before this one: "
                    "it is an earlier state of the workspace and never had what was "
                    "made between the two"
                    % (went_on.get("restored_at"), went_on.get("backup_made_at")))
    behind = sorted(table for table, count in staged.handed_out.items()
                    if int(present.handed_out.get(table) or 0) < int(count or 0))
    if behind:
        return ("has made fewer records than the backup holds (in %s): it is another "
                "workspace, or an earlier state of this one" % ", ".join(behind[:3]))
    shared = holds = 0
    for table in _PLACED:
        there = present.places[table]
        for seq, ident in staged.places[table].items():
            holds += 1
            if there.get(seq) == ident:
                shared += 1
            elif seq in there:
                return ("holds other records where the backup has its own (in %s): it is "
                        "another workspace, or another line of this one" % table)
    if holds and not shared:
        return ("holds none of the users, keys, groups and sessions of the backup: "
                "nothing says that it is the same workspace")
    return None


def _look(path: Optional[str]) -> Tuple[Optional[_Seen], Optional[str]]:
    """The store that is in the data directory now: `(what it holds, None)`, or `(None,
    why it cannot be compared with)`."""
    if not path or not os.path.lexists(path):
        return None, "The data directory held no store"
    try:
        return _Seen(path, read_only=True), None
    except (sqlite3.Error, OSError, ValueError) as err:
        return None, "The store that was there could not be read (%s)" % err


# -------------------------------------------------------------------- what differs


class _Change(object):
    """One thing that was taken away since the backup: what it is about, the words for
    it, and what puts it into the copy of the store."""

    def __init__(self, kind: str, row: _Row, name: str, change: str, since: str,
                 kept: str, back: str, apply: Callable[[Any, Any], None]):
        self.kind, self.id, self.name, self.change = kind, row.id, name, change
        self.since, self.kept, self.back, self.apply = since, kept, back, apply

    def told(self, carried: bool) -> Dict[str, Any]:
        return {"kind": self.kind, "id": self.id, "name": self.name, "change": self.change,
                "text": "%s: %s since the backup; %s." % (
                    self.name, self.since, self.kept if carried else self.back)}


def _strings(value: Any) -> List[str]:
    return [item for item in value if isinstance(item, str)] \
        if isinstance(value, (list, tuple)) else []


def _when(value: Any) -> Optional[float]:
    """Epoch seconds of a stored time, a number or the text the store writes."""
    from trailgrep.store import StoreError, parse_timestamp
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    try:
        return parse_timestamp(str(value)) if value is not None else None
    except (StoreError, ValueError):
        return None


def _why(since: str) -> Dict[str, Any]:
    return {"reason": "restore: %s since the backup" % since}


def _lost(before: Mapping[str, Any], now: Mapping[str, Any], fields: Sequence[str]
          ) -> Dict[str, List[str]]:
    """Per field, the names the record had in the backup and does not have now."""
    out = {}
    for field in fields:
        gone = [item for item in _strings(before.get(field))
                if item not in _strings(now.get(field))]
        if gone:
            out[field] = gone
    return out


def _take(fields: Mapping[str, List[str]]) -> Callable[[Dict[str, Any]], None]:
    def change(body: Dict[str, Any]) -> None:
        for field, gone in fields.items():
            body[field] = [item for item in body.get(field) or [] if item not in gone]
    return change


def _tighter(own: Mapping[str, Any], limit: Mapping[str, Any], listed: bool
             ) -> Dict[str, Any]:
    """The data scope `own` (`indexes`, `restriction_filter`, `masked_fields`) cut down
    to what `limit` allows as well: the fields that change, with their new values. It
    only takes away, as `trailgrep.auth.scope.narrowed` does. `listed`: a missing list
    of indexes is no index (a role); else it is no limit (a service account)."""
    from trailgrep.auth.scope import Grant, narrowed
    out = {}  # type: Dict[str, Any]
    mine = own.get("indexes") if isinstance(own.get("indexes"), list) else None
    theirs = limit.get("indexes") if isinstance(limit.get("indexes"), list) else None
    if listed:
        mine, theirs = mine or [], theirs or []
    if theirs is not None:
        kept = list(theirs) if mine is None else list(
            narrowed(Grant("", mine), {"indexes": theirs}).indexes)
        if mine is None or set(kept) != set(mine):
            out["indexes"] = kept
    text, extra = own.get("restriction_filter"), limit.get("restriction_filter")
    if isinstance(extra, str) and extra.strip() and extra != text:
        out["restriction_filter"] = "(%s) and (%s)" % (text, extra) \
            if isinstance(text, str) and text.strip() else extra
    masked = _strings(own.get("masked_fields"))
    more = [glob for glob in _strings(limit.get("masked_fields")) if glob not in masked]
    if more:
        out["masked_fields"] = masked + more
    return out


def _networks(value: Any) -> List[Any]:
    found = []
    for item in _strings(value):
        try:
            found.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return found


def _addresses(before: Any, now: Any) -> Optional[List[str]]:
    """The address ranges a key keeps when it had `before` in the backup and has `now`:
    None when nothing was narrowed. Of two ranges the narrower one is kept; when none
    of the backup's ranges is allowed now, the present ones are."""
    limits = _networks(now)
    if not limits:
        return None
    had = _networks(before)
    kept = []  # type: List[str]
    for own in had:
        for cut in limits:
            if own.version != cut.version:
                continue
            choice = own if own.subnet_of(cut) else cut if cut.subnet_of(own) else None
            if choice is not None and str(choice) not in kept:
                kept.append(str(choice))
    if not kept:
        kept = [str(item) for item in limits]
    return None if had and set(kept) == set(str(item) for item in had) else kept


def _delete(kind: str, ident: str, since: str) -> Callable[[Any, Any], None]:
    def apply(store: Any, actor: Any) -> None:
        if store.exists(kind, ident):
            store.delete(kind, ident, actor=actor, detail=_why(since))
    return apply


def _mutate(kind: str, ident: str, change: Callable[[Dict[str, Any]], None], since: str,
            internal: bool = False) -> Callable[[Any, Any], None]:
    def apply(store: Any, actor: Any) -> None:
        if store.exists(kind, ident):
            store.mutate(kind, ident, change, actor=actor, internal=internal,
                         detail=_why(since))
    return apply


def _account(row: _Row) -> str:
    return "%s %s (%s)" % ("Service account" if row.body.get("type") == "service"
                           else "User", row.body.get("username") or row.id, row.id)


def _plan(staged: _Seen, present: _Seen) -> List[_Change]:
    """What was taken away since the backup, in the order it is put into the copy:
    roles, groups, keys, then the accounts. `present` is the backup's workspace at a
    later time, so a record it lacks was deleted since."""
    plan = []  # type: List[_Change]
    users = staged.rows["users"]

    def owner(body: Mapping[str, Any]) -> str:
        found = users.get(str(body.get("user_id")))
        return str(found.body.get("username") or found.id) if found is not None \
            else str(body.get("user_id"))

    for row in staged.rows["roles"].values():
        now = present.rows["roles"].get(row.id)
        name = "Role %s" % row.id
        if now is None:
            plan.append(_Change("roles", row, name, "deleted", "deleted",
                                "it stays deleted", "it exists again",
                                _forget_role(row.id)))
            continue
        cut = _role_cut(row.body, now.body)
        if cut:
            plan.append(_Change(
                "roles", row, name, "narrowed", "narrowed (%s)" % ", ".join(sorted(cut)),
                "it stays narrowed", "it is as wide as the backup has it",
                _mutate("roles", row.id, lambda body, cut=cut: body.update(cut),
                        "narrowed")))
    for row in staged.rows["groups"].values():
        now = present.rows["groups"].get(row.id)
        name = "Group %s (%s)" % (row.body.get("name") or row.id, row.id)
        if now is None:
            plan.append(_Change("groups", row, name, "deleted", "deleted",
                                "it stays deleted", "it exists again",
                                _delete("groups", row.id, "deleted")))
            continue
        lost = _lost(row.body, now.body, ("members", "roles"))
        if lost:
            since = "lost %s" % " and ".join(
                "%d member%s" % (len(gone), "" if len(gone) == 1 else "s")
                if field == "members" else "the role%s %s" % (
                    "" if len(gone) == 1 else "s", ", ".join(gone))
                for field, gone in sorted(lost.items()))
            plan.append(_Change("groups", row, name, "narrowed", since,
                                "they stay taken away", "it has them again",
                                _mutate("groups", row.id, _take(lost), since)))
    for row in staged.rows["api_keys"].values():
        now = present.rows["api_keys"].get(row.id)
        name = "API key %s (%s) of %s" % (row.body.get("name") or row.body.get("prefix"),
                                          row.id, owner(row.body))
        if now is None:
            plan.append(_Change("api_keys", row, name, "revoked", "revoked",
                                "it stays revoked", "it works again",
                                _delete("api_keys", row.id, "revoked")))
            continue
        said, cut = _key_cut(row.body, now.body)
        if cut:
            since = " and ".join(said)
            plan.append(_Change(
                "api_keys", row, name, "narrowed", since, "it stays so",
                "it is as the backup has it",
                _mutate("api_keys", row.id, lambda body, cut=cut: cut(body), since)))
    for row in users.values():
        now = present.rows["users"].get(row.id)
        name = _account(row)
        if now is None:
            plan.append(_Change("users", row, name, "deleted", "deleted",
                                "the account stays deleted", "the account is back",
                                _forget_user(row.id)))
            continue
        if now.body.get("active") is False and row.body.get("active") is not False:
            plan.append(_Change(
                "users", row, name, "disabled", "disabled", "the account stays disabled",
                "the account is enabled again",
                _mutate("users", row.id, lambda body: body.update({"active": False}),
                        "disabled")))
        lost = _lost(row.body, now.body, _ROLE_FIELDS)
        if lost:
            gone = sorted(set(item for names in lost.values() for item in names))
            since = "lost the role%s %s" % ("" if len(gone) == 1 else "s", ", ".join(gone))
            plan.append(_Change("users", row, name, "roles_taken", since,
                                "they stay taken away", "the account holds them again",
                                _mutate("users", row.id, _take(lost), since)))
        if row.body.get("type") == "service" and isinstance(now.body.get("scope"), dict):
            own = row.body.get("scope") if isinstance(row.body.get("scope"), dict) else {}
            cut = _tighter(own, now.body["scope"], listed=False)
            if cut:
                scope = dict(own)
                scope.update(cut)
                plan.append(_Change(
                    "users", row, name, "scope_narrowed", "its data scope was narrowed (%s)"
                    % ", ".join(sorted(cut)), "it stays narrowed",
                    "it is as wide as the backup has it",
                    _mutate("users", row.id,
                            lambda body, scope=scope: body.update({"scope": scope}),
                            "its data scope was narrowed")))
        secret = now.body.get("password_hash")
        if row.body.get("password_hash") and secret != row.body.get("password_hash"):
            plan.append(_Change(
                "users", row, name, "password_changed",
                "the password was %s" % ("changed" if secret else "taken away"),
                "the one of the backup's time stays out of use",
                "the one of the backup's time works again",
                _mutate("users", row.id, _password(secret), "the password was changed",
                        internal=True)))
    factors, held = present.factors(), staged.factors()
    for row in users.values():
        now = factors.get(row.id)
        # One that is not confirmed is not in force: it takes nothing away.
        if row.id not in present.rows["users"] or now is None \
                or now.body.get("confirmed") is not True:
            continue
        before = held.get(row.id)
        if before is not None and before.text == now.text:
            continue
        if before is None or before.body.get("confirmed") is not True:
            since, kept, back = ("two-step sign-in was set up", "it stays set up",
                                 "the account signs in without a second step again")
        else:
            since, kept, back = (
                "two-step sign-in changed (it was set up again, or recovery codes were "
                "used or replaced)", "it stays as it is now",
                "the authenticator and the recovery codes of the backup's time work again")
        plan.append(_Change("users", row, _account(row), "second_step_changed", since,
                            kept, back, _second_step(row.id, now, since)))
    for kind, word, since in (("scim_tokens", "SCIM token", "revoked"),
                              ("sso_connections", "Single sign-on connection", "deleted")):
        for row in staged.rows[kind].values():
            if row.id not in present.rows[kind]:
                plan.append(_Change(
                    kind, row, "%s %s (%s)" % (word, row.body.get("name") or row.id, row.id),
                    since, since, "it stays %s" % since,
                    "it works again", _delete(kind, row.id, since)))
    return plan


def _role_cut(before: Mapping[str, Any], now: Mapping[str, Any]) -> Dict[str, Any]:
    """The fields of a role that were narrowed since the backup, with the values that
    hold both what the backup gave and what the role gives now."""
    from trailgrep.auth.permissions import expand
    cut = _tighter(before, now, listed=True)
    had, has = expand(_strings(before.get("permissions"))), \
        expand(_strings(now.get("permissions")))
    if not had <= has:
        cut["permissions"] = sorted(had & has)
    return cut


def _key_cut(before: Mapping[str, Any], now: Mapping[str, Any]
             ) -> Tuple[List[str], Optional[Callable[[Dict[str, Any]], None]]]:
    """What a key lost since the backup: `(the words for it, what changes its body)`."""
    said, steps = [], []  # type: List[str], List[Callable[[Dict[str, Any]], None]]
    lost = _lost(before, now, ("roles",))
    if lost:
        said.append("lost the role%s %s" % ("" if len(lost["roles"]) == 1 else "s",
                                            ", ".join(lost["roles"])))
        steps.append(_take(lost))
    ends, ended = _when(now.get("expires_at")), _when(before.get("expires_at"))
    if ends is not None and (ended is None or ends < ended):
        said.append("its expiry was moved earlier")
        steps.append(lambda body: body.update({"expires_at": now.get("expires_at")}))
    ranges = _addresses(before.get("allowed_cidrs"), now.get("allowed_cidrs"))
    if ranges is not None:
        said.append("its address ranges were narrowed")
        steps.append(lambda body: body.update({"allowed_cidrs": ranges}))
    if not steps:
        return [], None

    def change(body: Dict[str, Any]) -> None:
        for step in steps:
            step(body)
    return said, change


def _password(secret: Any) -> Callable[[Dict[str, Any]], None]:
    def change(body: Dict[str, Any]) -> None:
        if secret:
            body["password_hash"] = secret
        else:
            body.pop("password_hash", None)
    return change


def _forget_role(name: str) -> Callable[[Any, Any], None]:
    def apply(store: Any, actor: Any) -> None:
        from trailgrep.auth.rbac import AccessControl
        from trailgrep.auth.roleuse import RoleUse
        if store.exists("roles", name):
            # No name stays behind: a role made under it later starts with nobody.
            RoleUse(AccessControl(store)).forget(
                name, actor, "restore: the role %s was deleted since the backup" % name)
            store.delete("roles", name, actor=actor, detail=_why("deleted"))
    return apply


def _forget_user(user_id: str) -> Callable[[Any, Any], None]:
    """Delete an account as `Auth.delete_user` does: with its keys, its authenticator
    and its memberships. Its sessions end with every other."""
    def apply(store: Any, actor: Any) -> None:
        if not store.exists("users", user_id):
            return
        why = _why("the account was deleted")
        for key in store.list_all("api_keys", {"user_id": user_id}):
            store.delete("api_keys", key.id, actor=actor, detail=why)
        with store.transaction() as conn:
            if _has(conn, _FACTORS):
                conn.execute("DELETE FROM %s WHERE ukey = ?" % _FACTORS, (user_id,))
        for group in store.list_all("groups"):
            if user_id in (group.body.get("members") or []):
                store.mutate("groups", group.id, _take({"members": [user_id]}),
                             actor=actor, detail=why)
        store.delete("users", user_id, actor=actor, detail=_why("deleted"))
    return apply


def _second_step(user_id: str, now: _Row, since: str) -> Callable[[Any, Any], None]:
    """Put the authenticator the account has now in the place of the backup's. The row
    is taken as it is: its secret is encrypted under the id of the record, which stays,
    and the store of a restore has no secret key to encrypt it again. The kind keeps no
    audit events of its own, so the change gets one here."""
    def apply(store: Any, actor: Any) -> None:
        from trailgrep.store.schema import create_kind_table
        if not store.exists("users", user_id):
            return
        with store.transaction() as conn:
            create_kind_table(conn, _FACTORS, ())
            conn.execute("DELETE FROM %s WHERE ukey = ? OR id = ?" % _FACTORS,
                         (user_id, now.id))
            conn.execute("INSERT INTO %s (id, ukey, body, version, created_at, updated_at, "
                         "created_by) VALUES (?, ?, ?, ?, ?, ?, ?)" % _FACTORS,
                         now.columns())
        store.record_audit(actor, "mfa.kept", {"kind": "users", "id": user_id}, "success",
                           _why(since))
    return apply


def _differs(staged: _Seen, present: _Seen) -> List[Dict[str, Any]]:
    """What is as of the backup and is not what the store that was there says, of the
    things that are never carried over: `[{"what", "name", "fields"}]`, names only."""
    found = []  # type: List[Dict[str, Any]]

    def fields(before: Any, now: Any, names: Optional[Sequence[str]] = None) -> List[str]:
        before = before if isinstance(before, dict) else {}
        now = now if isinstance(now, dict) else {}
        return sorted(name for name in (names or set(before) | set(now))
                      if before.get(name) != now.get(name))

    changed = fields(staged.settings.get("auth"), present.settings.get("auth"))
    if changed:
        found.append({"what": "sign-in settings", "name": "auth", "fields": changed})
    if fields(staged.settings.get("scim"), present.settings.get("scim"), ("role_map",)):
        found.append({"what": "SCIM role mapping", "name": "scim", "fields": ["role_map"]})
    for row in staged.rows["sso_connections"].values():
        now = present.rows["sso_connections"].get(row.id)
        changed = fields(row.body, now.body, _SSO_GIVES) if now is not None else []
        if changed:
            found.append({"what": "single sign-on connection",
                          "name": str(row.body.get("name") or row.id), "fields": changed})
    return found


# ----------------------------------------------------------------------- the restore


def _actor(by: Optional[str]) -> Dict[str, Any]:
    actor = {"id": "restore", "type": "system", "via": "trailgrep restore"}
    if by:
        actor["name"] = str(by)
    return actor


def _counts(store: Any) -> Dict[str, int]:
    return {kind: store.count(kind) for kind in _KINDS}


def _per_kind(told: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    """How many records of each kind a list of changes is about."""
    return {kind: len({item["id"] for item in told if item["kind"] == kind})
            for kind in _KINDS if any(item["kind"] == kind for item in told)}


def prepare(staged: str, present: Optional[str], *, backup_made_at: Any, backup: Any,
            now: float, by: Optional[str] = None, as_of_backup: bool = False
            ) -> Optional[Dict[str, Any]]:
    """Make the copy of a backup's store ready for its place in the data directory
    (see the top of this file) and return what was done:

        {"mode": "carried_over" | "as_of_backup" | "not_compared",
         "credentials_as_of_backup": the flag, "compared": whether there was a store
         to compare with, "why_not_compared": None or a sentence,
         "changes": [{"kind", "id", "name", "change", "text"}, ...]: what was carried
         over, or with the flag what came back; "carried_over" or "brought_back": how
         many records of each kind that is; "made_since": per kind, the records made
         since the backup, which are not in it; "differs": what is never carried over
         and differs; "counts": per kind, what the restored store holds;
         "sessions_ended"; "unsettled": whether an administrator has to acknowledge;
         "restored_at", "backup_made_at", "backup", "by"}

    `staged` is the copy, `present` the place of the store in the data directory (it is
    only read; None or a path that is not there: nothing to compare with). `by` is who
    runs the restore; the caller says it, this module never asks the system. None,
    with the file untouched, when the copy is not a store.

    Raises `RestoreAccessError`, with the copy of no use and nothing else touched, when
    the copy cannot be opened as a store by this build, or when something that was
    taken away cannot be put into it.
    """
    from trailgrep.store import StoreError, timestamp
    made_at = str(backup_made_at or "")
    try:
        mine = _Seen(staged)
        if not mine.is_store():
            return None
        theirs, why = _look(present)
        if theirs is not None:
            apart = _apart(theirs, mine, made_at)
            if apart is not None:
                theirs, why = None, "The store that was there %s" % apart
        plan = _plan(mine, theirs) if theirs is not None else []
        differs = _differs(mine, theirs) if theirs is not None else []
        mode = AS_OF_BACKUP if as_of_backup else CARRIED if theirs is not None \
            else NOT_COMPARED
        # A store that was there, was itself as of a backup, and that nobody had looked
        # at: what it says of the time before its own restore is not known either.
        before = theirs.kept if theirs is not None else None
        unseen = before is not None and before.get("unsettled") is True
        store = _open(staged, float(now))
    except (StoreError, sqlite3.Error, ValueError, OSError) as err:
        raise RestoreAccessError(
            "The store of the backup cannot be opened by this build of Trailgrep to make "
            "it ready for its place: %s." % err)
    actor = _actor(by)
    try:
        with store.transaction() as conn:
            if mode == CARRIED:
                for change in plan:
                    try:
                        change.apply(store, actor)
                    except StoreError as err:
                        raise RestoreAccessError(
                            "%s: %s since the backup, and that could not be put into the "
                            "store of the backup (%s). Restore with "
                            "--credentials-as-of-backup to take the keys, users and roles "
                            "of the backup as they are, and take away by hand what is "
                            "listed then." % (change.name, change.since, err))
            ended = 0
            for session in store.list_all("sessions"):
                store.delete("sessions", session.id, actor=actor,
                             detail={"reason": "restore: every session of a restored "
                                               "store ends"})
                ended += 1
            for table in (_CHALLENGES, _SSO_LOGINS):
                if _has(conn, table):
                    conn.execute("DELETE FROM %s" % table)
            told = [change.told(mode == CARRIED) for change in plan]
            made = {kind: len([ident for ident in theirs.rows[kind]
                               if ident not in mine.rows[kind]])
                    for kind in _KINDS} if theirs is not None else {}
            found = {
                "mode": mode, "credentials_as_of_backup": bool(as_of_backup),
                "compared": theirs is not None, "why_not_compared": why,
                "carried_over" if mode == CARRIED else "brought_back": _per_kind(told),
                "made_since": {kind: count for kind, count in made.items() if count},
                "differs": differs, "counts": _counts(store), "sessions_ended": ended,
                "unsettled": mode != CARRIED or unseen,
                "restored_at": timestamp(store.now()), "backup_made_at": made_at,
                "backup": str(backup or ""), "by": str(by) if by else None,
            }  # type: Dict[str, Any]
            if unseen and mode == CARRIED:
                found["why_unsettled"] = (
                    "The store that was there was itself restored from a backup made %s "
                    "with its keys, users and roles as of that time, and nobody had "
                    "acknowledged that" % before.get("backup_made_at"))
            notes = _notes()
            notes.note(store, backup_made_at=made_at, backup=found["backup"], by=found["by"])
            if not found["unsettled"]:
                notes.settle(store, PART)
            kept = dict(found)
            kept["lineage"] = mine.lineage() + [{"restored_at": found["restored_at"],
                                                 "backup_made_at": made_at}]
            kept["acknowledged_at"] = kept["acknowledged_by"] = None
            _keep(conn, kept)
            _record_restore(store, actor, found)
    except StoreError as err:
        raise RestoreAccessError(
            "The store of the backup could not be made ready for its place: %s." % err)
    finally:
        store.close()
    try:
        _one_file(staged)
    except sqlite3.Error as err:
        raise RestoreAccessError(
            "The store of the backup could not be made one file again after it was made "
            "ready: %s." % err)
    found["changes"] = told
    return found


def _record_restore(store: Any, actor: Any, found: Mapping[str, Any]) -> str:
    """The audit event of the restore: once, in the transaction that made the copy
    ready, so that it is there if and only if the restore was. The detail is the
    summary; none of its field names is one the audit log redacts."""
    return store.record_audit(actor, ACTION, None, "success", dict(found))


# ------------------------------------------------------------- after the restore


def summary(store: Any) -> Optional[Dict[str, Any]]:
    """What the last restore of this store did with access: what `prepare` returned
    without `changes`, with `lineage` (every restore the store went through,
    `restored_at` and `backup_made_at` each) and `acknowledged_at`, `acknowledged_by`.
    None on a store that was not restored, or was restored by a release from before
    this."""
    with store.transaction() as conn:
        return _kept(conn)


def _some(counts: Mapping[str, Any]) -> str:
    """`3 API keys, 5 users and 2 roles`: the kinds that have any."""
    parts = ["%d %s" % (int(counts.get(kind) or 0), one if counts.get(kind) == 1 else many)
             for kind, one, many in _WORDS if counts.get(kind)]
    if not parts:
        return "no keys, users or roles"
    return parts[0] if len(parts) == 1 else "%s and %s" % (", ".join(parts[:-1]), parts[-1])


def waiting(store: Any) -> Optional[Dict[str, Any]]:
    """What an administrator has to look at since the last restore, or None: the
    summary with `reason`, the sentence for `GET /v1/status` and Home. It waits while
    the part `credentials` of the shared note is open, and for no other reason, so
    that health, the status and Home say the same."""
    if not _notes().waits(store, PART):
        return None
    found = summary(store) or {}
    held = _some(found.get("counts") or {})
    if found.get("mode") == CARRIED:
        about = "%s. So what it held (%s) was not all compared with what was taken " \
                "away since" % (found.get("why_unsettled")
                                or "The store before it had not been looked at", held)
    elif found.get("mode") == AS_OF_BACKUP:
        about = "It was asked for the keys, users and roles of the backup as they were " \
                "(--credentials-as-of-backup): it holds %s as of that time, and what " \
                "was revoked, removed or narrowed since then is in force again" % held
    else:
        about = "%s, so nothing was compared: it holds %s as of that time, and a key " \
                "that was revoked or a user that was removed since then is valid again" % (
                    found.get("why_not_compared")
                    or "Nothing says what was taken away since the backup", held)
    found["reason"] = (
        "This workspace was restored from a backup made %s. %s. Look through the API "
        "keys, users and roles, then acknowledge it: `trailgrep admin "
        "acknowledge-restore`, or POST /v1/admin/restore/acknowledge."
        % (found.get("backup_made_at") or "at an unknown time", about))
    return found


def attention_item(store: Any) -> Optional[Dict[str, Any]]:
    """The item Home lists under "needs attention" while `waiting`, in the shape of
    `HealthService.attention`."""
    found = waiting(store)
    if found is None:
        return None
    return {"kind": "restore_access", "severity": "warning",
            "title": "Keys, users and roles are as of a backup",
            "detail": found["reason"], "count": 1, "since": found.get("restored_at"),
            "link": {"path": "/settings/api-keys", "query": {}},
            "action": "Review API keys"}


def acknowledge(store: Any, actor: Any = None) -> Dict[str, Any]:
    """An administrator says that the keys, users and roles a restore gave back were
    looked at: the part `credentials` of the shared note is settled, the summary says
    when and by whom, and the audit log gets `workspace.restore_acknowledged`. One
    transaction; of two who acknowledge at once one does, and the other is told that
    nothing waited. Returns `{"acknowledged": whether this call did it, "restore": the
    summary or None}`."""
    from trailgrep.store import timestamp
    from trailgrep.store.records import actor_dict
    with store.transaction() as conn:
        found = waiting(store)
        if found is None:
            return {"acknowledged": False, "restore": summary(store)}
        who = actor_dict(actor)
        kept = summary(store) or {}
        kept["unsettled"] = False
        kept["acknowledged_at"] = timestamp(store.now())
        kept["acknowledged_by"] = who.get("name") or who.get("id")
        _keep(conn, kept)
        _notes().settle(store, PART)
        store.record_audit(actor, ACKNOWLEDGED, None, "success", {
            name: kept.get(name) for name in (
                "mode", "restored_at", "backup_made_at", "backup", "by", "counts")})
        return {"acknowledged": True, "restore": kept}


# ------------------------------------------------------------ what the command says


def lines(found: Optional[Mapping[str, Any]]) -> List[str]:
    """What `trailgrep restore` prints about access, from what `prepare` returned: in
    plain words what was carried over or came back, one line each, and what is as of
    the backup. Nothing for a restore of a database that is no store."""
    if not found:
        return []
    out = []  # type: List[str]
    told = [str(item.get("text")) for item in found.get("changes") or []]
    held = _some(found.get("counts") or {})
    made_at = found.get("backup_made_at") or "an unknown time"
    if found.get("mode") == CARRIED:
        if told:
            out.append("What took access away since the backup stays taken away (%d):"
                       % len(told))
            out.extend("  " + text for text in told)
            out.append("To get these back, restore again with "
                       "--credentials-as-of-backup.")
        else:
            out.append("Nothing took access away since the backup: no API key, user, "
                       "role or group of it was revoked, removed or narrowed in the "
                       "store that was there.")
        if found.get("why_unsettled"):
            out.append("%s. Look through the API keys, users and roles, then acknowledge "
                       "it: trailgrep admin acknowledge-restore. Until then the status "
                       "of the server is degraded." % found["why_unsettled"])
    elif found.get("mode") == AS_OF_BACKUP:
        out.append("Keys, users and roles are exactly as the backup has them, as of %s "
                   "(--credentials-as-of-backup): %s." % (made_at, held))
        if told:
            out.append("What was taken away since the backup is back (%d):" % len(told))
            out.extend("  " + text for text in told)
        elif found.get("compared"):
            out.append("Nothing was taken away since the backup, so nothing came back.")
        else:
            out.append("%s, so what came back cannot be listed."
                       % found.get("why_not_compared"))
        out.append("Look through them, then acknowledge it: trailgrep admin "
                   "acknowledge-restore. Until then the status of the server is "
                   "degraded.")
    else:
        out.append("Keys, users and roles are as of the backup's time, %s: %s."
                   % (made_at, held))
        out.append("%s, so nothing says what was taken away since then: an API key "
                   "that was revoked or a user that was removed after the backup is "
                   "valid again." % found.get("why_not_compared"))
        out.append("Look through them (trailgrep keys list, trailgrep users list), then "
                   "acknowledge it: trailgrep admin acknowledge-restore. Until then the "
                   "status of the server is degraded.")
    made = found.get("made_since") or {}
    if made:
        out.append("Made since the backup and not in it, so gone: %s." % _some(made))
    for item in found.get("differs") or []:
        out.append("As of the backup, and not what was there: the %s%s (%s). Look at it."
                   % (item.get("what"),
                      "" if item.get("name") in ("auth", "scim") else " " + str(item.get("name")),
                      ", ".join(item.get("fields") or [])))
    ended = int(found.get("sessions_ended") or 0)
    out.append("Every session of the backup was ended (%d): people sign in again." % ended)
    return out
