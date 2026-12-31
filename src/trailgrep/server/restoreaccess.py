"""The access a restored store gives: keys, users, roles, sessions.

    seen = restoreaccess.look(copy, "/var/lib/trailgrep/trailgrep.db",
                              backup_made_at="2026-12-24T10:00:00Z")
    with store.transaction():               # the store opened on the copy
        restored.note(store, ...)
        found = restoreaccess.carry(store, seen, backup="trailgrep-2026-12-24.tar.gz",
                                    by="operator@example.com")
    restoreaccess.summary(store)            # what the last restore did, or None
    restoreaccess.waiting(store)            # None, or what an administrator has to look at
    restoreaccess.held(store, "api_keys", key_id)   # None, or the hold the key is under
    restoreaccess.acknowledge(store, actor)

A backup holds the store as it was when the backup was written, and with it every API
key, user, role and session of that time. What was taken away since is not in it: a key
that was revoked because it leaked, a colleague who left and was deleted, a role that
was narrowed. Put back as it is, the store lets all of them in again.

So `trailgrep restore` (`trailgrep.server.backup.restore`) makes the copy of the store
ready while it is still in the work folder, before anything in the data directory is
touched: `look` reads the copy and the store that is there, `carry` writes. In one
transaction of that copy, the one the note of the restore is written in:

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

**When there is nothing to compare with** (no store in the data directory, which is
the new machine a restore is usually for; one that cannot be read; one that `_apart`
turns down): nothing says which key was revoked and which user was removed since the
backup, and letting them all in would undo every such decision without anybody having
taken it back. So the credentials of the backup are **held**: none of them signs in
until an administrator releases them (`acknowledge`).

- What is held is what somebody presents to get in (`HELD_KINDS`): an API key, also
  one of a service account; an account, for its password, its sign-in through single
  sign-on and any session of it; a single sign-on connection; a SCIM token. A role
  and a group are presented by nobody. They give rights to keys and accounts, which
  are held, and are what the administrator looks at before the release.
- What is not held: the API key of the environment (`TRAILGREP_ADMIN_API_KEY`), which
  is not the backup's to give and is how an administrator gets in to look; whatever
  is made after the restore, by that administrator; and the tokens of push
  receivers. Those let a sender deliver events into one index and let nobody read.
  The comparison above does not cover them either, and a sender that is refused
  loses events, so they are accepted as the backup has them, and the command says
  so.
- How it is told apart: the summary keeps, for each kind, the last row its table had
  handed out when the restore ran (`held_upto`). The rows of a table are numbered in
  the order they are made and no number is used twice, so a record at or below that
  mark came out of the backup and one above it was made since. Nothing is written on
  a record, and no clock is compared.
- The hold is in the store, in the transaction of the note: it is there before the
  store has its place, every process of a server reads the same one, and it is over
  for all of them when one release is committed.
- A restore over a store that was itself under a hold nobody released is held too:
  that store says nothing about the time before its own restore.
- A summary that says nothing of a hold (it was written before holds were kept) and
  whose restore neither compared nor was asked for the backup's state is a hold over
  everything in the store: nothing says where the backup ends.

**When the operator asks for the backup's state** (`as_of_backup`, the flag
`--credentials-as-of-backup`, for someone who restores in order to get a deleted user
back): keys, users and roles are as of the backup and nothing is held; the flag is the
decision. The command says so, counts them and lists what came back.

In both cases the part `credentials` of the shared note stays open: `GET /v1/status`
is `degraded` with the reason `restore.access` and Home lists it, until an
administrator has looked and acknowledged it (`acknowledge`), which is also what
releases a hold.

What is never carried over, and is named when it differs (`differs` of the result):
the sign-in settings (the setting `auth`), the role mapping of SCIM (the setting
`scim`) and what a single sign-on connection gives. They are instructions an
administrator wrote, not something a person holds, and two of them cannot be made
into one. They are as of the backup; the command names the ones to look at.
"""

import hmac
import ipaddress
import json
import os
import sqlite3
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

__all__ = ["RestoreAccessError", "TABLE", "PART", "ACTION", "ACKNOWLEDGED", "MODES",
           "HELD_KINDS", "is_store", "unopenable", "look", "carry", "summary", "waiting",
           "acknowledge", "lines", "attention_item", "hold", "held", "held_text",
           "health_text", "released_text"]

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
#: Of those, the kinds whose records are held after a restore that had nothing to
#: compare with: what somebody presents to get in. Each has a table of its own name.
HELD_KINDS = ("api_keys", "users", "scim_tokens", "sso_connections")
#: The variable of the API key that the environment gives the first administrator.
_ADMIN_KEY = "TRAILGREP_ADMIN_API_KEY"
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
    schema, as a restore does."""
    from trailgrep.store import StoreError
    try:
        if not is_store(path):
            return None
        _open(path, 0.0).close()
    except (StoreError, sqlite3.Error, ValueError) as err:
        return str(err)
    return None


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


class _Looked(object):
    """What `look` found in the copy and in the store that is there."""

    def __init__(self, mine: _Seen, theirs: Optional[_Seen], why: Optional[str],
                 made_at: str, as_of_backup: bool):
        self.mine, self.theirs, self.why, self.made_at = mine, theirs, why, made_at
        self.as_of_backup = bool(as_of_backup)
        self.plan = _plan(mine, theirs) if theirs is not None else []
        self.differs = _differs(mine, theirs) if theirs is not None else []
        self.mode = AS_OF_BACKUP if as_of_backup else CARRIED if theirs is not None \
            else NOT_COMPARED
        # A store that was there, was itself as of a backup, and that nobody had looked
        # at: what it says of the time before its own restore is not known either.
        self.before = theirs.kept if theirs is not None else None
        self.unseen = self.before is not None and self.before.get("unsettled") is True
        # And one whose credentials were held and never released: comparing with it
        # must not be the way they are let in.
        self.held_before = self.unseen and _holds(self.before)


def look(staged: str, present: Optional[str], *, backup_made_at: Any,
         as_of_backup: bool = False) -> _Looked:
    """Read `staged`, the copy of a backup's store, and `present`, the place of the
    store in the data directory (None or a path that is not there: nothing to compare
    with), and decide what `carry` will do. Nothing is written. It is called before
    the copy is opened as a store, which brings it to this build's schema. Raises
    `sqlite3.Error` for a copy that cannot be read."""
    made_at = str(backup_made_at or "")
    mine = _Seen(staged)
    theirs, why = _look(present)
    if theirs is not None:
        apart = _apart(theirs, mine, made_at)
        if apart is not None:
            theirs, why = None, "The store that was there %s" % apart
    return _Looked(mine, theirs, why, made_at, as_of_backup)


def carry(store: Any, seen: _Looked, *, backup: Any, by: Optional[str] = None
          ) -> Dict[str, Any]:
    """Make `store`, the store opened on the copy that `look` read, ready for its place
    in the data directory (see the top of this file) and return what was done:

        {"mode": "carried_over" | "as_of_backup" | "not_compared",
         "credentials_as_of_backup": the flag, "compared": whether there was a store
         to compare with, "why_not_compared": None or a sentence,
         "changes": [{"kind", "id", "name", "change", "text"}, ...]: what was carried
         over, or with the flag what came back; "carried_over" or "brought_back": how
         many records of each kind that is; "made_since": per kind, the records made
         since the backup, which are not in it; "differs": what is never carried over
         and differs; "counts": per kind, what the restored store holds;
         "sessions_ended"; "unsettled": whether an administrator has to acknowledge;
         "held": whether the credentials of the backup are held until then, and with
         it "held_upto": per kind of `HELD_KINDS`, the last row its table had handed
         out; "restored_at", "backup_made_at", "backup", "by"}

    The caller holds a transaction of the store and has written the note of the restore
    in it (`trailgrep.server.restored.note`): all of this is kept or undone with the
    note. `by` is who runs the restore; the caller says it, this module never asks the
    system.

    Raises `RestoreAccessError` when something that was taken away cannot be put into
    the store; the caller's transaction must then be undone.
    """
    from trailgrep.store import StoreError, timestamp
    from . import restored
    mine, theirs, mode, plan = seen.mine, seen.theirs, seen.mode, seen.plan
    actor = _actor(by)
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
            "mode": mode, "credentials_as_of_backup": seen.as_of_backup,
            "compared": theirs is not None, "why_not_compared": seen.why,
            "carried_over" if mode == CARRIED else "brought_back": _per_kind(told),
            "made_since": {kind: count for kind, count in made.items() if count},
            "differs": seen.differs, "counts": _counts(store), "sessions_ended": ended,
            "unsettled": mode != CARRIED or seen.unseen,
            # Nothing to compare with, or only a store whose own hold nobody released:
            # the credentials of the backup wait for an administrator.
            "held": mode == NOT_COMPARED or (mode == CARRIED and seen.held_before),
            "restored_at": timestamp(store.now()), "backup_made_at": seen.made_at,
            "backup": str(backup or ""), "by": str(by) if by else None,
        }  # type: Dict[str, Any]
        if found["held"]:
            # Read last: everything that is in the tables now came out of the backup.
            found["held_upto"] = _marks(conn)
        if seen.unseen and mode == CARRIED:
            found["why_unsettled"] = (
                "The store that was there was itself restored from a backup made %s "
                "into a data directory without a store to compare with, its keys and "
                "users were held, and nobody had released them"
                % (seen.before or {}).get("backup_made_at")) if found["held"] else (
                "The store that was there was itself restored from a backup made %s "
                "with its keys, users and roles as of that time, and nobody had "
                "acknowledged that" % (seen.before or {}).get("backup_made_at"))
        if not found["unsettled"]:
            restored.settle(store, PART)
        kept = dict(found)
        kept["lineage"] = mine.lineage() + [{"restored_at": found["restored_at"],
                                             "backup_made_at": seen.made_at}]
        kept["acknowledged_at"] = kept["acknowledged_by"] = None
        _keep(conn, kept)
        _record_restore(store, actor, found)
    found["changes"] = told
    return found


def _record_restore(store: Any, actor: Any, found: Mapping[str, Any]) -> str:
    """The audit event of the restore: once, in the transaction that made the copy
    ready, so that it is there if and only if the restore was. The detail is the
    summary; none of its field names is one the audit log redacts."""
    return store.record_audit(actor, ACTION, None, "success", dict(found))


# ------------------------------------------------------------- after the restore


def summary(store: Any) -> Optional[Dict[str, Any]]:
    """What the last restore of this store did with access: what `carry` returned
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


#: What is said wherever a hold is told: what it stops, and what it leaves alone.
_HELD = ("no API key, password, single sign-on connection or SCIM token of the backup "
         "signs in")
_NOT_HELD = ("the administrator key of the environment (%s), what is made after the "
             "restore, and the tokens of push receivers, which take events as before"
             % _ADMIN_KEY)
_RELEASE = ("`trailgrep admin acknowledge-restore` on the server, or POST "
            "/v1/admin/restore/acknowledge with the administrator key of the "
            "environment (%s)" % _ADMIN_KEY)


def _holds(kept: Optional[Mapping[str, Any]]) -> bool:
    """Whether a summary whose restore nobody has acknowledged says that the
    credentials of its backup are held. One that says nothing of it was written before
    holds were kept (or is missing): then they are held unless that restore compared
    them or was asked for the backup's state, the two cases in which they were let in
    on somebody's word."""
    if kept is None:
        return True
    if isinstance(kept.get("held"), bool):
        return bool(kept["held"])
    return kept.get("mode") not in (CARRIED, AS_OF_BACKUP)


def _marks(conn: Any) -> Dict[str, int]:
    """Per kind of `HELD_KINDS`, the last row its table has handed out: 0 for a table
    that never had a row. Read in the transaction of the caller."""
    handed = dict(conn.execute("SELECT name, seq FROM sqlite_sequence")) \
        if _has(conn, "sqlite_sequence") else {}
    return {kind: int(handed.get(kind) or 0) for kind in HELD_KINDS}


def _mark(found: Mapping[str, Any], kind: str) -> Optional[int]:
    """The mark a hold keeps for a kind; None when it keeps none, and every record of
    the kind is under it."""
    marks = found.get("held_upto")
    mark = marks.get(kind) if isinstance(marks, dict) else None
    return mark if isinstance(mark, int) and not isinstance(mark, bool) else None


def _environment_key(store: Any) -> Optional[str]:
    """The hash of the API key the environment of this store gives the first
    administrator, or None when it gives none."""
    from trailgrep.auth.apikeys import is_key_shaped, key_hash
    key = str((getattr(store, "env", None) or {}).get(_ADMIN_KEY) or "").strip()
    return key_hash(key) if key and is_key_shaped(key) else None


def hold(store: Any) -> Optional[Dict[str, Any]]:
    """The hold the credentials of the backup are under, or None: the summary of the
    last restore, while that restore left them held and no administrator has released
    them. Two reads of the store, of which the second is made only while the part
    `credentials` of the shared note is open; no write, and no wait for a writer, so
    that every request can ask."""
    from . import restored
    if not restored.waits(store, PART):
        return None
    with store._reading() as conn:  # noqa: SLF001 - a read that must not take the write lock
        kept = _kept(conn)
    return dict(kept or {}, held=True) if _holds(kept) else None


def held(store: Any, kind: str, ident: Any, exempt: Optional[str] = None
         ) -> Optional[Dict[str, Any]]:
    """None, or the hold (`hold`) that the record `ident` of `kind`, one of
    `HELD_KINDS`, is under: it came out of the backup, and nobody has released the
    credentials of that backup. A record that was made after the restore is under
    none, and neither is one that is not there.

    `exempt` is the hash of the API key the environment gives the first administrator,
    as the caller's environment has it, or an empty text when it gives none; left out,
    the environment of the store is asked. The key with that hash is never held: it is
    the environment's to give, whether or not the backup has a record of it."""
    if kind not in HELD_KINDS:
        raise ValueError("%r is not a kind a restore holds; the kinds are %s"
                         % (kind, ", ".join(HELD_KINDS)))
    found = hold(store)
    if found is None or not isinstance(ident, str):
        return None
    with store._reading() as conn:  # noqa: SLF001 - as in `hold`
        row = conn.execute("SELECT seq, ukey FROM %s WHERE id = ?" % kind,
                           (ident,)).fetchone() if _has(conn, kind) else None
    if row is None:
        return None
    if kind == "api_keys":
        free = _environment_key(store) if exempt is None else exempt
        if free and hmac.compare_digest(str(row[1] or ""), free):
            return None
    mark = _mark(found, kind)
    if mark is not None and int(row[0]) > mark:
        return None
    return found


def held_text(found: Mapping[str, Any], what: str) -> str:
    """What the holder of a held credential is told: `what` names the credential (`API
    key`, `account`). It names no other credential and nothing of the workspace but
    the time of the backup."""
    return ("This %s is held. The workspace was restored from a backup made %s, and "
            "nothing says what was revoked or removed after that backup, so %s until "
            "an administrator has released them: %s."
            % (what, found.get("backup_made_at") or "at an unknown time", _HELD, _RELEASE))


def health_text(store: Any) -> str:
    """What health adds to the part `credentials` of the note while the credentials of
    the backup are held: a sentence with a space before it, or nothing. A store that
    cannot say (a stand-in without the tables) holds nothing that this could tell."""
    try:
        found = hold(store)
    except (AttributeError, sqlite3.Error):
        return ""
    if found is None:
        return ""
    return (" The keys and users of the backup are held: %s until an administrator has "
            "looked through them and released them: %s." % (_HELD, _RELEASE))


def released_text(counts: Mapping[str, Any]) -> str:
    """`2 API keys and 2 users`: what a release let in, as `acknowledge` counted it
    (`released` of the summary)."""
    return _some(counts) if [kind for kind in HELD_KINDS if counts.get(kind)] \
        else "nothing (no key and no user of the backup is left)"


def _under(conn: Any, found: Mapping[str, Any], exempt: Optional[str]) -> Dict[str, int]:
    """How many records of each kind of `HELD_KINDS` a hold is over now: what a release
    lets in. What was removed while it stood is not among them."""
    out = {}  # type: Dict[str, int]
    for kind in HELD_KINDS:
        if not _has(conn, kind):
            continue
        mark = _mark(found, kind)
        where, values = ("", ()) if mark is None else (" WHERE seq <= ?", (mark,))
        count = int(conn.execute("SELECT COUNT(*) FROM %s%s" % (kind, where),
                                 values).fetchone()[0])
        if kind == "api_keys" and exempt and count:
            row = conn.execute("SELECT seq FROM api_keys WHERE ukey = ?",
                               (exempt,)).fetchone()
            if row is not None and (mark is None or int(row[0]) <= mark):
                count -= 1              # the key of the environment was never held
        if count:
            out[kind] = count
    return out


def waiting(store: Any) -> Optional[Dict[str, Any]]:
    """What an administrator has to look at since the last restore, or None: the
    summary with `reason`, the sentence for `GET /v1/status` and Home, and `held`,
    whether the credentials of the backup are held until then. It waits while the part
    `credentials` of the shared note is open, and for no other reason, so that health,
    the status and Home say the same."""
    from . import restored
    if not restored.waits(store, PART):
        return None
    kept = summary(store)
    found = kept or {}
    counted = _some(found.get("counts") or {})
    found["held"] = _holds(kept)
    if found["held"]:
        why = found.get("why_unsettled") if found.get("mode") == CARRIED else None
        found["reason"] = (
            "This workspace was restored from a backup made %s. %s, so nothing says "
            "what was revoked or removed since then, and the keys and users of the "
            "backup (%s) are held: %s. Not held: %s. Look through the API keys, users "
            "and roles, take away what should stay away, then release them: %s."
            % (found.get("backup_made_at") or "at an unknown time",
               why or found.get("why_not_compared")
               or "Nothing says what the restore compared them with", counted, _HELD,
               _NOT_HELD, _RELEASE))
        return found
    if found.get("mode") == CARRIED:
        about = "%s. So what it held (%s) was not all compared with what was taken " \
                "away since" % (found.get("why_unsettled")
                                or "The store before it had not been looked at", counted)
    else:
        about = "It was asked for the keys, users and roles of the backup as they were " \
                "(--credentials-as-of-backup): it holds %s as of that time, and what " \
                "was revoked, removed or narrowed since then is in force again" % counted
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
            "title": "The keys and users of a backup are held until you release them"
                     if found["held"] else "Keys, users and roles are as of a backup",
            "detail": found["reason"], "count": 1, "since": found.get("restored_at"),
            "link": {"path": "/settings/api-keys", "query": {}},
            "action": "Review API keys"}


def acknowledge(store: Any, actor: Any = None) -> Dict[str, Any]:
    """An administrator says that the keys, users and roles a restore gave back were
    looked at: the part `credentials` of the shared note is settled, the summary says
    when and by whom, and the audit log gets `workspace.restore_acknowledged`. Where
    the credentials of the backup were held, this is their release: from the moment it
    is committed they sign in, in every process on the store. The summary and the audit
    event then say how many records of each kind were let in (`released`); what was
    removed while the hold stood is not among them and stays removed. One transaction;
    of two who acknowledge at once one does, and the other is told that nothing
    waited. Returns `{"acknowledged": whether this call did it, "restore": the summary
    or None}`."""
    from trailgrep.store import timestamp
    from trailgrep.store.records import actor_dict
    from . import restored
    with store.transaction() as conn:
        found = waiting(store)
        if found is None:
            return {"acknowledged": False, "restore": summary(store)}
        who = actor_dict(actor)
        kept = summary(store) or {}
        kept["unsettled"] = False
        kept["acknowledged_at"] = timestamp(store.now())
        kept["acknowledged_by"] = who.get("name") or who.get("id")
        detail = {name: kept.get(name) for name in (
            "mode", "restored_at", "backup_made_at", "backup", "by", "counts")}
        if found["held"]:
            kept["released"] = detail["released"] = _under(
                conn, kept, _environment_key(store))
        kept["held"] = False
        _keep(conn, kept)
        restored.settle(store, PART)
        store.record_audit(actor, ACKNOWLEDGED, None, "success", detail)
        return {"acknowledged": True, "restore": kept}


# ------------------------------------------------------------ what the command says


def lines(found: Optional[Mapping[str, Any]]) -> List[str]:
    """What `trailgrep restore` prints about access, from what `carry` returned: in
    plain words what was carried over or came back, one line each, and what is as of
    the backup. Nothing for a restore of a database that is no store."""
    if not found:
        return []
    out = []  # type: List[str]
    told = [str(item.get("text")) for item in found.get("changes") or []]
    counted = _some(found.get("counts") or {})
    made_at = found.get("backup_made_at") or "an unknown time"
    # What a hold leaves alone, how it is looked through and how it ends: said the
    # same for either way into one.
    release = [
        "Not held: %s. A receiver token that was replaced or removed after the backup "
        "is accepted again: look through the connections." % _NOT_HELD,
        "Look through them on this machine (trailgrep keys list, trailgrep users list) "
        "or with the administrator key of the environment, take away what should stay "
        "away (trailgrep keys revoke, DELETE /v1/users/{id}), then release them: "
        "trailgrep admin acknowledge-restore. Until then the status of the server is "
        "degraded."]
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
        if found.get("why_unsettled") and found.get("held"):
            out.append("%s. So the keys and users of this backup (%s) are held too: %s "
                       "until an administrator releases them."
                       % (found["why_unsettled"], counted, _HELD))
            out.extend(release)
        elif found.get("why_unsettled"):
            out.append("%s. Look through the API keys, users and roles, then acknowledge "
                       "it: trailgrep admin acknowledge-restore. Until then the status "
                       "of the server is degraded." % found["why_unsettled"])
    elif found.get("mode") == AS_OF_BACKUP:
        out.append("Keys, users and roles are exactly as the backup has them, as of %s "
                   "(--credentials-as-of-backup): %s." % (made_at, counted))
        if told:
            out.append("What was taken away since the backup is back (%d):" % len(told))
            out.extend("  " + text for text in told)
        elif found.get("compared"):
            out.append("Nothing was taken away since the backup, so nothing came back.")
        else:
            out.append("%s, so what came back cannot be listed: an API key that was "
                       "revoked or a user that was removed after the backup is valid "
                       "again, as you asked." % found.get("why_not_compared"))
        out.append("Look through them, then acknowledge it: trailgrep admin "
                   "acknowledge-restore. Until then the status of the server is "
                   "degraded.")
    else:
        out.append("Keys, users and roles are as of the backup's time, %s: %s."
                   % (made_at, counted))
        out.append("%s, so nothing says what was revoked or removed since then. The "
                   "keys and users of the backup are held: %s until an administrator "
                   "releases them." % (found.get("why_not_compared"), _HELD))
        out.extend(release)
        out.append("To take the keys and users of the backup as they are instead, "
                   "restore again with --force --credentials-as-of-backup.")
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
