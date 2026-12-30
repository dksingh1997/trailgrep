"""`lookup`, `feeds` (in `feeds.py`), `keys`, `users` and `admin`."""

import os
import re
from typing import Any, Dict, List, Optional

from .. import output
from ..context import LIST_CAP, Context
from ..errors import CliError, UsageError
from ..parser import group, leaf
from . import feeds

KEY_TYPES = ("exact", "ci", "cidr")
_FORMATS = {".csv": "csv", ".mmdb": "mmdb", ".jsonl": "jsonl", ".ndjson": "jsonl",
            ".json": "json"}
_SLUG = re.compile(r"[^a-z0-9]+")


def register(commands: Any, common: Any) -> None:
    lookup = group(commands, common, "lookup", "Manage lookup tables")
    put = leaf(lookup, common, "put", lookup_put,
               "Create a lookup table, or replace its content, from a file",
               epilog="The version before is kept, so a wrong upload can be rolled back.")
    put.add_argument("name", help="the table name, as queries write it")
    put.add_argument("file", help="a .csv, .jsonl, .json or .mmdb file")
    put.add_argument("--key-column", metavar="NAME",
                     help="the column rows are looked up by (default: the first)")
    put.add_argument("--key-type", choices=KEY_TYPES,
                     help="how keys match: exact, ci (ignore case) or cidr (networks)")
    put.add_argument("--description", metavar="TEXT", help="what the table is for")
    leaf(lookup, common, "list", lookup_list, "List the lookup tables")
    remove = leaf(lookup, common, "rm", lookup_rm, "Delete a lookup table")
    remove.add_argument("name", help="the name of the lookup table")
    remove.add_argument("--force", action="store_true",
                        help="delete the table even when a rule uses it")
    feeds.register_feeds(commands, common)    # feeds write lookup tables

    keys = group(commands, common, "keys", "Manage API keys")
    create = leaf(keys, common, "create", keys_create,
                  "Create an API key. The key is printed once and cannot be shown again",
                  epilog="On a data directory, without --user, the key belongs to a "
                         "service user named after the key, created when missing.")
    create.add_argument("--name", required=True, metavar="NAME",
                        help="what the key is for")
    create.add_argument("--role", required=True, action="append", metavar="ROLE",
                        help="a role the key carries: admin, detection_engineer, analyst, "
                             "reader, ingest, agent or a custom role; repeat for more")
    create.add_argument("--user", metavar="USER",
                        help="the user the key acts as (a username or a user id)")
    create.add_argument("--expires-in-days", type=float, metavar="N",
                        help="the key stops working after this many days")
    leaf(keys, common, "list", keys_list, "List the API keys. The keys themselves are "
                                          "never shown")
    revoke = leaf(keys, common, "revoke", keys_revoke, "Revoke an API key")
    revoke.add_argument("id", help="the id of the key, as `trailgrep keys list` shows it")

    users = group(commands, common, "users", "Manage users")
    leaf(users, common, "list", users_list, "List the users")
    ucreate = leaf(users, common, "create", users_create, "Create a user",
                   epilog="Without a password the user signs in through single sign-on or "
                          "acts through API keys. The first administrator of a new "
                          "installation: trailgrep users create NAME --admin --email ADDRESS "
                          "--password-stdin --data-dir DIR")
    ucreate.add_argument("username", help="the name the user signs in with")
    ucreate.add_argument("--role", action="append", metavar="ROLE", default=None,
                         help="a role for the user; repeat for more")
    ucreate.add_argument("--admin", action="store_true",
                         help="an administrator: the same as --role admin")
    ucreate.add_argument("--email", metavar="ADDRESS", help="the email address of the user")
    ucreate.add_argument("--name", metavar="TEXT", help="the name to show")
    ucreate.add_argument("--password-stdin", action="store_true",
                         help="read the password from the first line of standard input")
    ucreate.add_argument("--service", action="store_true",
                         help="a service account, not a person")
    setrole = leaf(users, common, "set-role", users_set_role,
                   "Replace the roles of a user")
    setrole.add_argument("user", help="a username or a user id")
    setrole.add_argument("roles", nargs="+", metavar="role",
                         help="the roles the user holds from now on")

    admin = group(commands, common, "admin", "Administer the server itself")
    rotate = leaf(admin, common, "rotate-secrets", rotate_secrets,
                  "Re-encrypt the stored secrets with the current secret key",
                  epilog="To change TRAILGREP_SECRET_KEY: set the new key as "
                         "TRAILGREP_SECRET_KEY and the key before as TRAILGREP_SECRET_KEY_OLD, "
                         "restart the server, run this command, then remove "
                         "TRAILGREP_SECRET_KEY_OLD. Secrets kept as references (env:NAME, "
                         "file:/path) are not stored and are not touched. No key and no "
                         "secret is sent or printed.")
    rotate.add_argument("--status", action="store_true",
                        help="show which key each stored secret is under and change "
                             "nothing")
    leaf(admin, common, "acknowledge-restore", acknowledge_restore,
         "Say that the API keys, users and roles were looked at after a restore",
         epilog="After `trailgrep restore` into a data directory that did not hold the "
                "store of the workspace, keys, users and roles are as of the backup and "
                "nothing says what was revoked or removed since: the API keys, "
                "passwords, single sign-on connections and SCIM tokens of the backup "
                "are held and none of them signs in. Look through them (trailgrep keys "
                "list, trailgrep users list), take away what should not be there "
                "(trailgrep keys revoke), then run this command: it releases them, and "
                "what was taken away stays away. It needs the data directory and no "
                "key. After a restore with --credentials-as-of-backup nothing is held: "
                "what was revoked or removed since is valid again, the status of the "
                "server is degraded, and this command says that it was looked at.")


# -- lookup tables -----------------------------------------------------------------------

LOOKUP_COLUMNS = [
    ("name", "name"), ("rows", "rows"),
    ("size", lambda row: output.human_bytes(row.get("size_bytes"))),
    ("key", "key_column"), ("match", "key_type"), ("format", "format"),
    ("version", "version"), ("updated", lambda row: output.short_time(row.get("updated_at"))),
]


def lookup_put(ctx: Context) -> None:
    args = ctx.args
    path = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(path):
        raise UsageError("No such file: %s." % args.file)
    kind = _FORMATS.get(os.path.splitext(path)[1].lower())
    if kind is None:
        raise UsageError("%s is not a .csv, .jsonl, .json or .mmdb file." % args.file)
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as err:
        raise CliError("%s cannot be read: %s" % (path, err.strerror or err))
    saved = ctx.client().lookups.put(args.name, data=data, format=kind,
                                     key_column=args.key_column, key_type=args.key_type,
                                     description=args.description)
    ctx.emit(saved, "Saved the lookup table %s: %s rows, key column %s (%s), version %s." % (
        saved.get("name", args.name), saved.get("rows"), saved.get("key_column"),
        saved.get("key_type"), saved.get("version")))


def lookup_list(ctx: Context) -> None:
    items = list(ctx.client().lookups.iter(limit=LIST_CAP + 1))
    ctx.emit_list(items, LOOKUP_COLUMNS,
                  "No lookup table yet. Add one with: trailgrep lookup put <name> <file.csv>",
                  cap=LIST_CAP,
                  more="These are the first %d lookup tables; there are more. GET "
                       "/v1/lookup-tables lists them all, page by page." % LIST_CAP)


def lookup_rm(ctx: Context) -> None:
    gone = ctx.client().lookups.delete(ctx.args.name, force=ctx.args.force)
    ctx.emit(gone, "Deleted the lookup table %s." % ctx.args.name)


# -- users -------------------------------------------------------------------------------

USER_COLUMNS = [
    ("id", "id"), ("username", "username"), ("roles", "roles"), ("type", "type"),
    ("status", "status"), ("email", "email"),
    ("last seen", lambda row: output.short_time(row.get("last_seen_at"))),
]


def _find_user(client: Any, wanted: str) -> Optional[Dict[str, Any]]:
    """The user with this id or username, or None."""
    for user in client.users.iter():
        if wanted in (user.get("id"), user.get("username")):
            return user
    return None


def _user(client: Any, wanted: str) -> Dict[str, Any]:
    found = _find_user(client, wanted)
    if found is None:
        raise CliError("No user has the username or id %s. `trailgrep users list` shows the "
                       "users." % wanted)
    return found


def users_list(ctx: Context) -> None:
    items = list(ctx.client().users.iter())
    ctx.emit_list(items, USER_COLUMNS,
                  "No user yet. Create the first administrator with: trailgrep users create "
                  "<username> --admin --password-stdin")


def users_create(ctx: Context) -> None:
    args = ctx.args
    password = None  # type: Optional[str]
    if args.password_stdin:
        password = ctx.read_stdin().split("\n", 1)[0].rstrip("\r")
        if not password:
            raise UsageError("--password-stdin: standard input held no password.")
    roles = list(args.role or [])
    if args.admin and "admin" not in roles:
        roles.insert(0, "admin")
    made = ctx.client().users.create(args.username, password=password, roles=roles,
                                     email=args.email, name=args.name,
                                     type="service" if args.service else None)
    ctx.emit(made, "Created the user %s (%s) with %s." % (
        made.get("username", args.username), made.get("id"),
        "the roles " + ", ".join(made.get("roles") or []) if made.get("roles")
        else "no role; give one with `trailgrep users set-role`"))
    if password is not None and not ctx.remote and not args.service:
        # Someone can sign in now. On a data directory, say how: the server has to run.
        config = ctx.app("`trailgrep users create`").config
        ctx.note("Next: start the server with `trailgrep serve --data-dir %s`, open %s and "
                 "sign in as %s."
                 % (ctx.data_dir, config.get("public_url") or "http://%s"
                    % config.get("listen"), made.get("username", args.username)))


def users_set_role(ctx: Context) -> None:
    client = ctx.client()
    user = _user(client, ctx.args.user)
    roles = []  # type: List[str]
    for role in ctx.args.roles:
        for name in role.split(","):
            if name.strip() and name.strip() not in roles:
                roles.append(name.strip())
    changed = client.users.set_roles(user["id"], roles)
    ctx.emit(changed, "The user %s now holds: %s." % (
        changed.get("username", ctx.args.user), ", ".join(changed.get("roles") or roles)))


# -- API keys ----------------------------------------------------------------------------

KEY_COLUMNS = [
    ("id", "id"), ("name", "name"), ("prefix", "prefix"), ("roles", "roles"),
    ("owner", "owner"), ("created", lambda row: output.short_time(row.get("created_at"))),
    ("last used", lambda row: output.short_time(row.get("last_used_at"))),
    ("expires", lambda row: output.short_time(row.get("expires_at"))),
]


def _service_user(ctx: Context, client: Any, name: str, roles: List[str]) -> Dict[str, Any]:
    """The service user that owns a key made on the data directory: found by its name,
    given the roles it lacks, or created."""
    username = "svc-" + (_SLUG.sub("-", name.lower()).strip("-") or "key")
    found = _find_user(client, username)
    if found is None:
        return client.users.create(username, roles=roles, name=name, type="service")
    if found.get("type") != "service":
        raise CliError("The user %s exists and is a person. Pass --user to say who the key "
                       "acts as." % username)
    held = list(found.get("roles") or [])
    missing = [role for role in roles if role not in held]
    if missing:
        found = client.users.set_roles(found["id"], held + missing)
    return found


def keys_create(ctx: Context) -> None:
    args = ctx.args
    if not args.name.strip():
        raise UsageError("--name: give the key a name that says what it is for.")
    if args.expires_in_days is not None and args.expires_in_days <= 0:
        raise UsageError("--expires-in-days must be more than zero.")
    roles = []  # type: List[str]
    for role in args.role:
        for name in role.split(","):
            if name.strip() and name.strip() not in roles:
                roles.append(name.strip())
    client = ctx.client()
    owner = None  # type: Optional[str]
    if args.user:
        owner = _user(client, args.user)["id"]
    elif not ctx.remote:
        owner = _service_user(ctx, client, args.name.strip(), roles)["id"]
    made = client.keys.create(args.name.strip(), roles=roles, user_id=owner,
                              expires_in_days=args.expires_in_days)
    if ctx.json:
        ctx.write(output.to_json(made))
        return
    ctx.write(output.record([
        ("id", made.get("id")), ("name", made.get("name")), ("roles", made.get("roles")),
        ("owner", made.get("owner")),
        ("expires", output.short_time(made.get("expires_at")) if made.get("expires_at")
         else "never"),
        ("key", made.get("key")),
    ]))
    ctx.note("Store the key now: it is not shown again. Send it as `Authorization: Bearer "
             "<key>`, or set TRAILGREP_API_KEY.")


def keys_list(ctx: Context) -> None:
    items = list(ctx.client().keys.iter())
    ctx.emit_list(items, KEY_COLUMNS,
                  "No API key yet. Create one with: trailgrep keys create --name <name> "
                  "--role reader")


def keys_revoke(ctx: Context) -> None:
    gone = ctx.client().keys.revoke(ctx.args.id)
    ctx.emit(gone, "Revoked the API key %s." % ctx.args.id)


# -- admin -------------------------------------------------------------------------------

SECRET_COLUMNS = [
    ("kind", "kind"), ("name", "name"), ("id", "id"), ("field", "path"),
    ("key id", "key_id"), ("state", "state"),
]


def _secret_status(ctx: Context, found: Dict[str, Any]) -> None:
    waiting = found.get("items") or []
    pairs = [
        ("current key", found.get("key_id") or "TRAILGREP_SECRET_KEY is not set"),
        ("earlier keys", found.get("old_key_ids")),
        ("stored secrets", found.get("values")),
        ("under the current key", found.get("current")),
        ("under an earlier key", found.get("old")),
        ("unreadable", found.get("unreadable")),
        ("kept as references", found.get("references")),
        ("needs rotation", found.get("needs_rotation")),
    ]
    text = output.record(pairs)
    if waiting:
        text += "\n\n" + output.table(waiting, SECRET_COLUMNS)
    ctx.emit(found, text)
    if found.get("truncated"):
        ctx.note("More values wait than are listed.")
    if found.get("unreadable"):
        ctx.note("%s stored secret%s under a key the server was not started with. Put "
                 "that key in TRAILGREP_SECRET_KEY_OLD and restart, or save the secret again."
                 % (found["unreadable"], " is" if found["unreadable"] == 1 else "s are"))


def acknowledge_restore(ctx: Context) -> None:
    done = ctx.client().post("/v1/admin/restore/acknowledge", {})
    found = done.get("restore") or {}
    if done.get("acknowledged"):
        text = ("Acknowledged: the keys, users and roles of the backup made %s, restored "
                "%s, were looked at." % (found.get("backup_made_at") or "at an unknown time",
                                         found.get("restored_at") or "at an unknown time"))
        if isinstance(found.get("released"), dict):
            # They were held: say what signs in from now on.
            from trailgrep.server import restoreaccess
            text += " Released, and no longer held: %s." % restoreaccess.released_text(
                found["released"])
    elif found:
        text = ("Nothing waits: what the restore of %s did with keys, users and roles "
                "needed no acknowledgement, or was acknowledged %s."
                % (found.get("restored_at") or "an unknown time",
                   found.get("acknowledged_at") or "before"))
    else:
        text = "Nothing waits: this workspace was not restored from a backup."
    ctx.emit(done, text)


def rotate_secrets(ctx: Context) -> None:
    client = ctx.client()
    if ctx.args.status:
        _secret_status(ctx, client.secrets.status())
        return
    done = client.secrets.rotate()
    count = done.get("rotated")
    key = " (key id %s)" % done["key_id"] if done.get("key_id") else ""
    if count:
        text = "Re-encrypted %s stored secret%s with the current key%s." % (
            count, "" if count == 1 else "s", key)
    else:
        text = "Every stored secret is already encrypted with the current key%s." % key
    if done.get("old_keys_still_needed"):
        text += (" Some stored secrets are still under an earlier key: keep "
                 "TRAILGREP_SECRET_KEY_OLD and look at `trailgrep admin rotate-secrets --status`.")
    elif count:
        text += (" Once every server process runs with the new key, remove "
                 "TRAILGREP_SECRET_KEY_OLD.")
    ctx.emit(done, text)
