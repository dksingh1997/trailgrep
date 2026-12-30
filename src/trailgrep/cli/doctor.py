"""`trailgrep doctor`: check what Trailgrep needs to run and say how to fix what is missing.

One line per check: `ok` or `FAIL`, the name, what was found, and for a failure the fix.
Exit status 3 when a check fails.

On a data directory it checks Python, PyYAML, the data directory, the secret key, the
settings, the index prefix (`TRAILGREP_ENGINE_INDEX_PREFIX`), the search engine and object
storage (the configured store and every stored storage account). With `--api-url` it
checks Python and PyYAML here, and asks the server about the rest.

Two things only the opened data directory, or the server, can say, and both fail the
command: stored secrets that the secret key given cannot read (the `secret key` line:
the key is set, and it is not the one the data was saved under), and a service that did
not start or runs without something it needs (a line `services`, printed only then).
"""

import os
import sys
import tempfile
from typing import Any, Dict, List, Optional

from . import output
from .context import (DEFAULT_ENGINE, Context, engine_keeps_a_folder, engine_setting_error,
                      engine_title)
from .errors import ChecksFailed, CliError

__all__ = ["run", "Check", "MIN_PYTHON"]

MIN_PYTHON = (3, 9)
SECRET_FIX = ("Set TRAILGREP_SECRET_KEY to a long random value and keep it: stored "
              "credentials are encrypted with it. One way to make one: python3 -c "
              "'import secrets; print(secrets.token_hex(32))'")
WRONG_KEY_FIX = ("Start Trailgrep with the secret key these secrets were saved under: the "
                 "key that was in use when the data, or the backup it was restored from, "
                 "was written. When the key was changed on purpose, put the earlier key in "
                 "TRAILGREP_SECRET_KEY_OLD and run `trailgrep admin rotate-secrets`. "
                 "`trailgrep admin rotate-secrets --status` lists the secrets and the id of "
                 "the key each is under.")
SERVICES_FIX = ("Remove the cause named here, then restart; the server log has the full "
                "error. A database in the data directory that cannot be opened is put "
                "back from a backup with `trailgrep restore`.")


class Check(object):
    """The outcome of one check."""

    def __init__(self, name: str, ok: bool, detail: str, fix: Optional[str] = None):
        self.name = name
        self.ok = bool(ok)
        self.detail = output.one_line(detail)
        self.fix = None if ok or not fix else output.one_line(fix)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "fix": self.fix}

    def line(self, width: int) -> str:
        text = "%-4s  %s  %s" % ("ok" if self.ok else "FAIL", self.name.ljust(width),
                                 self.detail)
        return text + ("  Fix: %s" % self.fix if self.fix else "")


def _python(ctx: Context) -> Check:
    version = tuple(ctx.deps.python_version or sys.version_info)[:3]
    text = ".".join(str(part) for part in version)
    wanted = ".".join(str(part) for part in MIN_PYTHON)
    return Check("python", version[:2] >= MIN_PYTHON,
                 "%s%s" % (text, "" if version[:2] >= MIN_PYTHON
                           else " is older than %s" % wanted),
                 "Install Python %s or newer and run Trailgrep with it." % wanted)


def _yaml(ctx: Context) -> Check:
    try:
        import yaml
    except ImportError as err:
        return Check("pyyaml", False, "cannot be imported: %s" % err,
                     "Install PyYAML for this Python: python3 -m pip install pyyaml")
    return Check("pyyaml", True, str(getattr(yaml, "__version__", "installed")))


def _data_dir(ctx: Context) -> Check:
    path = ctx.data_dir
    fix = ("Make the folder writable for this user, or choose another with --data-dir or "
           "TRAILGREP_DATA_DIR.")
    if os.path.isdir(path):
        try:
            with tempfile.NamedTemporaryFile(dir=path, prefix=".trailgrep-doctor-"):
                pass
        except OSError as err:
            return Check("data directory", False, "%s cannot be written: %s"
                         % (path, err.strerror or err), fix)
        return Check("data directory", True, "%s is writable" % path)
    if os.path.exists(path):
        return Check("data directory", False, "%s is a file, not a folder" % path, fix)
    parent = os.path.dirname(path)
    while parent and not os.path.exists(parent) and os.path.dirname(parent) != parent:
        parent = os.path.dirname(parent)
    if os.path.isdir(parent) and os.access(parent, os.W_OK | os.X_OK):
        return Check("data directory", True,
                     "%s does not exist yet and can be created" % path)
    return Check("data directory", False,
                 "%s does not exist and %s cannot be written" % (path, parent or "/"), fix)


def _secret_key(ctx: Context) -> Check:
    if (ctx.env.get("TRAILGREP_SECRET_KEY") or "").strip():
        return Check("secret key", True, "TRAILGREP_SECRET_KEY is set")
    return Check("secret key", False, "TRAILGREP_SECRET_KEY is not set", SECRET_FIX)


def _engine(ctx: Context) -> Check:
    try:
        ok, detail = ctx.probe_engine()
    except Exception as err:  # noqa: BLE001 - a check reports, it never stops the others
        ok, detail = False, "%s: %s" % (type(err).__name__, err)
    if ctx.engine_keeps_a_folder:
        fix = ("Check that the folder or bucket the engine keeps its indexes in can be "
               "read and written by this user, or name another with --engine-url or "
               "TRAILGREP_ENGINE_URL.")
    else:
        fix = ("Start the %s node, or point at it with --engine-url or TRAILGREP_ENGINE_URL."
               % engine_title(ctx.engine))
        if ctx.engine == "quickwit":
            fix += " The deploy folder has a compose file that starts one."
    fix += " The engine is chosen with --engine or TRAILGREP_ENGINE."
    return Check("engine", ok, detail, fix)


def _server_engine_fix(provider: str) -> str:
    """What to do when the engine of a running server does not answer."""
    if engine_keeps_a_folder(provider):
        return ("Check on the server that the folder or bucket of TRAILGREP_ENGINE_URL can "
                "be read and written by the user the server runs as.")
    return ("Start the %s node the server points at, or correct TRAILGREP_ENGINE_URL on "
            "the server." % engine_title(provider))


def _index_prefix(ctx: Context) -> Check:
    """The prefix before this deployment's index names in the engine. It is read from
    the environment of the process (`trailgrep.engine`), as the server reads it."""
    problem = engine_setting_error()
    if problem is not None:
        return Check("index prefix", False, problem,
                     "Correct TRAILGREP_ENGINE_INDEX_PREFIX, or unset it to use the default. "
                     "The server and every command must run with the same value.")
    from trailgrep.engine import DEFAULT_INDEX_PREFIX, INDEX_PREFIX, PREFIX_VARIABLE
    if INDEX_PREFIX == DEFAULT_INDEX_PREFIX:
        return Check("index prefix", True, "%s (the default)" % INDEX_PREFIX)
    return Check("index prefix", True,
                 "%s (%s): every index of this deployment is %s<name> in the engine"
                 % (INDEX_PREFIX, PREFIX_VARIABLE, INDEX_PREFIX))


def _settings(ctx: Context) -> Check:
    try:
        ctx.config()
    except CliError as err:
        return Check("settings", False, err.message,
                     "Correct the TRAILGREP_* variable or the option named in the message. "
                     "`trailgrep config show` prints the settings once they are valid.")
    return Check("settings", True, "the TRAILGREP_* settings are valid")


def _object_store(ctx: Context) -> Check:
    url = ctx.config().get("objstore_url")
    if not url:
        return Check("object storage", True,
                     "collected objects are kept in the data directory")
    shown = _without_credentials(str(url))
    try:
        ok, detail = ctx.deps.store_probe(str(url))
    except Exception as err:  # noqa: BLE001
        ok, detail = False, "%s: %s" % (type(err).__name__, err)
    return Check("object storage", ok, "%s %s" % (shown, detail),
                 "Check that the bucket or folder exists and that this machine's "
                 "credentials may list it, then run `trailgrep doctor` again.")


def _without_credentials(url: str) -> str:
    head, sep, rest = url.partition("://")
    if sep and "@" in rest.split("/", 1)[0]:
        rest = "***@" + rest.split("@", 1)[1]
    return (head + sep + rest).split("?", 1)[0]


def _account_check(account: Dict[str, Any], result: Dict[str, Any]) -> Check:
    name = "storage account %s" % (account.get("name") or account.get("id"))
    checks = [item for item in result.get("checks") or [] if isinstance(item, dict)]
    failed = [item for item in checks
              if item.get("ok") is False or item.get("status") in ("fail", "failed", "error")]
    if result.get("ok") is False or failed:
        first = failed[0] if failed else {}
        return Check(name, False,
                     first.get("detail") or result.get("detail") or "the access checks failed",
                     first.get("fix") or result.get("fix")
                     or "Open the storage account in the web app and run its checks.")
    return Check(name, True, "%d access check%s passed" % (
        len(checks), "" if len(checks) == 1 else "s"))


def _accounts(ctx: Context, client: Any) -> List[Check]:
    from trailgrep.sdk import ApiError
    found = []  # type: List[Check]
    try:
        accounts = list(client.storage_accounts.iter(limit=500))
    except ApiError as err:
        return [Check("storage accounts", False, err.message,
                      "Use an API key whose role may read connections.")]
    for account in accounts:
        try:
            found.append(_account_check(account, client.storage_accounts.test(account["id"])))
        except ApiError as err:
            found.append(Check("storage account %s" % (account.get("name")
                                                       or account.get("id")),
                               False, err.message,
                               "Open the storage account in the web app and run its "
                               "checks."))
    if not accounts:
        found.append(Check("storage accounts", True, "none is stored yet"))
    return found


def _stored_secrets(store: Dict[str, Any], where: str = "") -> Optional[Check]:
    """The `secret key` check when stored secrets cannot be read with the key that is
    set (`store.secrets_unreadable` of the status); None when they can, or when the
    status does not say."""
    unreadable = store.get("secrets_unreadable")
    if isinstance(unreadable, bool) or not isinstance(unreadable, int) or unreadable < 1:
        return None
    return Check("secret key", False,
                 "TRAILGREP_SECRET_KEY is set%s, and %d stored secret%s encrypted with "
                 "another key: %s cannot be read"
                 % (where, unreadable, " is" if unreadable == 1 else "s are",
                    "it" if unreadable == 1 else "they"), WRONG_KEY_FIX)


def _services(status: Dict[str, Any]) -> Optional[Check]:
    """A failed check `services` when a service did not start (`services.failed` of the
    status) or runs without something it needs (`services.impaired`); None otherwise."""
    services = status.get("services") if isinstance(status.get("services"), dict) else {}
    found = []  # type: List[str]
    for key, words in (("failed", "%s did not start (%s)"), ("impaired", "%s is impaired: %s")):
        listed = services.get(key)
        for name in sorted(listed) if isinstance(listed, dict) else []:
            found.append(words % (name, listed[name]))
    if not found:
        return None
    return Check("services", False, "; ".join(found), SERVICES_FIX)


def _state(client: Any, checks: List[Check]) -> List[Check]:
    """`checks` with what the status of the opened data directory adds: a `secret key`
    that cannot read the stored secrets fails in place of the one that passed, and
    `services` is added when one did not start or is impaired."""
    try:
        status = client.status()
    except Exception as err:  # noqa: BLE001 - a check reports, it never stops the others
        why = getattr(err, "message", None) or "%s: %s" % (type(err).__name__, err)
        return checks + [Check("status", False, "the status cannot be read: %s" % why,
                               "Run `trailgrep status --debug` to see why.")]
    status = status if isinstance(status, dict) else {}
    store = status.get("store") if isinstance(status.get("store"), dict) else {}
    wrong_key = _stored_secrets(store)
    if wrong_key is not None:
        checks = [wrong_key if check.name == "secret key" and check.ok else check
                  for check in checks]
    services = _services(status)
    return checks + ([services] if services is not None else [])


def _local(ctx: Context) -> List[Check]:
    settings = _settings(ctx)
    prefix = _index_prefix(ctx)
    checks = [_data_dir(ctx), _secret_key(ctx), settings, prefix]
    if not prefix.ok:
        return checks                   # the engine client does not load without it
    checks.append(_engine(ctx))
    if not settings.ok:
        return checks                   # the rest needs settings that can be read
    checks.append(_object_store(ctx))
    if not os.path.isfile(os.path.join(ctx.data_dir, "trailgrep.db")):
        checks.append(Check("storage accounts", True, "none is stored yet"))
        return checks
    try:
        client = ctx.client()
    except CliError as err:
        checks.append(Check("metadata database", False, err.message,
                            "Run `trailgrep doctor --debug` to see why it cannot be opened."))
        return checks
    return _state(client, checks) + _accounts(ctx, client)


def _remote(ctx: Context) -> List[Check]:
    from trailgrep.sdk import ApiError
    client = ctx.client()
    try:
        status = client.status()
    except ApiError as err:
        return [Check("server", False, "%s: %s" % (ctx.api_url, err.message),
                      "Check --api-url and --api-key, and that the server is running.")]
    engine = status.get("engine") or {}
    store = status.get("store") or {}
    checks = [
        Check("server", True, "%s answers, version %s" % (ctx.api_url, status.get("version"))),
        Check("engine", engine.get("status") == "ok",
              "%s is %s%s" % (engine.get("url"), engine.get("status"),
                              ": %s" % engine["error"] if engine.get("error") else ""),
              _server_engine_fix(engine.get("provider") or DEFAULT_ENGINE)),
        _stored_secrets(store, " on the server") or
        Check("secret key", store.get("secret_key_set") is not False,
              "TRAILGREP_SECRET_KEY is %s on the server"
              % ("set" if store.get("secret_key_set") is not False else "not set"),
              SECRET_FIX),
    ]
    services = _services(status)
    return checks + ([services] if services is not None else []) + _accounts(ctx, client)


def run(ctx: Context) -> None:
    """The `doctor` command."""
    checks = [_python(ctx), _yaml(ctx)]
    checks += _remote(ctx) if ctx.remote else _local(ctx)
    failed = [check for check in checks if not check.ok]
    if ctx.json:
        ctx.write(output.to_json({"ok": not failed,
                                  "checks": [check.to_dict() for check in checks]}))
    else:
        width = max(len(check.name) for check in checks)
        for check in checks:
            ctx.write(check.line(width))
        ctx.write("%d checks: %d passed, %d failed." % (len(checks), len(checks) - len(failed),
                                                       len(failed)))
    if failed:
        raise ChecksFailed("%d check%s failed: %s. The lines above say how to fix %s." % (
            len(failed), "" if len(failed) == 1 else "s",
            ", ".join(check.name for check in failed),
            "it" if len(failed) == 1 else "them"))
