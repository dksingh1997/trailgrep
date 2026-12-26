"""`trailgrep intake`: the front doors for logs, and the syslog listeners.

    trailgrep intake endpoints [--connection ID] [--listener ID] [--tool NAME] [--door NAME]
    trailgrep intake listeners list
    trailgrep intake listeners add <name> --connection ID --port N [--protocol udp|tcp|tls]
                                [--host ADDRESS] [--allow CIDR ...]
                                [--tls-cert FILE --tls-key FILE] [--disabled]
    trailgrep intake listeners enable <id>
    trailgrep intake listeners disable <id>
    trailgrep intake listeners remove <id>

`endpoints` reads `GET /v1/intake/endpoints`: one row per door (JSON push, Splunk HEC,
OTLP, the Elasticsearch-compatible endpoint, syslog). With `--tool` it prints the
settings to paste into that forwarder and nothing else on standard output, so the
output can be written to a file. `--connection` fills the receiver of a push connection
into the URLs. The token is never filled in: the server keeps only its hash.

A syslog listener is a port the server opens for the receiver of one push connection
(`/v1/intake/listeners`). `enable` and `disable` read the listener and write it back
with `enabled` changed, because the route replaces the whole listener.
"""

from typing import Any, Dict, List

from .. import output
from ..context import Context
from ..errors import CliError, UsageError
from ..parser import group, leaf

#: The names `--tool` takes, and the id of the snippet each one means.
TOOLS = {"fluent-bit": "fluent_bit", "vector": "vector", "otel": "otel_collector",
         "filebeat": "filebeat", "logstash": "logstash", "rsyslog": "rsyslog",
         "syslog-ng": "syslog_ng", "curl": "curl"}
#: The names `--door` takes, and the id of the door each one means.
DOORS = {"http": "http", "hec": "splunk_hec", "otlp": "otlp", "elastic": "elastic",
         "syslog": "syslog"}
PROTOCOLS = ("udp", "tcp", "tls")
#: What a listener is made of. A read adds more; a write sends these.
LISTENER_FIELDS = ("name", "protocol", "host", "port", "receiver_id", "allow", "tls",
                   "enabled")


def register_intake(commands: Any, common: Any) -> None:
    intake = group(commands, common, "intake",
                   "The ways to send logs in, and the syslog listeners")
    endpoints = leaf(intake, common, "endpoints", intake_endpoints,
                     "List the front doors, or print the settings to paste into a forwarder",
                     epilog="With --tool only the settings are printed on standard output. "
                            "Replace <token> with the token of the connection: it was "
                            "shown once, when the connection was created.")
    endpoints.add_argument("--connection", metavar="ID",
                           help="fill the receiver of this push connection into the URLs")
    endpoints.add_argument("--listener", metavar="ID",
                           help="fill the port and protocol of this syslog listener into "
                                "the syslog settings")
    endpoints.add_argument("--tool", choices=sorted(TOOLS), metavar="NAME",
                           help="print the settings for this forwarder: %s"
                                % ", ".join(sorted(TOOLS)))
    endpoints.add_argument("--door", choices=sorted(DOORS), metavar="NAME",
                           help="with --tool, only this door: %s (default: every door "
                                "the forwarder can use)" % ", ".join(sorted(DOORS)))

    listeners = group(intake, common, "listeners", "Manage the syslog listeners")
    leaf(listeners, common, "list", listeners_list,
         "List the syslog listeners with their status and counters")
    add = leaf(listeners, common, "add", listeners_add,
               "Open a syslog port for a push connection",
               epilog="Every line the port takes is ingested as that connection, so the "
                      "connection's source type decides how a line is parsed. A port "
                      "below 1024 needs TRAILGREP_INTAKE_ALLOW_LOW_PORTS on the server.")
    add.add_argument("name", help="a name for the listener")
    add.add_argument("--connection", metavar="ID", required=True,
                     help="the push connection whose receiver takes the lines")
    add.add_argument("--port", type=int, required=True, metavar="N",
                     help="the port to listen on, for example 5514")
    add.add_argument("--protocol", choices=PROTOCOLS, default="tcp",
                     help="udp, tcp or tls (default tcp)")
    add.add_argument("--host", metavar="ADDRESS",
                     help="the address of the server to bind (default 0.0.0.0, every "
                          "IPv4 address)")
    add.add_argument("--allow", metavar="CIDR", action="append", default=[],
                     help="accept only senders in this block, for example 10.0.0.0/8; "
                          "repeat for more (default: every sender)")
    add.add_argument("--tls-cert", metavar="FILE",
                     help="with --protocol tls: the PEM file on the server with the "
                          "certificate and its intermediates")
    add.add_argument("--tls-key", metavar="FILE",
                     help="with --protocol tls: the PEM file on the server with the "
                          "private key")
    add.add_argument("--disabled", action="store_true",
                     help="store the listener without opening the port")
    enable = leaf(listeners, common, "enable", listeners_enable,
                  "Open the port of a listener that is disabled")
    enable.add_argument("id", help="the id of the listener")
    disable = leaf(listeners, common, "disable", listeners_disable,
                   "Close the port of a listener and keep its settings")
    disable.add_argument("id", help="the id of the listener")
    remove = leaf(listeners, common, "remove", listeners_remove,
                  "Delete a listener and close its port")
    remove.add_argument("id", help="the id of the listener")


# -- the receiver of a connection --------------------------------------------------------


def _receiver_id(client: Any, connection_id: str) -> str:
    """The id of the receiver of a push connection."""
    found = client.connections.get(connection_id)
    receiver = found.get("receiver")
    ident = receiver.get("id") if isinstance(receiver, dict) else None
    if not ident:
        raise UsageError("The connection %s (%s) has no receiver: it is not a push "
                         "connection. `trailgrep connections list` shows the method of each."
                         % (found.get("name") or connection_id, connection_id))
    return str(ident)


# -- endpoints ---------------------------------------------------------------------------


def _tool_names(door: Dict[str, Any]) -> List[str]:
    by_id = dict((ident, name) for name, ident in TOOLS.items())
    return [by_id[item.get("id")] for item in door.get("snippets") or []
            if isinstance(item, dict) and item.get("id") in by_id]


def _door_name(door: Dict[str, Any]) -> str:
    by_id = dict((ident, name) for name, ident in DOORS.items())
    return by_id.get(door.get("id"), str(door.get("id")))


def _address(door: Dict[str, Any]) -> Any:
    if door.get("url"):
        return door["url"]
    if door.get("address"):
        return "%s://%s" % (door.get("protocol") or "tcp", door["address"])
    return None


def _syslog_note(ctx: Context, doors: List[Dict[str, Any]]) -> None:
    """Without a listener the syslog door shows the usual port, which may not be open."""
    for door in doors:
        if door.get("id") == "syslog" and not door.get("listener_id"):
            ctx.note("syslog: no listener was named, so the address shows the usual port "
                     "%s. `trailgrep intake listeners list` shows the ports that are open; "
                     "--listener ID fills one in."
                     % str(door.get("address") or "5514").rsplit(":", 1)[-1])


def intake_endpoints(ctx: Context) -> None:
    args = ctx.args
    if args.door and not args.tool:
        raise UsageError("--door chooses among the settings of one forwarder. Add --tool, "
                         "or leave --door out to list every door.")
    client = ctx.client()
    receiver = _receiver_id(client, args.connection) if args.connection else None
    found = client.intake.endpoints(receiver_id=receiver, listener_id=args.listener)
    doors = [item for item in found.get("items") or [] if isinstance(item, dict)]
    if not args.tool:
        if ctx.json:
            ctx.write(output.to_json(found))
            return
        ctx.write(output.table(doors, [
            ("door", _door_name), ("what", "title"), ("send to", _address),
            ("tools", lambda door: ", ".join(_tool_names(door)))], limit=None,
            empty="The server lists no way to send logs in."))
        if not receiver:
            ctx.note("<receiver_id> stands for the receiver of a push connection. "
                     "--connection ID fills it in.")
        _syslog_note(ctx, doors)
        return
    wanted = TOOLS[args.tool]
    chosen = []  # type: List[Dict[str, Any]]
    for door in doors:
        if args.door and door.get("id") != DOORS[args.door]:
            continue
        for snippet in door.get("snippets") or []:
            if isinstance(snippet, dict) and snippet.get("id") == wanted:
                chosen.append({"door": _door_name(door), "door_title": door.get("title"),
                               "title": snippet.get("title"),
                               "language": snippet.get("language"),
                               "text": snippet.get("text") or "",
                               "note": snippet.get("note")})
    if not chosen:
        able = [_door_name(door) for door in doors if args.tool in _tool_names(door)]
        if args.door and able:
            raise UsageError("There are no %s settings for the door %s. It can send to: %s."
                             % (args.tool, args.door, ", ".join(able)))
        raise CliError("The server has no settings for %s." % args.tool)
    if ctx.json:
        ctx.write(output.to_json({"items": chosen, "base_url": found.get("base_url"),
                                  "receiver_id": found.get("receiver_id"),
                                  "placeholders": found.get("placeholders")}))
        return
    for number, item in enumerate(chosen):
        if number:
            ctx.write("")
        if len(chosen) > 1:
            # A line every one of these formats takes as a comment.
            ctx.write("# %s: %s" % (item["door"], item["title"]))
        ctx.write(item["text"])
    text = "\n".join(item["text"] for item in chosen)
    if "<token>" in text:
        ctx.note("Replace <token> with the token of the connection. It was shown once, "
                 "when the connection was created.")
    if "<receiver_id>" in text:
        ctx.note("<receiver_id> stands for the receiver of a push connection. "
                 "--connection ID fills it in.")
    if "<host>" in text:
        ctx.note("<host> stands for the address senders reach the server at. The server "
                 "fills it in when its public URL is set (TRAILGREP_PUBLIC_URL).")
    if len(chosen) > 1:
        ctx.note("%s can send through %d doors: %s. --door NAME prints one."
                 % (args.tool, len(chosen), ", ".join(item["door"] for item in chosen)))
    for item in chosen:
        if item.get("note"):
            ctx.note("%s: %s" % (item["door"], item["note"]))
    if any(item["door"] == "syslog" for item in chosen):
        _syslog_note(ctx, doors)


# -- listeners ---------------------------------------------------------------------------


LISTENER_COLUMNS = [
    ("id", "id"), ("name", "name"), ("protocol", "protocol"),
    ("address", lambda row: "%s:%s" % (row.get("host"), row.get("port"))),
    ("receiver", "receiver_id"), ("status", "status"),
    ("received", "counters.received"), ("stored", "counters.stored"),
    ("dropped", "counters.dropped_total"),
    ("last line", lambda row: output.short_time((row.get("counters") or {})
                                                .get("last_message_at"))),
]


def _where(listener: Dict[str, Any]) -> str:
    return "%s %s:%s" % (listener.get("protocol"), listener.get("host"), listener.get("port"))


def _settled(ctx: Context, listener: Dict[str, Any], done: str) -> None:
    """Print what was done to a listener, and fail when its port could not be opened."""
    status = listener.get("status")
    reason = output.one_line(listener.get("status_reason") or listener.get("last_error") or "")
    name = listener.get("name") or listener.get("id")
    ctx.emit(listener, "%s the listener %s (%s) on %s. Status: %s%s"
             % (done, name, listener.get("id"), _where(listener), status or "unknown",
                ". %s" % reason if reason and status != "listening" else "."))
    if status == "failed":
        raise CliError("The listener %s is stored but its port is not open: %s"
                       % (name, reason or "the server gave no reason."))


def listeners_list(ctx: Context) -> None:
    found = ctx.client().intake.listeners()
    items = [item for item in found.get("items") or [] if isinstance(item, dict)]
    ctx.emit_list(items, LISTENER_COLUMNS,
                  "No syslog listener yet. Open one with: trailgrep intake listeners add "
                  "<name> --connection <id> --port 5514", limit=None)
    if ctx.json:
        return
    for item in items:
        if item.get("status") in ("failed", "stopped") and item.get("status_reason"):
            ctx.note("%s is %s: %s" % (item.get("name"), item.get("status"),
                                       item.get("status_reason")))


def listeners_add(ctx: Context) -> None:
    args = ctx.args
    if not 1 <= args.port <= 65535:
        raise UsageError("--port must be from 1 to 65535.")
    tls = None
    if args.protocol == "tls":
        if not (args.tls_cert and args.tls_key):
            raise UsageError("--protocol tls needs --tls-cert and --tls-key: the PEM files "
                             "on the server with the certificate and its private key.")
        tls = {"cert": args.tls_cert, "key": args.tls_key}
    elif args.tls_cert or args.tls_key:
        raise UsageError("--tls-cert and --tls-key go with --protocol tls.")
    client = ctx.client()
    body = {"name": args.name, "protocol": args.protocol, "port": args.port,
            "receiver_id": _receiver_id(client, args.connection),
            "enabled": not args.disabled}  # type: Dict[str, Any]
    if args.host:
        body["host"] = args.host
    if args.allow:
        body["allow"] = list(args.allow)
    if tls:
        body["tls"] = tls
    _settled(ctx, client.intake.create_listener(body), "Added")


def _switch(ctx: Context, enabled: bool) -> None:
    client = ctx.client()
    found = client.intake.get_listener(ctx.args.id)
    if bool(found.get("enabled")) == enabled:
        ctx.emit(found, "The listener %s (%s) is already %s. Status: %s."
                 % (found.get("name"), found.get("id"),
                    "enabled" if enabled else "disabled", found.get("status")))
        return
    body = dict((name, found[name]) for name in LISTENER_FIELDS
                if found.get(name) is not None)
    body["enabled"] = enabled
    _settled(ctx, client.intake.update_listener(ctx.args.id, body),
             "Enabled" if enabled else "Disabled")


def listeners_enable(ctx: Context) -> None:
    _switch(ctx, True)


def listeners_disable(ctx: Context) -> None:
    _switch(ctx, False)


def listeners_remove(ctx: Context) -> None:
    client = ctx.client()
    found = client.intake.get_listener(ctx.args.id)
    client.intake.delete_listener(ctx.args.id)
    ctx.emit(found, "Removed the listener %s (%s) and closed %s. Senders that still point "
                    "at it can no longer deliver."
             % (found.get("name"), found.get("id"), _where(found)))
