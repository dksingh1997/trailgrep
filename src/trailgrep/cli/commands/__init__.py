"""The commands, one module per area. Each module has `register(commands, common)`."""

from typing import Any

__all__ = ["register_all"]


def register_all(commands: Any, common: Any) -> None:
    """Add every command to the tree, in the order `trailgrep --help` lists them."""
    from . import account, admin, alerts, collect, detect, search, server

    server.register_first(commands, common)   # serve, doctor, demo
    collect.register(commands, common)        # sources, ingest, backfill, collect, connections
    search.register(commands, common)         # index, query, fields, export
    detect.register(commands, common)         # rules, packs
    alerts.register(commands, common)         # alerts, cases, sinks
    admin.register(commands, common)          # lookup, feeds, keys, users
    account.register(commands, common)        # auth, usage
    __import__("trailgrep.cli.commands.backup", fromlist=["register"]).register(commands, common)
    __import__("trailgrep.cli.commands.engine", fromlist=["register"]).register(commands, common)
    __import__("trailgrep.cli.commands.node", fromlist=["register"]).register(commands, common)
    server.register_last(commands, common)    # mcp, bench, status, config, completion, version
