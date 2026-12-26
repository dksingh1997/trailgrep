"""Connections: what makes adding a log source take minutes.

    catalog      every source type: how it connects, what it needs, how many rules ship
    awslink      external ID, CloudFormation link, Terraform and CLI, from one function
    checks       "Check access" and "Test connection", each step in plain words
    discover     what a bucket holds and which source types its keys look like
    preview      how sample files or events will parse, event by event
    drafts       the one body shape test, discover, preview and create accept
    workbench    test, discover, preview and link for a draft; saves nothing
    manager      create, read and list connections
    lifecycle    change, pause, resume, rotate credentials, delete
    resources    storage accounts, index rules and collect rules, for automation
    backfill     estimate, start, run and cancel a backfill
    senders      ready-to-paste settings for curl, Fluent Bit, Vector and webhooks
    receivers    parse what a sender posted (JSON and Splunk HEC)
    push         the receivers: token, store, count
    runner       one connection's due work per tick
    runtime      claims on objects, buffers that report what they wrote, error wording
    metering     bytes ingested, counted when the engine accepts an event
    state        cursors, counters and hourly history between ticks
    delay        how long after data became available it was indexed, live data only
    health       status in words, expected cadence, quiet-source rule
    monitor      the health reply and the system detections
    service      `app.service("connections")`: wires all of it to the app and the tick

The API is in `trailgrep.api.routes.connections` and `trailgrep.api.routes.collect`.
"""

from .clients import Clients
from .errors import ConnectionsError
from .metering import source_bytes
from .service import NAME, TICK_SECONDS, ConnectionsService, create
from .state import RuntimeState

__all__ = ["Clients", "ConnectionsError", "ConnectionsService", "NAME", "RuntimeState",
           "TICK_SECONDS", "create", "source_bytes"]
