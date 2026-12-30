"""A stream connection as the server runs it: the connections service and its worker,
the real `KafkaSource`, and the fake brokers of this folder.

The fixtures are those of tests/connections (`app`, `api`, `svc`, `clock`, `engine`):
nothing opens a network connection, the engine is a `FlakyEngine` that can be taken
down, object storage is a folder under `tmp_path` and the clock is a number the test
moves. A test module takes them with `from streams_flows import *`.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "connections"))

from connections_conftest import (  # noqa: E402,F401 - the fixtures, for pytest
    api, app, clock, engine, router, svc, transport)
from fakes_kafka import FakeCluster  # noqa: E402

from trailgrep.connections import Clients, ConnectionsService  # noqa: E402

BOOTSTRAP = "b-1.kafka.example.com:9092"
TOPIC = "audit"

__all__ = ["BOOTSTRAP", "TOPIC", "api", "app", "clock", "connect", "engine", "health_of",
           "indexed", "kafka", "offset_of", "produce", "restarted", "router", "run", "svc",
           "transport"]


def kafka(svc, partitions=1, **options):
    """A fake cluster with the topic, reachable by the service's stream readers."""
    cluster = FakeCluster()
    cluster.create_topic(TOPIC, partitions=partitions, **options)
    svc.clients.socket_factory = cluster.socket_factory
    return cluster


def connect(api, start="earliest", **config):
    """Create the stream connection of the topic. Returns what the API answered."""
    created = api("POST", "/v1/connections", {
        "source_type": "custom:json", "method": "stream", "name": "Audit topic",
        "config": dict({"kind": "kafka", "bootstrap": BOOTSTRAP, "topics": TOPIC,
                        "start": start}, **config)})
    assert created.status == 201, created.json_body()
    return created.json_body()


def produce(cluster, numbers, partition=0, pad="", **options):
    """Append one record batch: one record `{"n": number}` for each number."""
    return cluster.append(TOPIC, partition, [
        json.dumps({"n": number, "pad": pad} if pad else {"n": number}).encode()
        for number in numbers], **options)


def run(svc, clock, runs=1):
    """Runs of every connection, each late enough for any wait after a failure."""
    for _ in range(runs):
        svc.tick(clock.advance(1000))


def indexed(app, made):
    """The `n` of every event the engine holds, in order, with every repeat."""
    return sorted(event["n"] for event in app.engine.events(made["index"]))


def offset_of(svc, made, partition=0):
    """The saved offset of one partition, as text; None when none is saved."""
    return svc.stream_state.get("%s/kafka/trailgrep/%s/%d" % (made["id"], TOPIC, partition))


def health_of(api, made):
    return api("GET", "/v1/connections/%s/health" % made["id"]).json_body()


def restarted(app, svc, cluster, clock):
    """A normal stop of the server and a start: a new service on the same data."""
    svc.stop()
    again = ConnectionsService(app, clients=Clients(
        app.config, collector_transport=svc.clients.collector_transport, clock=clock,
        sleep=lambda seconds: None))
    again.clients.socket_factory = cluster.socket_factory
    app.services["connections"] = again
    return again
