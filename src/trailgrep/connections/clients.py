"""Everything that leaves the process, behind one object.

The connections feature never opens a connection itself. It asks a `Clients` object for
an object store, a queue, a collector or a stream, and `Clients` builds each one around
an injected transport. Tests pass fake transports, or replace a whole factory by
assigning one of the `*_factory` attributes, so no test touches the network.

An "account" below is the body of a storage account with its secrets revealed:

    {"type": "s3", "bucket": ..., "region": ..., "role_arn": ..., "external_id": ...,
     "queue_url": ..., "endpoint": ..., "access_key_id": ..., "secret_access_key": ...}
    {"type": "local", "path": "/absolute/folder"}
    {"type": "gcs", "bucket": ..., "access_key_id": ..., "secret_access_key": ...}
    {"type": "azure", "account": ..., "container": ..., "account_key" or "sas_token": ...}

Google Cloud Storage and Azure Blob Storage are built in `cloudstorage.py`, around the
same `aws_transport` as S3: it is the transport of every object store.
"""

from __future__ import annotations

import os
import tempfile
import time
from typing import Any, Callable, Dict, List, Mapping, Optional

from trailgrep.collect import get_collector_class
from trailgrep.objstore import LocalStore, ObjectStore, S3Store, open_store

from . import cloudstorage
from .errors import bad


class Clients(object):
    """Builds object stores, queues, collectors and stream readers.

    config: the app's settings (`objstore_url`, `data_dir`).
    aws_transport: used for S3, SQS and Kinesis, and for Google Cloud Storage and Azure
    Blob Storage. sts_transport: used to assume roles.
    collector_transport: used by API collectors. socket_factory: used by Kafka.
    clock, sleep: handed to collectors, so tests control time and never wait.
    """

    def __init__(self, config: Optional[Mapping[str, Any]] = None,
                 aws_transport: Any = None, sts_transport: Any = None,
                 collector_transport: Any = None, socket_factory: Any = None,
                 clock: Optional[Callable[[], float]] = None,
                 sleep: Optional[Callable[[float], None]] = None,
                 environ: Optional[Mapping[str, str]] = None):
        self.config = dict(config or {})
        self.aws_transport = aws_transport
        self.sts_transport = sts_transport if sts_transport is not None else aws_transport
        self.collector_transport = collector_transport
        self.socket_factory = socket_factory
        self.clock = clock or time.time
        self.sleep = sleep or time.sleep
        self.environ = environ
        self._system_store: Optional[ObjectStore] = None
        # Replaceable factories. Each takes what the method of the same name takes.
        self.object_store_factory: Optional[Callable[[Dict[str, Any]], ObjectStore]] = None
        self.queue_factory: Optional[Callable[[Dict[str, Any]], Any]] = None
        self.queue_depth_factory: Optional[Callable[[Dict[str, Any]], Optional[int]]] = None
        self.credentials_factory: Optional[Callable[[Dict[str, Any]], Any]] = None
        self.collector_factory: Optional[Callable[[str, Dict[str, Any]], Any]] = None
        self.stream_factory: Optional[Callable[[Dict[str, Any], Any], Any]] = None
        self.stream_lister: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None
        #: The transport threat-intelligence feeds are fetched with; None is urllib.
        self.feed_transport: Any = None

    # -- where Trailgrep keeps what collectors and receivers wrote -------------------------

    def system_store(self) -> ObjectStore:
        """The object store that holds collect buffers (`collect/<rule id>/...`)."""
        if self._system_store is None:
            url = self.config.get("objstore_url")
            if url:
                self._system_store = open_store(str(url))
            elif self.config.get("data_dir"):
                self._system_store = LocalStore(
                    os.path.join(str(self.config["data_dir"]), "objects"))
            else:
                self._system_store = LocalStore(tempfile.mkdtemp(prefix="trailgrep-objects-"))
        return self._system_store

    # -- AWS ---------------------------------------------------------------------------

    def credentials(self, account: Mapping[str, Any]) -> Any:
        """Credentials for an account: its role assumed with its external id, on top of
        static keys when the account has them, else the default AWS chain."""
        if self.credentials_factory is not None:
            return self.credentials_factory(dict(account))
        from trailgrep.aws.credentials import default_credentials
        return default_credentials(
            access_key=account.get("access_key_id") or None,
            secret_key=account.get("secret_access_key") or None,
            token=account.get("session_token") or None,
            role_arn=account.get("role_arn") or None,
            external_id=account.get("external_id") or None,
            region=account.get("region") or None,
            environ=self.environ, transport=self.sts_transport)

    def object_store(self, account: Mapping[str, Any]) -> ObjectStore:
        """The store an account names. Keys are the bucket's own keys."""
        if self.object_store_factory is not None:
            return self.object_store_factory(dict(account))
        kind = account.get("type")
        if kind == "local":
            path = account.get("path")
            if not isinstance(path, str) or not path.startswith("/"):
                raise bad("A local storage account needs `path`, an absolute folder such "
                          "as /var/log/exports.", field="path")
            return LocalStore(path)
        if kind in cloudstorage.CLOUD_TYPES:
            return cloudstorage.object_store(self, account)
        if kind != "s3":
            raise bad(cloudstorage.TYPE_WORDS, field="type")
        if not account.get("bucket"):
            raise bad("An S3 storage account needs `bucket`, the bucket's name without "
                      "s3:// in front.", field="bucket")
        from trailgrep.aws.s3 import S3Client
        client = S3Client(region=account.get("region") or None,
                          credentials=self.credentials(account),
                          endpoint=account.get("endpoint") or None,
                          transport=self.aws_transport, environ=self.environ,
                          sleep=self.sleep)
        return S3Store(str(account["bucket"]), client=client)

    def queue(self, account: Mapping[str, Any]) -> Any:
        """The SQS queue that carries an account's object-created notifications."""
        if self.queue_factory is not None:
            return self.queue_factory(dict(account))
        from trailgrep.aws.sqs import SqsClient
        return SqsClient(str(account["queue_url"]), credentials=self.credentials(account),
                         transport=self.aws_transport, environ=self.environ,
                         sleep=self.sleep)

    def queue_depth(self, account: Mapping[str, Any]) -> Optional[int]:
        """Messages on an account's notification queue, waiting or being read."""
        if self.queue_depth_factory is not None:
            return self.queue_depth_factory(dict(account))
        from urllib.parse import urlsplit

        from trailgrep.aws.jsonapi import JsonClient
        from trailgrep.aws.sqs import queue_region
        url = str(account["queue_url"])
        options: Dict[str, Any] = {}
        if queue_region(url) is None:  # an emulator or a private endpoint
            parts = urlsplit(url)
            options["endpoint"] = "%s://%s" % (parts.scheme, parts.netloc)
        api = JsonClient("sqs", "AmazonSQS", "1.0", region=queue_region(url),
                         credentials=self.credentials(account),
                         transport=self.aws_transport, environ=self.environ,
                         sleep=self.sleep, max_attempts=1, **options)
        names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
        reply = api.call("GetQueueAttributes", {"QueueUrl": url, "AttributeNames": names})
        found = reply.get("Attributes") or {}
        return sum(int(found.get(name) or 0) for name in names)

    # -- vendor APIs -------------------------------------------------------------------

    def collector(self, source_type: str, config: Dict[str, Any]) -> Any:
        """A collector for a pull source. Raises `ConfigError` for a bad config."""
        if self.collector_factory is not None:
            return self.collector_factory(source_type, config)
        cls = get_collector_class(source_type)
        if cls is None:
            raise bad("Trailgrep has no API collector for %s yet. Send this source by HTTP "
                      "push or deliver it to a bucket instead; GET /v1/sources lists how "
                      "each source connects." % (source_type,), field="source_type")
        return cls(config, transport=self.collector_transport, clock=self.clock,
                   sleep=self.sleep)

    # -- streams -----------------------------------------------------------------------

    def _kafka_security(self, config: Mapping[str, Any]) -> Any:
        from trailgrep.streams.kafka_sasl import KafkaSecurity
        mechanism = config.get("mechanism") or None
        return KafkaSecurity(tls=bool(config.get("tls", bool(mechanism))),
                             cafile=config.get("cafile") or None,
                             mechanism=mechanism, username=config.get("username") or None,
                             password=config.get("password"),
                             region=config.get("region") or None)

    def _kinesis(self, config: Mapping[str, Any]) -> Any:
        from trailgrep.aws.kinesis import KinesisClient
        return KinesisClient(region=config.get("region") or None,
                             credentials=self.credentials(config),
                             transport=self.aws_transport, environ=self.environ,
                             sleep=self.sleep)

    def stream_source(self, config: Dict[str, Any], state: Any) -> Any:
        """A stream source (`poll`, `commit`, `close`) for a stream collect rule."""
        if self.stream_factory is not None:
            return self.stream_factory(config, state)
        kind = config.get("kind")
        if kind == "kinesis":
            from trailgrep.aws.kinesis import KinesisSource
            return KinesisSource(self._kinesis(config), str(config["stream"]), state,
                                 start=stream_start(config, "kinesis"))
        if kind == "kafka":
            from trailgrep.streams.kafka import KafkaSource
            return KafkaSource(config["bootstrap"], _topics(config), state,
                               name=str(config.get("name") or "trailgrep"),
                               start=stream_start(config, "kafka"),
                               security=self._kafka_security(config),
                               socket_factory=self.socket_factory, clock=self.clock)
        raise bad("A stream connection's `kind` must be kinesis or kafka.", field="kind")

    def list_stream(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """What a stream config can see: the shards of a Kinesis stream, or the
        partitions of each Kafka topic. One entry per shard or topic."""
        if self.stream_lister is not None:
            return self.stream_lister(config)
        kind = config.get("kind")
        if kind == "kinesis":
            shards = self._kinesis(config).list_shards(str(config["stream"]))
            return [{"kind": "shard", "name": shard.get("ShardId"),
                     "open": not (shard.get("SequenceNumberRange") or {}).get(
                         "EndingSequenceNumber")} for shard in shards]
        if kind == "kafka":
            from trailgrep.streams.kafka import KafkaSource
            from trailgrep.streams.state import MemoryStreamState
            source = KafkaSource(config["bootstrap"], _topics(config), MemoryStreamState(),
                                 security=self._kafka_security(config),
                                 socket_factory=self.socket_factory)
            try:
                source._refresh_metadata()  # the one metadata request the source makes
                found: Dict[str, List[int]] = {}
                for topic, partition in sorted(source._leaders):
                    found.setdefault(topic, []).append(partition)
            finally:
                source.close()
            return [{"kind": "topic", "name": topic, "partitions": len(found.get(topic, []))}
                    for topic in _topics(config)]
        raise bad("A stream connection's `kind` must be kinesis or kafka.", field="kind")


_STARTS = {"latest": ("LATEST", "latest"), "earliest": ("TRIM_HORIZON", "earliest"),
           "trim_horizon": ("TRIM_HORIZON", "earliest")}


def stream_start(config: Mapping[str, Any], kind: str) -> str:
    """Where a stream with no stored position begins, in the reader's own word.
    `config.start` is `latest` (the default) or `earliest` for both kinds; Kinesis's
    own `LATEST` and `TRIM_HORIZON` are accepted too."""
    wanted = str(config.get("start") or "latest").strip().lower()
    if wanted not in _STARTS:
        raise bad("`config.start` must be latest (only records that arrive from now on) "
                  "or earliest (everything the stream still holds).", field="config.start")
    return _STARTS[wanted][0 if kind == "kinesis" else 1]


def _topics(config: Mapping[str, Any]) -> List[str]:
    topics = config.get("topics")
    if isinstance(topics, str):
        topics = [part.strip() for part in topics.split(",")]
    return [str(topic) for topic in (topics or []) if str(topic).strip()]


__all__ = ["Clients"]
