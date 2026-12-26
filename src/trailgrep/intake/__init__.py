"""More front doors for logs: syslog listeners, OTLP/HTTP and an Elasticsearch
bulk-compatible endpoint.

Each door ends at the receiver of a push connection, the same place the HTTP push and
the Splunk HEC receivers deliver to (`trailgrep.connections.push`). So a door adds a way
in and nothing else: the connection still decides the source type, the index and the
pipeline, and its token is still the only credential.

    syslog      framing, datagrams and allow lists, as pure functions on bytes
    listener    one listening socket: threads, counters, backpressure
    listeners   the stored listeners and their lifecycle
    protobuf    the protobuf wire format, by hand
    otlp        OTLP logs, protobuf and JSON, to events
    elastic     the bulk endpoint and the calls clients make around it
    endpoints   the catalogue of doors with a snippet per forwarder
    door        what the doors share: the token, the body, storing
    service     `app.service("intake")`

See docs/site/ingestion/forwarders/.
"""
