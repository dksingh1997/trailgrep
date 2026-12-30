---
title: "How to send syslog to a SIEM and verify every hop"
description: "Trace a syslog test message from a device through a relay to a searchable event and diagnose framing, timestamp and delivery failures."
order: 930
---

# How to send syslog to a SIEM and verify every hop

The firewall says it sent three messages. The SIEM shows one event from a host called `relay-2`. Before changing the firewall's log level, open that event. Three headers in one message suggest a framing problem. One intact header naming the firewall suggests the dashboard may be grouping by the relay.

## Agree on the format and the connection

A device's remote logging settings often put several independent choices on the same screen. Record them for each hop, including the connection from any relay to the SIEM.

- **Message format.** An RFC 5424 header includes a version and a timestamp field that can carry the year and UTC offset. A traditional RFC 3164 timestamp usually omits both. Check the relay's time zone and what it rewrites.
- **Transport.** UDP sends separate datagrams with no delivery confirmation. TCP provides an ordered byte stream. For an encrypted hop, configure TLS and verify the receiver's certificate and name at the sender. Agree on the port explicitly.
- **Message boundaries.** For TCP, check whether the sender ends messages with a newline or prefixes each message with its byte length and a space. Standard syslog over TLS uses the length prefix. A newline inside a message can split a record on a line-based receiver.

A relay might receive separate UDP datagrams and forward the messages over a single TCP connection. Inspect a harmless test message on both sides. If the relay rewrites the timestamp or hostname, document which values the SIEM should receive.

## Count the bytes on a known message

Here is a complete RFC 5424 message. It contains exactly 64 bytes in UTF-8, excluding the line break.

```text
<134>1 2026-06-10T09:14:00Z edge-7 vpn 412 CHECK - probe=blue-17
```

With octet counting, the wire data starts with `64 <134>1`. The length excludes the prefix itself. If you replace a word with one containing accented characters, calculate the encoded byte length again. A sender counting characters can work for months before the first non-ASCII message breaks the stream.

For a live test, substitute the current UTC time, use a unique probe value and let the forwarder handle framing. Send probes 17, 18 and 19 on the same connection. That catches a sender that handles the first message correctly and loses the boundary before the next one.

## Follow the probes into Trailgrep

Bind a [syslog listener](../ingestion/forwarders/syslog.md) to a push connection using [`syslog:rfc5424`](../ingestion/sources/syslog-rfc5424.md). Limit the allowed peers to the intended senders. The listener can present a TLS certificate but does not request client certificates. Set the search time range to include the timestamps you sent.

```query
_type=syslog:rfc5424 appname=vpn msgid=CHECK
| sort _time
| table _time, syslog.received_at, syslog.peer, hostname, facility, severity, message
```

Expect three separate messages. For the example above, the header says `edge-7`, facility `local0` and severity `info`. The peer is the address that connected to the listener. Behind a relay, many devices can share it. Treat the hostname as a claim made by the sender.

## Where did a missing probe stop?

Compare listener counters before and after a quiet test. If nothing arrives, check the sender's forwarding filter, destination and transport. A rise in `dropped.malformed` calls for a look at the last error, the TLS handshake and the frame length. An increase in `accepted` without a matching increase in `stored` points to the listener buffer or storage.

Once stored, the record still has to be indexed. If it arrives late, [measure the delay at each hop](log-ingestion-latency.md). Remove the app and message ID filters, look for the probe text and check [timestamp parsing](../ingestion/timestamps.md). A message that stayed as plain text will never match a filter on its missing header fields.

In a test environment, pause the receiver and send another numbered batch. After reconnecting, count copies of each probe at the relay and in search. A missing number points to a delivery gap. Two copies can mean the sender retried a message the receiver had already saved. A successful TCP write alone settles neither question.
