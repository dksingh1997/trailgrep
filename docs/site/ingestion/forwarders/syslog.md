---
title: Syslog
description: Take syslog over UDP, TCP or TLS from rsyslog, syslog-ng, network devices and appliances with a listener bound to a push connection.
order: 62
---

# Syslog

A syslog listener is a port Trailgrep opens for senders that can only do "remote syslog":
rsyslog, syslog-ng, firewalls, switches, appliances. It takes RFC 3164 and RFC 5424
lines over UDP, TCP or TLS.

A listener does not parse anything itself. It is bound to the receiver of one
[push connection](../http-push.md), and every line it takes goes exactly where a line
posted to that connection's Splunk HEC raw endpoint would go. The connection's source
type parses the line, and the connection's index holds the event. So choose the source
type when you create the connection: `syslog:rfc5424` or `syslog:rfc3164` for plain
syslog, or the source type of the product when a device sends its own format inside
syslog.

## The shortest example

Create a push connection for the lines:

```bash
curl -X POST http://127.0.0.1:8280/v1/connections \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source_type": "syslog:rfc5424", "method": "push", "name": "Network devices"}'
```

The answer has `receiver.id`, here `cr_01ma9n5cg029tnnqh2k267vgx3`. Create a listener
bound to it:

```bash
curl -X POST http://127.0.0.1:8280/v1/intake/listeners \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name": "Network devices", "protocol": "tcp", "port": 5514, "receiver_id": "cr_01ma9n5cg029tnnqh2k267vgx3"}'
```

```json
{
  "id": "lsn_01ma9n5cg09bk6801bcmt90bwf",
  "name": "Network devices",
  "protocol": "tcp",
  "host": "0.0.0.0",
  "port": 5514,
  "receiver_id": "cr_01ma9n5cg029tnnqh2k267vgx3",
  "allow": [],
  "tls": null,
  "enabled": true,
  "max_message_bytes": 262144,
  "status": "listening",
  "status_reason": null,
  "last_error": null,
  "counters": {
    "received": 0, "accepted": 0, "stored": 0,
    "dropped": {"too_large": 0, "not_allowed": 0, "buffer_full": 0, "malformed": 0, "connection_limit": 0, "no_receiver": 0, "not_stored": 0},
    "dropped_total": 0, "last_message_at": null, "connections": 0, "buffered": 0, "kept": 0
  }
}
```

Send a line and read the listener again:

```bash
echo '<134>1 2026-12-24T10:00:00Z web-1 app 4242 - - hello over syslog' \
  | nc -w1 <host> 5514
```

```bash
curl -H "Authorization: Bearer $API_KEY" \
  http://127.0.0.1:8280/v1/intake/listeners/lsn_01ma9n5cg09bk6801bcmt90bwf
```

`counters.received` and `counters.stored` are now 1, and the event is searchable within
the connection's interval, with `hostname`, `appname` and `message` parsed out of the
line.

The requests above were sent to the server code in a test harness, not over a network,
and the test line was fed to the listener as bytes.

## Settings to paste

These are for a TCP listener on port 5514. `GET /v1/intake/endpoints?listener_id=<id>`
returns the same text with your listener's port and protocol.

rsyslog:

```text
# /etc/rsyslog.d/60-trailgrep.conf
action(type="omfwd" target="<host>" port="5514" protocol="tcp"
       TCP_Framing="octet-counted"
       template="RSYSLOG_SyslogProtocol23Format"
       queue.type="LinkedList" queue.size="10000"
       action.resumeRetryCount="-1")
```

syslog-ng:

```text
destination d_trailgrep {
  syslog("<host>" transport("tcp") port(5514));
};
log { source(s_src); destination(d_trailgrep); };
```

`s_src` is the name of the local source in Debian's default configuration; other
systems call it `s_sys` or `s_local`.

Fluent Bit:

```ini
[OUTPUT]
    Name               syslog
    Match              *
    Host               <host>
    Port               5514
    Mode               tcp
    Syslog_Format      rfc5424
    Syslog_Message_Key log
```

Vector:

```toml
[sinks.trailgrep_syslog]
type = "socket"
inputs = ["<your source or transform>"]
mode = "tcp"
address = "<host>:5514"
encoding.codec = "text"
framing.method = "newline_delimited"
```

For a UDP listener set the protocol or mode to `udp` in each of them and leave the
framing lines out. For a TLS listener the sender must also trust the listener's
certificate; the snippets from the API include those lines.

## A listener

`GET` and `POST /v1/intake/listeners`, `GET`, `PUT` and `DELETE
/v1/intake/listeners/{id}`. Reading needs `connections:read`, changing needs
`connections:write`, and every change is written to the audit log.

| Field | Default | Meaning |
|---|---|---|
| `name` | required | 1 to 128 characters, used once |
| `protocol` | required | `udp`, `tcp` or `tls` |
| `host` | `0.0.0.0` | The address to listen on: `0.0.0.0` for every IPv4 address, `::` for IPv6 as well, or one address of the machine |
| `port` | required | 1 to 65535. Below 1024 only when the server is allowed to, see below |
| `receiver_id` | required | The `receiver.id` of a push connection |
| `allow` | everyone | A list of CIDR blocks or single addresses that may send, such as `["10.0.0.0/8"]` |
| `tls` | none | For `tls` only: `{"cert": "/path/fullchain.crt", "key": "/path/private"}`, two PEM files the server can read |
| `enabled` | `true` | `false` closes the port and keeps the listener |

`PUT` replaces the settings. A new port, address, protocol or certificate closes the
old socket and opens a new one; a new name, allow list or receiver takes effect without
that. `DELETE` closes the port. Listeners are stored, so they are back after a restart.
The lines a listener holds when its socket is closed for any of these are not lost:
see "When a listener stops" below.

The allow list is a permission, also for a sender that is already connected. When the
list changes, every open TCP or TLS connection from an address the new list does not
include is closed, and nothing that connection delivers from then on is stored: not a
line that was on its way, and not the lines the listener had read from it and was
still holding. They are counted under `dropped.not_allowed`. Connections from addresses
that are still allowed stay open.

A port that another listener already has, or that another program on the machine
holds, is refused with 409 and `"code": "port_in_use"`. UDP and TCP ports are counted
separately, so one UDP and one TCP listener can share a number; TCP and TLS cannot.

## Status

| `status` | Meaning |
|---|---|
| `listening` | The port is open and the server reads it |
| `failed` | The port could not be opened, the server could not start the thread that reads it, or the listener's connection was deleted. `status_reason` says which and what to change. The port of a failed listener is closed, so a sender is refused and not left waiting. A failed listener is tried again every 30 seconds and never stops the server |
| `disabled` | `enabled` is false |
| `stopped` | The server process that opens the ports has not started this one yet. It does so within a few seconds |

With more than one server process on a data directory, the one that does the background
work opens the ports. The others show its last report.

A server that is short of threads for a moment cannot start the thread a listener or a
new TCP connection needs. A listener it could not start is `failed` and is tried
again. A connection it could not start a thread for is closed and counted under
`dropped.connection_limit`; the listener goes on taking connections, and the sender
connects again. Should the thread of a listener ever end by itself, the server starts
another one within five seconds and says so in `last_error`. The environment variable
`TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS` (30, from 1 to 3600) changes how long a failed
listener waits before it is tried again.

A listener that is `failed` is not only in this answer. The sources check of the
[health answer](../../operations/health.md) is `degraded` for as long as one is, names
it and repeats its `status_reason`, and the [metrics page](../../operations/metrics.md)
has `trailgrep_intake_listener_listening` at 0 for it, with how often a try to start
it failed and how often its thread was started again.

## Framing

Over UDP one datagram is one message.

Over TCP and TLS there are two ways to tell where a message ends (RFC 6587), and a
sender uses one of them for the whole connection:

| Framing | On the wire | Used by |
|---|---|---|
| Newline | One message per line | Most devices, Fluent Bit, Vector, rsyslog by default |
| Octet-counted | The length in bytes, a space, then the message | rsyslog with `TCP_Framing="octet-counted"`, syslog-ng's `syslog()` driver |

The listener decides per connection from the first bytes: a number, a space and the
`<` of a priority mean octet-counted, anything else means one message per line. Prefer
octet-counted where the sender offers it, because a message may then contain a newline.

A sender that changes framing mid-connection, or counts wrongly, is disconnected and
counted under `malformed`; `last_error` says what was seen. It reconnects and starts
cleanly. A TLS handshake sent to a plain TCP listener is named as such in `last_error`.

## What a line becomes

The line is handed over as text, with where it came from beside it:

```json
{
  "message": "<134>1 2026-12-24T10:00:00Z web-1 app 4242 - - hello over syslog",
  "syslog": {
    "peer": "192.0.2.7",
    "received_at": "2026-12-24T10:00:00.412Z",
    "transport": "tcp",
    "listener_id": "lsn_01ma9n5cg09bk6801bcmt90bwf"
  }
}
```

The connection's source type then parses `message`. With `syslog:rfc5424` the event has
`priority`, `facility`, `severity`, `timestamp`, `hostname`, `appname`, `procid`,
`msgid`, `structured_data` and `message`; `syslog.peer` and the other three stay on it.
Bytes that are not UTF-8 are kept as the replacement character and the line is not
dropped.

## Limits, counters and what is dropped

| Counter | Counts |
|---|---|
| `received` | Datagrams and framed messages seen, and connections refused or closed by the allow list |
| `accepted` | Lines taken into the listener's buffer |
| `stored` | Lines written to object storage. From there they are indexed like any pushed event |
| `dropped.too_large` | Messages over the size limit. The default is 64 KB for UDP and 256 KB for TCP and TLS. A line is measured without the CR, NUL and LF at its end, however the network cut it up: a line of exactly the limit that ends in CR LF is kept |
| `dropped.not_allowed` | Datagrams and connections from an address outside `allow`. Also each open connection that was closed because `allow` changed, and the lines read from it that were not in the buffer yet |
| `dropped.buffer_full` | UDP datagrams that arrived while the buffer was full |
| `dropped.malformed` | Empty datagrams, broken framing, failed TLS handshakes |
| `dropped.connection_limit` | TCP connections refused because the listener already held 256, or because the server could not start a thread to read one more |
| `dropped.no_receiver` | Lines for a connection that was deleted |
| `dropped.not_stored` | Lines that storage refused until the listener was stopped, and that could not be kept on disk for its next start either. See "When a listener stops" below |
| `dropped.not_writable` | Lines that can never be written to storage: a line that is a JSON object with half of a surrogate pair in it (`"\ud800"`), for a connection whose source type reads JSON. The line is left out and kept in the connection's [rejected records](../rejected-records.md); the lines before and after it are stored. The counter is listed once this has happened |
| `last_message_at` | When the last message arrived |
| `connections` | Open TCP or TLS connections |
| `buffered` | Lines waiting to be stored |
| `kept` | Lines that were taken in before the listener last stopped, could not be stored then, and are on disk until they are stored. They are not dropped and are in no `dropped` counter. While the listener runs they are also among `buffered` |

The counters start at zero when the server starts.

A listener holds at most 20,000 lines or 16 MB in memory. Lines are written to storage
about once a second, by one thread for all listeners. When the server cannot start
that thread, or the thread has ended, the lines are written every five seconds instead
and the server asks for the thread again: at once for one that ended, and every
`TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS` (5, from 0.1 to 3600) for one it could not
start. The server's log says when that happens, the sources check of the health
answer is `degraded` until the thread is there, and `trailgrep_intake_flusher_running`
on the metrics page is 0. A line is written to storage once,
also when storing it is asked for from two sides at the same moment. When storage is
slow, or the connection is paused, the buffer fills and then:

- a UDP listener drops what arrives and counts it under `buffer_full`, because UDP has
  no way to tell a sender to wait;
- a TCP or TLS listener stops reading from its connections until there is room. The
  sender's own queue fills and it slows down. Nothing is dropped. A connection waits
  for room for the line it holds, whether the buffer is full by its number of lines or
  by its bytes, and it uses no processor time while it waits.

So use TCP or TLS where losing lines matters.

## When a listener stops

A listener stops when the server stops (an upgrade, a restart, Ctrl-C or `SIGTERM`),
and when it is changed, disabled or deleted while the server runs. A stop loses no
line that the listener has taken in:

1. The port and the open connections are closed. A sender over TCP or TLS sees that
   and connects again when the listener is back.
2. The lines in the buffer are written to storage, as at any other moment. When the
   server stops, the listeners stop before the part of the server that stores, so it
   still takes the lines.
3. The lines that cannot be stored at that moment are kept on disk. That is the case
   when the connection is paused, when storage refuses them, or when the part of the
   server that stores is not running. They are written to
   `intake-spool/<listener id>.spool` in the data directory, and the server's log says
   how many.
4. After the next start they are stored first, before the lines that arrive: every
   line once, in the order it was received, with the `received_at`, `peer`,
   `transport` and `listener_id` it had. A line is taken off the disk only after
   storage has taken it.

`counters.kept` says how many lines of a listener are on disk. It is also shown for a
listener that is `stopped` or `disabled`.

What happens to the kept lines when the listener is not what it was:

| Since the stop | The kept lines |
|---|---|
| Nothing changed, or the listener's port, address, protocol, certificate or allow list changed | The listener stores them when it starts. `transport` stays the protocol each line arrived over |
| The listener was given another receiver | They go to the receiver the listener has now |
| The listener was disabled or deleted, or it cannot start because its receiver is gone | They go to the receiver they were taken in for. A listener that is enabled again before that takes them back |
| That receiver is gone as well, because its connection was deleted | They are dropped. The log says how many and for which listener. A listener that is enabled also counts them under `dropped.no_receiver`; one that is disabled or deleted shows no counters |
| The connection is still paused, or storage still refuses | They stay on disk. A second stop adds the lines of that run behind them, in order |

A listener that is changed while the server runs is stopped and started at once, and
takes its lines with it.

### What a stop does not keep

- **A kill is not a stop.** After `SIGKILL`, a kill by the system for lack of memory,
  or a power loss, the lines that were only in the buffer are gone. With storage that
  takes lines that is at most what arrived in about a second. With a paused connection
  or storage that refuses it can be the whole buffer, 20,000 lines or 16 MB for each
  listener. Lines that were already on disk from an earlier stop survive a kill. Give
  the server the time it needs to stop: a supervisor that kills it after a short wait
  turns a stop into a kill.
- **A line that had not ended.** Over TCP and TLS, the start of a line that the sender
  had not finished when the listener stopped is not a line. It is discarded with the
  connection and is in no counter. The whole lines that a connection had delivered
  before it are stored or kept. A sender with a queue of its own sends the unfinished
  line again when it connects again.
- **More than the buffer holds.** The file of a listener holds at most what its buffer
  holds, 20,000 lines or 16 MB. While kept lines wait, they fill the buffer of the
  listener: a UDP listener counts what does not fit under `dropped.buffer_full`, and a
  TCP or TLS listener makes its senders wait. Lines past the bound at a stop, which can
  only be the last lines a TCP or TLS connection had delivered to a full buffer, are
  counted under `dropped.not_stored`, and the log says why.
- **A server without a data directory.** It has no disk to keep lines on. What it
  cannot store at a stop is counted under `dropped.not_stored` and written to the log.
  The same holds when the file cannot be written, for example on a full disk.
- **The same lines twice, in one case.** When the server is killed in the moment after
  storage took kept lines and before their file was written again, the lines of that
  one write, at most 5,000, are stored a second time after the next start. No line is
  lost by it.

### A file of kept lines that cannot be read

The file is written under another name and then renamed, so a kill while it is written
leaves the file that was there before. A file that is damaged all the same, for
example by a failing disk, is not read in part: its checksum or its count of lines
does not hold. The listener starts without it. The file is moved to
`intake-spool/<listener id>.unreadable-1` (then `-2` and so on), the log and the
listener's `last_error` say so, and the sources check of the
[health answer](../../operations/health.md) is at least `degraded` and names the file
until you delete it or move it away. Its lines were not stored.

With more than one server process on a data directory, only the process that opens the
ports reads and writes `intake-spool/`. The folder is not part of a
[backup](../../operations/backup-and-restore.md).

## TLS

A `tls` listener needs a certificate and its private key as PEM files, the same kind
the server's own HTTPS takes. TLS 1.2 and 1.3 are accepted. The listener does not ask
senders for a certificate; use `allow` to limit who may connect. A certificate that
was renewed on disk is picked up when the listener is next started: disable and enable
it, or restart the server.

When the files cannot be read, or the key does not belong to the certificate, the
listener is `failed` and `status_reason` names the file.

## Ports below 1024

The usual syslog port is 514, and on most systems only root may open it. A listener on
a port below 1024 is refused unless `TRAILGREP_INTAKE_ALLOW_LOW_PORTS=true` is set, which
you should do only when the server process is allowed to bind such ports. Otherwise use
5514 and forward 514 to it in the firewall or load balancer.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_INTAKE_ALLOW_LOW_PORTS` | false | Let a listener use a port below 1024 |
| `TRAILGREP_INTAKE_UDP_MAX_BYTES` | 65536 | Largest message a UDP listener accepts |
| `TRAILGREP_INTAKE_TCP_MAX_BYTES` | 262144 | Largest message a TCP or TLS listener accepts |

## What is not there

- No authentication on the wire. Syslog has none; `allow` and TLS are the controls.
- No client certificates, no RELP and no DTLS.
- No parsing rules per listener. To parse another format, bind the listener to a
  connection with that source type.

## What was tested

Framing, sizes, allow lists and the listener's lifecycle are tested with bytes and
with scripted sockets, and the reading threads with a socket pair. What a stop keeps
is tested the same way, with a kill played as a server that is left as it is and
another one started on its data directory; no server process was killed for it. A test that opens
real UDP, TCP and TLS ports on 127.0.0.1 exists and is run separately. None of this
was run against rsyslog, syslog-ng, Fluent Bit, Vector or a real device; the settings
above were written from their documentation and source, and the syslog-ng lines from
memory.
