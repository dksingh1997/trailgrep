---
title: Logs
description: Choose between text and JSON log lines, know the keys of a JSON line, what is never written to the log, and how to tie a line to a request or a job.
order: 13
---

# Logs

The server writes its log to standard error, one line for each thing it reports: a
request it answered, a job that failed, a delivery that was retried. The setting
`log_format` chooses between plain text, which is the default, and one JSON object per
line for a log pipeline. Every part of the server logs through one function, so the
setting changes every line.

## The shortest example

```bash
export TRAILGREP_LOG_FORMAT=json
```

After a restart, an answered request is one line like this:

```json
{"ts": "2026-12-24T10:00:00.000Z", "level": "info", "msg": "request", "request_id": "req_5c1d9a07e2b44f10", "method": "GET", "path": "/v1/users", "status": 200, "ms": 18, "actor": "key_01makqwh80j67p60a8rje7x82y", "source": "api", "ip": "198.51.100.7", "bytes": 412}
```

The same request in the text format:

```text
2026-12-24T10:00:00Z 198.51.100.7 GET /v1/users 200 412B 18ms user=root@example.com id=req_5c1d9a07e2b44f10
```

Both lines are real output of the server code for a request to `/v1/users?limit=5`
with an API key, made in a test without a socket. The size and the duration were given
by hand, because nothing was sent over a network.

## The keys of a JSON line

Every line has `ts`, `level` and `msg`. The other keys appear when they apply, always
in this order:

| Key | Meaning | Present |
|---|---|---|
| `ts` | When the line was written, in UTC with milliseconds | Always |
| `level` | `error`, `warning` or `info` | Always |
| `msg` | The message. The same text as in the text format, except on the line for an answered request, where it is the word `request` | Always |
| `request_id` | The id of the request, as in the `X-Request-Id` header and the audit log, or the id of one run of a scheduled job (`job_...`) | Inside a request or a job |
| `method` | The HTTP method | Inside a request |
| `path` | The path without the query string | Inside a request |
| `status` | The HTTP status of the answer | On the line for an answered request |
| `ms` | How long it took, in whole milliseconds | On the line for an answered request, and on a query line |
| `actor` | The id of the caller: `usr_...` for a user, `key_...` for an API key. Never a name or an email address | When the caller is known |
| `source` | Where the request came from: `app`, `api`, `cli`, `mcp` or `system` | Inside a request or a job |
| `ip` | The caller's address | On the line for an answered request |
| `bytes` | The size of the answer | On the line for an answered request |
| `query` | The text of a query | Only with `log_queries`; see below |

A line is always one line. A message with line breaks in it, such as a traceback, has
them escaped inside `msg`.

Lines written while a scheduled job runs carry the id of that run and the source
`system`, and so does the line that reports its failure. A job in a test that logged
one message wrote:

```json
{"ts": "2026-12-24T10:00:00.000Z", "level": "info", "msg": "lookups: refreshed 2 tables", "request_id": "job_566f131f81081024", "source": "system"}
```

A line written outside any request or job, such as one at start, has the first three
keys only:

```json
{"ts": "2026-12-24T10:00:00.000Z", "level": "info", "msg": "role: this process (h_119ea827f6c687ad) holds the worker lease and runs the background work"}
```

### The level

Most parts of the server log a plain message and give no level. The level is then read
from the words of the message:

| Level | The message contains |
|---|---|
| `error` | `failed`, `failure`, `error`, `could not`, `cannot`, `was lost`, `refused`, `exception`, `traceback`, `not written` or `not released` |
| `warning` | `warning`, `skipped`, `retry`, `retrying`, `slow`, `late`, `stalled`, `degraded`, `ended early` or `lost the worker lease` |
| `info` | Anything else |

The line for an answered request is `error` when the status is 500 or above and `info`
otherwise. A refused request with status 401, 403 or 429 is `info`: the audit log is
the place to look for those.

## The text format

A text line is the time in UTC, a space and the message:

```text
2026-12-24T10:00:00Z role: this process (h_119ea827f6c687ad) holds the worker lease and runs the background work
```

The line for an answered request has the address, the method, the path, the status,
the size, the duration, the user name and the request id, as in the example at the
top. It names the user; the JSON form has the id instead. Turn these lines off in both
formats with the setting `access_log`.

## What is never in the log

For unexpected handler failures and failed scheduled jobs, logs contain the
exception class and up to 12 function names and line numbers. Source text, local
variables and formatted exception messages are omitted from these diagnostics.
The scheduler stores the same summary in its last error. Text lines escape
carriage returns and newlines. Audit records retain their separate access rules.

These rules hold in both formats.

- **Credentials.** A value that looks like one is replaced by `[hidden]` before the
  line is written: Trailgrep's own API keys, session tokens, push tokens and SCIM tokens, a `Bearer`
  or `Basic` value, the password in a URL of the form `https://user:password@host`,
  and the value of any `name=value` or `name: value` pair whose name contains
  `password`, `secret`, `token`, `api_key`, `authorization`, `cookie`, `signature` or
  `credential`. Quoted secrets, cloud access keys, shared keys and SAS signatures are also masked.
- **The query string of a request.** The path is logged without it.
- **Request and response bodies.** No line prints one. An error message can quote a
  single value from a request; see the limits.

In a test, a message that quoted an address with a token in it and a header was
passed to the logging function. This is the line it wrote:

```text
sinks: delivery to https://hooks.example.com/T1?token=[hidden] failed: HTTPError 403, sent Authorization: Bearer [hidden]
```

## Query text

The text of a query can hold names, addresses and other personal data, so it is not
logged. The setting `log_queries` (`TRAILGREP_LOG_QUERIES`) is for debugging: with it,
every query a caller runs writes one line.

```json
{"ts": "2026-12-24T10:00:00.000Z", "level": "info", "msg": "query ran in 18 ms, 5210 events scanned", "ms": 18, "actor": "usr_01HZX5", "source": "app", "query": "_index=main ecs.user.name=root | stats count() by ecs.source.ip"}
```

In the text format the query follows the message as `query=...`. The line was written
by the logging function in a test with the fields shown; inside a real request it also
carries `request_id`, `method` and `path`.

Queries the server runs for itself, such as the queries of detection rules and
reports, write no such line. Credentials inside a query are hidden like anywhere else,
and a query longer than 4,000 characters is cut.

Turn the setting off again when you are done. Who ran which query is in the audit log
in any case, as a `query.run` event with the text; see
[Usage and cost](usage-and-cost.md). The setting only decides whether the text is
also in the server's log, which often goes to another system with other readers.

## Limits

- Credentials are found by their form. A secret that does not look like one, for
  example a password quoted in the middle of an error message from another system
  without a name in front of it, is written as it is.
- An error message can quote what caused it: the search engine can quote part of a
  query that failed, and a handler can quote a value from a request. That text is in
  the log whether or not `log_queries` is on.
- The level of most lines is read from their words, as described above. A line can be
  marked `error` because it mentions a failure that was handled.
- There is no setting for a minimum level, no log file and no rotation. The server
  writes to standard error; the service manager or the container runtime keeps the
  output.
- With more than one process on a data directory, each writes its own log. See
  [Running more than one process](running-more-than-one.md).
- The lines printed at start, with the URL and the role, are plain text in both
  formats: they go to standard output, not to the log.
- The examples were produced by the server code in tests. No request was sent over a
  network.
