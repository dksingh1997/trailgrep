---
title: TLS and reverse proxies
description: Serve Trailgrep over HTTPS, either with the server's own TLS or behind a reverse proxy, and know what each choice changes.
order: 7
---

# TLS and reverse proxies

Passwords, session cookies and API keys travel in every request. Before anyone outside
the machine uses Trailgrep, put HTTPS in front of it. There are two ways: the server
speaks TLS itself, or a reverse proxy you run ends TLS and passes plain HTTP to the
server on a private address. This page shows both and says when to choose which.

## The shortest example

The server's own TLS needs two settings:

```bash
export TRAILGREP_TLS_CERT=/etc/trailgrep/tls/fullchain.pem
export TRAILGREP_TLS_KEY=/etc/trailgrep/tls/privkey.pem
export TRAILGREP_LISTEN=0.0.0.0:8443
export TRAILGREP_PUBLIC_URL=https://trailgrep.example.com:8443
trailgrep serve
```

```text
Trailgrep is running at https://trailgrep.example.com:8443
  Web app  https://trailgrep.example.com:8443/
  TLS      on, certificate /etc/trailgrep/tls/fullchain.pem
```

These are three of the lines the server code prints for these settings, taken with a
self-signed certificate made for the test; the file name is replaced. No listening
server was started for this page. The tests complete real TLS handshakes against the
server's TLS settings in memory, without a socket.

## Which to choose

| | The server's own TLS | A reverse proxy |
|---|---|---|
| Use it when | One machine, no proxy yet | A proxy or load balancer already fronts your services |
| Certificate renewal | Replace the files, then restart the server | The proxy's own mechanism, usually without a restart |
| Client certificates, custom ciphers, HTTP/2 | Not available | Whatever the proxy offers |
| Port 443 | The server must be allowed to bind it | The proxy binds it |
| Caller addresses | Seen directly | From `X-Forwarded-For`, with `trust_proxy` |

Both give the same result for people: the session cookie gets the `Secure` flag and
every response carries `Strict-Transport-Security: max-age=31536000`.

## The server's own TLS

| Setting | Environment variable | Holds |
|---|---|---|
| `tls_cert` | `TRAILGREP_TLS_CERT` | A PEM file: the server certificate first, then its intermediates |
| `tls_key` | `TRAILGREP_TLS_KEY` | A PEM file: the private key of that certificate, without a passphrase |

Set both or neither. Both files must be readable by the user the server runs as, and
the key by nobody else. `trailgrep serve` has no flag for them; use the environment or the
[configuration file](configuration.md).

What the server does with them:

- It accepts TLS 1.2 and TLS 1.3 and nothing older. For TLS 1.2 it offers only cipher
  suites with forward secrecy and authenticated encryption. Compression is off. None
  of this can be changed by a setting.
- It loads the pair before it binds the port. A pair it cannot use stops the start.
- A connection whose TLS handshake fails, such as a client that speaks plain HTTP to
  the TLS port or offers only TLS 1.1, is closed without an answer and logged in one
  line.
- When `public_url` is not set, it becomes `https://` and the listen address. Set
  `public_url` to the name in the certificate, because single sign-on redirects use it.

### When the pair is wrong

The server refuses to start and says why in one line. Each line below is real output
of the server code, with the folder replaced. A key that belongs to another
certificate:

```text
Trailgrep cannot start: the TLS key /etc/trailgrep/tls/other-key.pem does not belong to the certificate /etc/trailgrep/tls/fullchain.pem. Point tls_key at the private key the certificate was issued for.
```

A file that is missing:

```text
Trailgrep cannot start: tls_key /etc/trailgrep/tls/privkey.pem does not exist.
```

A key with a passphrase:

```text
Trailgrep cannot start: the TLS key /etc/trailgrep/tls/privkey.pem is protected by a passphrase, which the server cannot ask for. Remove it with: openssl pkey -in <key> -out <key without passphrase>.
```

Only one of the two settings:

```text
tls_cert is set but tls_key is not; set both (TRAILGREP_TLS_CERT and TRAILGREP_TLS_KEY) or neither
```

Check a pair without starting the server:

```bash
python3 -m trailgrep.server check
```

It prints `The settings are valid.` and every setting in effect, or the same refusal
as above, and exits.

### Renewal

The server reads the files once, at start. After a renewal, restart it; sessions
survive a restart because they are in the database. A certificate that expires while
the server runs keeps being served until the restart, and clients then refuse it, so
watch the expiry date from outside.

## A reverse proxy

Keep the server on a private address and let the proxy speak HTTPS:

```yaml
listen: 127.0.0.1:8280
public_url: https://trailgrep.example.com
trust_proxy: true
```

- `public_url` with `https://` turns on the `Secure` cookie flag and
  `Strict-Transport-Security`, although the server itself speaks plain HTTP.
- `trust_proxy` makes the server take the caller's address from the last entry of
  `X-Forwarded-For`: the entry your proxy added. Rate limits and the audit log use
  that address. Turn it on only when every request reaches the server through your
  proxy; a caller that reaches the server directly could otherwise claim any address.

What the proxy must do:

| Requirement | Why |
|---|---|
| Append the address it accepted the connection from to `X-Forwarded-For` | The server reads the last entry |
| Pass the `Host` header and the path unchanged | The web app and the API share one origin |
| Allow request bodies of 200 MB | Lookup table uploads may be that large; see [Request limits](request-limits.md) |
| Keep the response headers | The server sets its own security headers; see the [security hardening checklist](security-hardening.md) |
| Reach the server on a network nobody else can reach | The hop between proxy and server is plain HTTP |

A minimal configuration for nginx, to show the shape. It was written for this page and
not run:

```text
server {
    listen 443 ssl;
    server_name trailgrep.example.com;
    ssl_certificate     /etc/trailgrep/tls/fullchain.pem;
    ssl_certificate_key /etc/trailgrep/tls/privkey.pem;
    client_max_body_size 200m;

    location / {
        proxy_pass http://127.0.0.1:8280;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Senders that push events need only the push paths. A proxy can publish those on their
own host name and keep the rest of the API private; see
[HTTP push](../ingestion/http-push.md).

## Check the result

From another machine:

```bash
curl -sS -D - -o /dev/null https://trailgrep.example.com/healthz
```

The answer must be `200`, with a `Strict-Transport-Security` header. Then sign in with
a browser and look at the cookie `trailgrep_session`: it must be marked `Secure` and
`HttpOnly`. In the tests, the cookie of a server with an `https://` public URL was:

```text
Set-Cookie: trailgrep_session=...; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax; Secure
```

## Encrypt reader and writer connections

For a cluster spanning hosts, issue a certificate for each node. Put its private DNS
name or IP address in the subject alternative names. On each reader and each writer
that serves monitoring traffic, set these variables and restart the process.

```bash
export TRAILGREP_CLUSTER_TLS_CERT=/run/secrets/node.crt
export TRAILGREP_CLUSTER_TLS_KEY=/run/secrets/node.key
export TRAILGREP_CLUSTER_REQUIRE_TLS=1
```

The reader uses HTTPS for search and monitoring on its existing port. The writer
uses HTTPS on its optional monitoring port. A missing certificate or key stops
startup in strict mode. Without strict mode, setting both files also enables TLS.
Update health checks and scrapers to use HTTPS and verify the certificate name.

The health check of the container image follows the role by itself. It reads the
role from the command the container runs: `trailgrep node search` is a reader and
`trailgrep node ingest` is a writer. A node of either role with the certificate and
key set is probed over HTTPS on the loopback address. When a wrapper script starts
the node, name the role: `python /opt/trailgrep/healthcheck.py reader`. The roles
are `planner`, `reader` and `writer`.

A reader is probed where `--listen` of its command says, and on `127.0.0.1:8291`
without one. It does not read `TRAILGREP_LISTEN`, which the image sets to the
address of the API server. The check asks that variable for a reader only when the
command does not show the address, as behind a wrapper script: set it to the
reader's address there.

Set `TRAILGREP_CLUSTER_REQUIRE_TLS=1` on every planner to reject plaintext reader
addresses. Use `https://` in `TRAILGREP_CHUNK_SEARCH_NODES`. For a private CA,
set `SSL_CERT_FILE` on the planner to a bundle containing the private CA and the
usual public trust roots for cloud storage. Trust that CA in the scraper too.
Keep the cluster signing key and monitoring bearer token separate. TLS protects
these connections in transit. Each endpoint still enforces its usual authentication.
These settings are independent of the public API certificate.

## Limits

- No automatic certificates. The server does not speak ACME and does not reload a
  renewed certificate without a restart.
- No client certificates, no HTTP/2, and no setting for protocol versions or cipher
  suites. Use a proxy for any of these.
- No redirect from HTTP to HTTPS. With the server's own TLS, nothing answers on a
  plain HTTP port; a proxy can add the redirect.
- `Strict-Transport-Security` is sent without `includeSubDomains` and without
  `preload`.
- The connection from the server to the search engine is not covered by these
  settings. Keep the engine on the same machine or a private network.
- The TLS handshakes were tested in memory, with the Python build of the development
  machine. The server was not put behind a real proxy or a public certificate for
  this page.

### Trust for private reader certificates

For a private CA, set `SSL_CERT_FILE` on the planner to a PEM bundle that
includes the private CA and all public roots the process needs. The planner
loads the bundle once when it opens an HTTPS reader fleet. Restart the planner
after replacing the bundle. A certificate must cover the configured host name
or IP address. The reader and writer count failed TLS negotiations in
`trailgrep_node_tls_handshake_failures_total`. Compare increases with certificate
rotation, failed readiness probes and clients using the wrong protocol.
