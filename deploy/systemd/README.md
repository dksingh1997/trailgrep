# systemd units for a plain Linux host

Run Trailgrep and Quickwit as two services on one Linux machine, without containers.
`trailgrep.service` names the engine with `TRAILGREP_ENGINE=quickwit`. Without that
setting Trailgrep uses its built-in engine (`chunk`), which needs no Quickwit service;
"Nodes on more machines" below runs it.

> **Status, 24 December 2026.** These files were validated structurally and never run
> under systemd. `tests/deploy` checks that the unit files parse, that the commands and
> variables match `docs/spec/cli.md` and `docs/spec/api.md`, that both units run as a
> non-root user with hardening options, and that `quickwit.yaml` is valid YAML. The
> backup unit and its timer, and the TLS settings, were checked the same way and not run.
> `systemd-analyze verify` was not run (the files were written on macOS).

## Files

| File | Install to | Purpose |
|---|---|---|
| `trailgrep-quickwit.service` | `/etc/systemd/system/` | Runs `quickwit run` |
| `trailgrep.service` | `/etc/systemd/system/` | Runs `trailgrep serve`; requires the engine unit |
| `quickwit.yaml` | `/etc/trailgrep/quickwit.yaml` | Quickwit node config, filled in from the environment |
| `quickwit.env.example` | `/etc/trailgrep/quickwit.env` | Listen address and storage URIs |
| `trailgrep.env.example` | `/etc/trailgrep/trailgrep.env` | Secrets, listen address, object store, TLS, rate limits, metrics token |
| `trailgrep-backup.service` | `/etc/systemd/system/` | Runs `trailgrep backup` once; started by the timer |
| `trailgrep-backup.timer` | `/etc/systemd/system/` | Starts the backup every night at 02:30 |
| `trailgrep-search-node.service` | `/etc/systemd/system/` on each reader machine | Runs `trailgrep node search`: reads chunks for the searches of the server |
| `trailgrep-ingest-node.service` | `/etc/systemd/system/` on each writer machine | Runs `trailgrep node ingest`: ingests the files of a source with the other writers |
| `node.env.example` | `/etc/trailgrep/node.env` on each node | Where the index is, the cluster key, the address and processes of a node, what to ingest |

## Layout the units expect

| Path | Content |
|---|---|
| `/opt/trailgrep/app` | A copy of the repository: `pyproject.toml`, `src/` and `web/` |
| `/opt/trailgrep/venv` | Python virtual environment with Trailgrep installed (`/opt/trailgrep/venv/bin/trailgrep`) |
| `/opt/trailgrep/quickwit/quickwit` | The Quickwit 0.9.3 binary |
| `/etc/trailgrep/` | The three config files, owner root, mode 0600 |
| `/var/lib/trailgrep` | Trailgrep data (`trailgrep.db`), created by systemd, owner `trailgrep`, mode 0700 |
| `/var/lib/trailgrep/engine` | Quickwit data, created by systemd |
| `/var/backups/trailgrep` | The nightly backup file, owner `trailgrep`, mode 0700 (only with the backup timer) |
| `/etc/trailgrep/tls` | Certificate and key, readable by the `trailgrep` group (only with the server's own TLS) |

## Install

Run these as root. They create a system user without a login shell, install the files
and start both services.

```bash
useradd --system --home-dir /var/lib/trailgrep --shell /usr/sbin/nologin trailgrep

mkdir -p /opt/trailgrep /etc/trailgrep
cp -R /path/to/trailgrep /opt/trailgrep/app
python3 -m venv /opt/trailgrep/venv
/opt/trailgrep/venv/bin/pip install -e /opt/trailgrep/app

# Quickwit: the installer downloads the release, checks its SHA-256 and unpacks it.
bash deploy/local/install.sh --install-dir /opt/trailgrep/engine-install --data-dir /var/lib/trailgrep
mkdir -p /opt/trailgrep/quickwit
cp -R /opt/trailgrep/engine-install/quickwit-v0.9.3/. /opt/trailgrep/quickwit/

install -m 0600 deploy/systemd/quickwit.yaml        /etc/trailgrep/quickwit.yaml
install -m 0600 deploy/systemd/quickwit.env.example /etc/trailgrep/quickwit.env
install -m 0600 deploy/systemd/trailgrep.env.example   /etc/trailgrep/trailgrep.env
install -m 0644 deploy/systemd/trailgrep-quickwit.service deploy/systemd/trailgrep.service \
  /etc/systemd/system/
chown -R trailgrep:trailgrep /var/lib/trailgrep
```

The `-e` option makes Trailgrep run from `/opt/trailgrep/app` instead of copying the package
into the virtual environment. The server looks for the web app in the `web` folder next
to `src`, so a plain `pip install` would serve the API without the web app. The copy
lives under `/opt` because the unit sets `ProtectHome=true` and cannot read a checkout in
a home directory.

Edit `/etc/trailgrep/trailgrep.env` and set the two secrets:

```bash
openssl rand -hex 32                              # TRAILGREP_SECRET_KEY
printf 'tgk_%s\n' "$(openssl rand -hex 16)"       # TRAILGREP_ADMIN_API_KEY
```

Then start the services:

```bash
systemctl daemon-reload
systemctl enable --now trailgrep-quickwit.service trailgrep.service
systemctl status trailgrep.service
curl -s http://127.0.0.1:8280/healthz
```

The folder name inside the Quickwit archive (`quickwit-v0.9.3`) is what the installer
reports when it finishes; adjust the `cp` line if yours differs.

## Serve HTTPS

Passwords, session cookies and API keys cross the network, so serve other machines over
HTTPS only. There are two ways. Neither was run; see the status note at the top.

**A reverse proxy ends TLS.** Keep `TRAILGREP_LISTEN=127.0.0.1:8280`, point the proxy at
that address, and set in `/etc/trailgrep/trailgrep.env`:

```text
TRAILGREP_PUBLIC_URL=https://trailgrep.example.com
TRAILGREP_TRUST_PROXY=true
```

With an `https://` public URL, session cookies get the `Secure` flag and responses carry
`Strict-Transport-Security`. `TRAILGREP_TRUST_PROXY` makes Trailgrep read the caller's address
from the last entry of `X-Forwarded-For`, so the proxy must append the address it
accepted the connection from. Turn it on only behind a proxy you run. The proxy must
pass request bodies of up to 200 MB, the largest lookup table upload the server accepts.

**The server speaks TLS itself.** Install the certificate with its intermediates and the
private key (no passphrase) where the `trailgrep` user can read them, as root:

```bash
install -d -o root -g trailgrep -m 0750 /etc/trailgrep/tls
install -o root -g trailgrep -m 0640 fullchain.pem privkey.pem /etc/trailgrep/tls/
```

Then set, in `/etc/trailgrep/trailgrep.env`:

```text
TRAILGREP_LISTEN=0.0.0.0:8280
TRAILGREP_PUBLIC_URL=https://trailgrep.example.com:8280
TRAILGREP_TLS_CERT=/etc/trailgrep/tls/fullchain.pem
TRAILGREP_TLS_KEY=/etc/trailgrep/tls/privkey.pem
```

The server accepts TLS 1.2 and later. It refuses to start, and names the reason in the
journal, when a file is missing or unreadable or the key does not belong to the
certificate. It reads the files at start only, so restart `trailgrep.service` after a
renewal. The unit runs as an unprivileged user and cannot bind port 443; keep a port
above 1024, or add `AmbientCapabilities=CAP_NET_BIND_SERVICE` in a drop-in file.

## Metrics and rate limits

`GET /metrics` answers in the Prometheus text format. It is never open: a caller needs an
API key or session with the `settings:read` permission, or the value of
`TRAILGREP_METRICS_TOKEN` as a bearer token. Set the token in `/etc/trailgrep/trailgrep.env` (at
least 16 characters), restart the service, and give the same value to the scraper:

```bash
openssl rand -hex 24
curl -s -H "Authorization: Bearer $TRAILGREP_METRICS_TOKEN" http://127.0.0.1:8280/metrics
```

The token opens `/metrics` and nothing else.

Requests are limited per API key or session, and per address for callers without one.
`TRAILGREP_RATE_LIMIT` changes the defaults that `trailgrep.env.example` shows. A caller over
its limit gets status 429 with a `Retry-After` header.

## Back up and restore

`trailgrep backup` writes one file with a consistent copy of every SQLite database in
`/var/lib/trailgrep`, while the server keeps running. To run it every night, as root:

```bash
install -d -o trailgrep -g trailgrep -m 0700 /var/backups/trailgrep
install -m 0644 deploy/systemd/trailgrep-backup.service deploy/systemd/trailgrep-backup.timer \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now trailgrep-backup.timer
systemctl start trailgrep-backup.service
journalctl -u trailgrep-backup.service -n 20
```

The unit writes `/var/backups/trailgrep/trailgrep-backup.tar.gz` and replaces it only when the
new backup is complete. Copy the file to another machine after each run and keep several
days of copies there. The file does not hold `TRAILGREP_SECRET_KEY`, lookup table files or
the logs in Quickwit: keep the secret key in a password manager, and back up
`/var/lib/trailgrep/engine` or the bucket separately.

To restore, stop the server, restore as the `trailgrep` user, and start it again with the
same `TRAILGREP_SECRET_KEY`:

```bash
systemctl stop trailgrep.service
runuser -u trailgrep -- /opt/trailgrep/venv/bin/trailgrep --data-dir /var/lib/trailgrep \
  restore /var/backups/trailgrep/trailgrep-backup.tar.gz --force
systemctl start trailgrep.service
```

`--force` is needed because the data directory is not empty; what the restore replaces
is kept in a `replaced-` folder inside it. A backup written by a newer Trailgrep is refused.
Check a file without writing anything by adding `--check`.

## Storage

The defaults keep everything on the host's disk. To keep the index in S3, edit
`/etc/trailgrep/quickwit.env` and `/etc/trailgrep/trailgrep.env` as the comments in them show
(`QW_METASTORE_URI`, `QW_DEFAULT_INDEX_ROOT_URI`, `TRAILGREP_OBJSTORE_URL`, `AWS_REGION`).
On EC2 the credentials come from the instance profile; the Terraform module in
`deploy/terraform/aws` creates the bucket and the role.

## Nodes on more machines

The three Trailgrep units set `KillMode=mixed`: `systemctl stop` signals the main
process, and it ends its worker processes itself. An ingest node then writes down how
far it got and lets go of its files before it ends.

With the built-in engine and its index in a bucket, more machines can read for
searches and ingest. A node machine needs `/opt/trailgrep/venv` as above, no Quickwit
and no data of its own.

```bash
install -m 0600 -o root deploy/systemd/node.env.example /etc/trailgrep/node.env   # then edit it
install -m 0644 deploy/systemd/trailgrep-search-node.service /etc/systemd/system/
install -m 0644 deploy/systemd/trailgrep-ingest-node.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now trailgrep-search-node.service     # on a machine that reads
systemctl enable --now trailgrep-ingest-node.service     # on a machine that ingests
```

On the server, set `TRAILGREP_ENGINE=chunk`, the same `TRAILGREP_ENGINE_URL` and
`TRAILGREP_CLUSTER_KEY` as in `node.env`, and `TRAILGREP_CHUNK_SEARCH_NODES` to the
addresses of the reader machines, in `/etc/trailgrep/trailgrep.env`. Values in that
file win over the `Environment=` lines of the unit, which set `TRAILGREP_ENGINE=quickwit`
and the address of Quickwit. `trailgrep.service` still starts
Quickwit, because it requires `trailgrep-quickwit.service`: take the `Requires=` line
and the unit's name in `After=` out of your copy when the built-in engine is the only
engine. Stopping an ingest node with `systemctl stop` lets it write down how far it
got, and another node goes on.
`docs/site/operations/several-machines.md` has the settings and what happens when a
node fails.

The two node units were added on 25 December 2026. Like the other files here they were
checked by `tests/deploy` (they parse, are hardened, and run commands the command line
accepts) and never started under systemd.

## Security notes

- Quickwit has no authentication. `quickwit.env.example` binds it to `127.0.0.1`; do not
  change that.
- `trailgrep.env.example` binds the API to `127.0.0.1:8280`. To serve other machines, put a
  reverse proxy with TLS in front of it or turn on the server's own TLS; see "Serve
  HTTPS" above.
- `GET /metrics` needs a credential. `TRAILGREP_METRICS_TOKEN` is a secret like the other
  two: it belongs in the env file, not in the unit.
- Both units run as the unprivileged `trailgrep` user with `NoNewPrivileges`,
  `ProtectSystem=strict` and write access only to `/var/lib/trailgrep`.
- The env files hold secrets. Keep them at mode 0600, owner root; systemd reads them
  before it drops privileges.

## Logs, stop, remove

```bash
journalctl -u trailgrep.service -f
journalctl -u trailgrep-quickwit.service -f
systemctl stop trailgrep.service trailgrep-quickwit.service
systemctl disable trailgrep.service trailgrep-quickwit.service
```

Removing the units does not delete `/var/lib/trailgrep`.

## Private metrics and node certificates

The node templates were checked locally on 29 December 2026. These units were
not started on a cloud VM. Set `TRAILGREP_METRICS_TOKEN` in each root-owned
environment file. Give only the scraper this read-only token. A reader shares
port 8291 with search. The ingest unit opens 127.0.0.1:8292. Route both through
a private TLS proxy or configure the certificate pair and strict TLS flag in
`node.env`. Make each key readable by the service account, restrict inbound
traffic to the planner and monitoring host, and set the writer's listener to
its private address for a direct scrape. Use a unique port per writer on a host.
On the planner configure the HTTPS reader list, strict TLS and the CA bundle
in `trailgrep.env`. Keep public roots in the bundle for cloud storage.
Roll out the planner first and the readers after it. To go back, take the
readers back first. Restart the services after changing their environment files.

An ingest node that finds its checkpoint and its index apart prints
`The node stopped: ingest checkpoint does not match the index for ...` and ends
with status 1. `Restart=on-failure` starts it again every 5 seconds, and it stops
the same way each time. Stop the unit, restore the job and the index from the
same snapshot, then start it again. The table under "When a node fails" in
`docs/site/operations/several-machines.md` has the row.

Set a memory budget per service before a load test. For example, for a reader
that fits in 4 GiB run `systemctl edit trailgrep-search-node.service` and add

```ini
[Service]
MemoryHigh=3500M
MemoryMax=4G
```

Repeat with measured values for the writer and planner, reload systemd and
restart the affected services. Verify the effective limit with
`systemctl show trailgrep-search-node.service -p MemoryMax`. Check `/healthz`
for liveness and `/readyz` for admission. Use HTTPS when TLS is enabled and
verify each DNS name against the issuing CA. An unauthenticated `/metrics`
request should return 401.
