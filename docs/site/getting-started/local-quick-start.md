---
title: Local quick start
description: Run Trailgrep on your laptop with sample data and starter rules, without Docker, without a cloud account and without a search engine to install.
order: 10
---

# Local quick start

This path runs everything on one macOS or Linux machine: the server, its built-in
search engine and a set of generated sample logs. It needs no cloud account, no
containers and no other program. Use it to see search and detections work before you
connect real logs.

Trailgrep can also keep its events in Quickwit. The built-in engine is the default and
needs nothing installed. The section "Use Quickwit instead", near the end of this page,
has the steps for Quickwit.

> **Note** Status on 24 December 2026. The installer of the Quickwit path was validated
> structurally and exercised offline with a stand-in archive: install, repeat run, a
> tampered archive and a missing digest all behave as described below. The real Quickwit
> archive was never downloaded by it, so the pinned digests were never compared with a
> real file.

> **Note** Steps 2 to 5 were run on 26 December 2026 on one laptop, on the built-in
> engine, and their outputs below are from that run. The server of step 5 was started
> on a local port and asked for its health, a query and the first page of the web app;
> the setup page was not opened in a browser. Step 1 was not run: the commands were
> run from the checkout, as `PYTHONPATH=src python3 -m trailgrep`.

## The short version

Run these from a checkout of the repository. Step by step explanations follow.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
export TRAILGREP_DATA_DIR="$PWD/trailgrep-data"
export TRAILGREP_SECRET_KEY="$(openssl rand -hex 32)"
export TRAILGREP_ADMIN_API_KEY="tgk_$(openssl rand -hex 16)"
echo "$TRAILGREP_ADMIN_API_KEY"
trailgrep doctor
trailgrep demo
trailgrep serve
```

Without `pip`, every command also runs from the checkout as long as PyYAML can be
imported: write `PYTHONPATH=src python3 -m trailgrep` in place of `trailgrep`, for example
`PYTHONPATH=src python3 -m trailgrep doctor`.

Then open `http://127.0.0.1:8280`. The first visit shows a setup page that creates the
first administrator: choose a user name and a password, and paste the API key that
`echo` printed when the page asks for it. After that you sign in with the user name and
the password. Step 5 has the details.

## Step 1: install Trailgrep

From the repository root:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

Trailgrep needs Python 3.9 or later. The core needs only PyYAML besides the standard
library.

Keep the `-e` option. It runs Trailgrep from the checkout instead of copying the package
into the virtual environment, and the server looks for the web app in the `web` folder of
the checkout. Without `-e` the API still works, but `http://127.0.0.1:8280` shows no web
app. For the same reason, do not move or delete the checkout afterwards.

## Step 2: set the data directory and the two secrets

```bash
export TRAILGREP_DATA_DIR="$PWD/trailgrep-data"
export TRAILGREP_SECRET_KEY="$(openssl rand -hex 32)"
export TRAILGREP_ADMIN_API_KEY="tgk_$(openssl rand -hex 16)"
echo "$TRAILGREP_ADMIN_API_KEY"
```

`TRAILGREP_ADMIN_API_KEY` creates the first API key the first time the server starts. It
must be `tgk_` followed by 32 lowercase hexadecimal characters. `TRAILGREP_SECRET_KEY`
encrypts the secrets of alert destinations in `trailgrep.db`.

Save both values in your password manager. A new terminal needs the same values: if
`TRAILGREP_SECRET_KEY` changes, sink secrets stored earlier cannot be read.

## Step 3: check the setup

```bash
trailgrep doctor
```

```text
ok    python            3.9.6
ok    pyyaml            6.0.2
ok    data directory    ./trailgrep-data does not exist yet and can be created
ok    secret key        TRAILGREP_SECRET_KEY is set
ok    settings          the TRAILGREP_* settings are valid
ok    index prefix      trailgrep- (the default)
ok    engine            ./trailgrep-data/chunks can be read and written
ok    object storage    file://./trailgrep-data/objects can be listed (it is empty)
ok    storage accounts  none is stored yet
9 checks: 9 passed, 0 failed.
```

`trailgrep doctor` checks Python, the engine, the data directory and object storage access,
and prints a fix for each failed check. It exits with code `3` when a check fails. The
command prints full paths; they are shortened to `./trailgrep-data` here.

The `engine` line names a folder. The built-in engine keeps the indexes there, in
`chunks` inside the data directory, and there is no engine process to start.

## Step 4: load sample data

```bash
trailgrep demo
```

`trailgrep demo` generates sample logs, ingests them, loads the starter rules and prints
the URL of the web app. The default is about 200 MB of raw logs. For a faster first run,
choose a smaller size:

```bash
trailgrep demo --size 50MB
```

```text
The demo data is loaded.
events         50107
days           14
indexes        4
connections    10
rule packs     11
rules          698
alerts         120
cases          2
stories        5
saved queries  7
users          6
Start the server with `trailgrep serve --data-dir ./trailgrep-data`, open http://127.0.0.1:8280, and create the first administrator there (you will be asked for your admin API key).
```

The smaller size took 36 seconds on the laptop of this run.

## Step 5: start the server and search

```bash
trailgrep serve
```

```text
Trailgrep is running at http://127.0.0.1:8280
  Web app  http://127.0.0.1:8280/
  API      http://127.0.0.1:8280/v1   (liveness: http://127.0.0.1:8280/healthz)
  Engine   ./trailgrep-data/chunks (chunk)
  Data     ./trailgrep-data

Setup is not finished: no person can sign in yet.
  Open http://127.0.0.1:8280/#/setup to create the first administrator.
  The page will ask for the admin API key of this install (the value of TRAILGREP_ADMIN_API_KEY). Without it nobody can finish setup.
```

In the run for this page the server listened on port 8283, because 8280 was taken; the
port is written as 8280 above.

Open `http://127.0.0.1:8280`. Nobody can sign in to a new install, so the first visit
shows a setup page that creates the first administrator. Choose a user name and a
password. The page also asks for the API key from step 2, as proof that the
install is yours. From then on you sign in with the user name and the password. The API
key does not sign you in to the web app: it is for scripts, the command line and the
SDK. [Authentication](../admin/authentication.md) has the rules of the setup page.

You can create the first administrator in a terminal instead, before you start the
server. The password is read from standard input:

```bash
printf '%s\n' 'nine quiet lanterns drift' | trailgrep users create olive --admin \
  --email olive@example.com --password-stdin --data-dir "$TRAILGREP_DATA_DIR"
```

```text
note: Next: start the server with `trailgrep serve --data-dir ./trailgrep-data`, open http://127.0.0.1:8280 and sign in as olive.
Created the user olive (usr_01maktyhf1wbszjj89fsyazv4f) with the roles admin.
```

> **Note** This command was run on an empty data directory on 24 December 2026. The
> setup page was not opened in a browser for this page. The password above is an
> example; choose your own.

To search without the web app, stay in the terminal, in another window with the same
environment:

```bash
trailgrep index list
trailgrep query '_type=aws:cloudtrail | top 10 eventName' --start -7d
```

```text
NAME           EVENTS  SIZE      PROFILE  RETENTION  EARLIEST              LATEST
demo-cloud     15994   1.5 MB    full     -          2026-12-11T20:44:09Z  2026-12-25T20:43:46Z
demo-endpoint  1982    140.2 KB  lean     -          2026-12-11T20:45:21Z  2026-12-25T20:43:23Z
demo-identity  6106    715.7 KB  full     -          2026-12-11T20:44:56Z  2026-12-25T20:41:52Z
demo-network   26025   1.1 MB    lean     -          2026-12-11T20:44:00Z  2026-12-25T20:43:16Z
_audit         1160    947.9 KB  full     -          2026-12-12T19:38:00Z  2026-12-25T20:45:17Z
_detections    328     116.9 KB  full     -          2026-12-12T19:38:00Z  2026-12-25T20:00:00Z
_usage         417     10.2 KB   full     -          2026-12-11T12:00:00Z  2026-12-25T20:45:17Z
```

```text
EVENTNAME              COUNT  PERCENT
GetObject              766    17.11
PutObject              507    11.32
AssumeRole             381    8.51
Decrypt                372    8.31
GenerateDataKey        269    6.01
BatchGetImage          229    5.12
DescribeInstances      195    4.36
GetAuthorizationToken  159    3.55
GetParametersByPath    143    3.19
FilterLogEvents        109    2.43
10 rows, 4477 matched, 0 scanned, 100 ms, searched demo-cloud, demo-endpoint, demo-identity, demo-network
```

The query is the one below. It counts the ten most frequent CloudTrail event names.

```query
_type=aws:cloudtrail | top 10 eventName
```

[Validate your install](validate.md) continues from here with more queries, rules and a
test alert.

## Where things are

| Path | Content |
|---|---|
| `./trailgrep-data/trailgrep.db` | Metadata: users, API keys, rules, alerts, sinks |
| `./trailgrep-data/chunks/` | The indexes of the built-in engine, one folder for each |

[Chunk engine](../operations/chunk-engine.md) explains what is in the folder, and how
to keep the indexes in a bucket instead.

## If something goes wrong

| What you see | Cause | Fix |
|---|---|---|
| The shell does not find `trailgrep` | The virtual environment is not active in this terminal | Run `. .venv/bin/activate` in the repository root |
| `trailgrep doctor` reports that the secret key is not set | A new terminal does not have the variables of step 2 | Set them again, to the values you saved |
| `trailgrep doctor` reports that the engine folder cannot be read and written | The data directory belongs to another user, or `TRAILGREP_ENGINE_URL` points elsewhere | Make the data directory yours, and unset `TRAILGREP_ENGINE_URL` |
| `http://127.0.0.1:8280` shows no web app | Trailgrep was installed without `-e`, or the checkout was moved | Install with `pip install -e .` from the checkout |

## Stop and remove

Stop the server with Ctrl-C. To remove everything:

```bash
rm -rf ./trailgrep-data ./.venv
```

This deletes the indexed sample data and the metadata database.

## Use Quickwit instead

Quickwit is the second engine Trailgrep can use. It is a program of its own that you
install and run next to the server. [Search engines](../operations/search-engines.md)
compares the engines.

```bash
./deploy/local/install.sh
~/.local/share/trailgrep/bin/trailgrep-engine
```

Leave the engine running. In a second terminal, do steps 1 and 2 above, name the
engine, and go on with steps 3 to 5:

```bash
export TRAILGREP_ENGINE=quickwit
trailgrep doctor
```

The launcher starts Quickwit with its data under `trailgrep-data/engine`. Quickwit listens
on `127.0.0.1:7280`. It has no authentication, so do not change that address.

The installer does five things:

1. Checks that Python 3.9 or later is available, and stops with install hints if not.
2. Downloads the Quickwit 0.9.3 release archive for your platform (macOS or Linux,
   `aarch64` or `x86_64`) over HTTPS from the Quickwit release page.
3. Computes the SHA-256 of the archive and compares it with the digest pinned in
   `deploy/local/quickwit-0.9.3.sha256`. On a mismatch it stops. Nothing is unpacked and
   nothing from the archive runs.
4. Unpacks the archive to `~/.local/share/trailgrep/quickwit-v0.9.3`, creates the data
   directory `./trailgrep-data` with mode `0700`, and writes a launcher,
   `~/.local/share/trailgrep/bin/trailgrep-engine`.
5. Prints the next commands.

It never uses elevated privileges and writes only inside the install directory and the
data directory. It is safe to run again: a verified install is found through a marker
file and nothing is downloaded the second time.

To see the plan without changing anything:

```bash
./deploy/local/install.sh --dry-run
```

| Option | Meaning | Default |
|---|---|---|
| `--install-dir DIR` | Where the Quickwit release is unpacked | `~/.local/share/trailgrep` |
| `--data-dir DIR` | Trailgrep data directory | `$TRAILGREP_DATA_DIR`, or `./trailgrep-data` |
| `--archive FILE` | Use an archive you already downloaded, for a machine without internet access. It is verified the same way | download |
| `--checksums FILE` | Digest file in `sha256sum` format | the pinned file next to the script |
| `--dry-run` | Print the plan, change nothing, download nothing | off |

> **Note** The Quickwit 0.9.3 release has no separate checksum file. GitHub publishes a
> SHA-256 digest for each release asset. The four digests were read from the GitHub API
> on 24 December 2026 and pinned in the repository. To check them yourself, compare the
> file with the digests on the release page for `v0.9.3`.

| What you see | Cause | Fix |
|---|---|---|
| `error: Python 3.9 or later was not found.` | No suitable interpreter on the `PATH` | Install Python, or point at one: `PYTHON=python3.11 ./deploy/local/install.sh` |
| `error: checksum mismatch for quickwit-v0.9.3-...tar.gz` | The download is incomplete or is not the published file | Run the installer again. If it repeats, do not use the file |
| `error: unsupported system` or `unsupported CPU` | The platform has no Quickwit build | Stay on the built-in engine, or use [Docker](docker.md) |
| The engine exits with an "address already in use" message | Another process holds port 7280 or 7281 | Stop the other process. An earlier engine may still be running |
| The engine binary does not start on Linux | Quickwit needs glibc and the OpenSSL runtime library | Install your distribution's `libssl` package |
| `trailgrep doctor` reports no answer from the engine | The engine is not running, or `TRAILGREP_ENGINE_URL` points elsewhere | Start the engine and unset `TRAILGREP_ENGINE_URL` |

With Quickwit the data directory also holds `./trailgrep-data/engine/`, the index and
its write-ahead log, and the release is in `~/.local/share/trailgrep/quickwit-v0.9.3/`.
To remove it, stop the engine with Ctrl-C and delete `~/.local/share/trailgrep`.

Upstream describes the macOS and `aarch64` builds of Quickwit as not officially
supported. They are fine for a trial; run production on Linux.

## Next

- [Connect your first source](first-source.md)
- [Docker](docker.md), for an install that keeps running
- [AWS setup](aws-setup.md), for real log buckets
