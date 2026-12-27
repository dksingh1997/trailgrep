# Contributing to Trailgrep

Thank you for helping. This page says how to set up, what a change needs before it is
merged, and where each kind of contribution goes.

## Set up

Python 3.9 or later. The core uses the standard library and PyYAML only; please keep it
that way. The web app is plain HTML, CSS and JavaScript modules with no build step and
no packages from a CDN.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e . pytest
python3 -m pytest tests              # unit tests, no network needed
```

Integration tests run on the search engine `TRAILGREP_ENGINE` names. The built-in
engine needs no node. Quickwit needs one on `127.0.0.1:7280`
(`./deploy/local/install.sh` installs one):

```bash
TRAILGREP_ENGINE=chunk TRAILGREP_ENGINE_URL=/tmp/trailgrep-chunks python3 -m pytest tests -m integration
TRAILGREP_ENGINE=quickwit python3 -m pytest tests -m integration
```

The web app and the site have their own tests, run with Node 20 or later:

```bash
node --test tests/web/*.test.mjs tests/site/*.test.js
```

To look at the web app while you work, `python3 web/dev_server.py --demo` starts the real
server in one process with sample data.

## What a change needs

- **Tests.** A fix comes with a test that fails without it. A feature comes with tests
  for what it promises and for the inputs it refuses.
- **Docs.** Behaviour a user can see is described under `docs/site/`. Examples in the
  docs are run by the tests, so a stale example fails the build.
- **No new dependencies** in the core, the server or the web app. Optional features may
  import an optional package and must say so when it is missing.
- **Errors a person can act on.** Say what was wrong, which field, and what is accepted.
- **Access control.** Anything that reads events goes through `App.query(request, …)` so
  the caller's data scope applies. Anything that shows a record made from events (an
  alert, a case, a report run) uses the visibility rule in `trailgrep/server/visibility.py`.

## Where things go

| You want to add | Look at |
|---|---|
| A log source | `src/trailgrep/sources/` (parser and normaliser), its entry in the catalogue, a page under `docs/site/ingestion/sources/`, a fixture and tests |
| A detection rule | `rules/<pack>/…yaml` with `tests:` inside the file; `trailgrep rules test <file>` runs them. See [Writing rules](docs/site/detections/index.md) |
| An alert destination | `src/trailgrep/sinks/types_*.py` |
| A query function or stage | `src/trailgrep/query/`, and its pushdown in `pushdown.py` if the engine can answer it |
| An API route | Feature code in `src/trailgrep/<feature>/`, the route module in `src/trailgrep/api/routes/`. The contract is in `docs/spec/server.md` |
| A dashboard | `src/trailgrep/dashboards/builtin/*.json` |

## Detection rules

A rule needs a clear name, a description of what it finds and why it matters, at least
one test that fires and one that stays quiet, the ATT&CK technique where one applies,
known false positives, and investigation steps. Do not copy rules from products whose
licence does not allow it; importing your own Sigma rules is what the importer is for.

## Test data

Use invented names, the documentation address ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), `example.com` domains and the AWS example account id `123456789012`.
Never commit real logs, real account ids, real addresses or secrets. Public data sets
are downloaded at run time by `bench/datasets/fetch.py` and are not committed.

## Pull requests

Keep a pull request to one subject. Describe what changed and how you tested it. By
contributing you agree that your contribution is licensed under the Apache License 2.0.

## Reporting a vulnerability

Privately, please: see [SECURITY.md](SECURITY.md).
