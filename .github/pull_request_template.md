**What this changes and why**

**How it was tested**

- [ ] Unit tests pass: `python -m pytest tests -o addopts="" -q`
- [ ] Web tests pass, if `web/` changed: `node --test tests/web/*.test.mjs`
- [ ] Live tests pass on the built-in engine, if ingest, engine or query code changed: `python -m pytest tests -m integration -o addopts=""`
- [ ] And against a local Quickwit node, if the Quickwit engine or the engine contract changed: `TRAILGREP_ENGINE=quickwit TRAILGREP_ENGINE_URL=http://127.0.0.1:7280 python -m pytest tests -m integration -o addopts=""`
- [ ] Docs under `docs/site/` are updated, if behaviour changed
- [ ] No real log data, account ids or secrets in fixtures
