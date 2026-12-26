# Trailgrep local quick start, without Docker

`install.sh` prepares a laptop or a Linux box to run Trailgrep directly with Quickwit as
the search engine: it checks Python, installs the Quickwit 0.9.3 binary after verifying
it, creates the data directory and prints the commands to run next. Those commands name
the engine with `TRAILGREP_ENGINE=quickwit`. Without that setting Trailgrep uses its
built-in engine (`chunk`), which needs no engine process and no run of this script.

> **Status, 24 December 2026.** The script was validated structurally and exercised
> offline, not run for real. What was checked: `bash -n` passes, and `tests/deploy` runs
> the whole script against a stand-in archive (install, re-run, tampered archive,
> missing digest). What was not done: the real 74 to 82 MB release archive was never
> downloaded, so the pinned digests were never compared with a real file, and the real
> Quickwit binary was never started by this script.

## Run it

From a checkout of the repository:

```bash
./deploy/local/install.sh
```

Options:

| Option | Meaning | Default |
|---|---|---|
| `--install-dir DIR` | Where the Quickwit release is unpacked | `~/.local/share/trailgrep` |
| `--data-dir DIR` | Trailgrep data directory | `$TRAILGREP_DATA_DIR`, or `./trailgrep-data` |
| `--archive FILE` | Use an archive you already downloaded (offline install) | download |
| `--checksums FILE` | Digest file in `sha256sum` format | `quickwit-0.9.3.sha256` next to the script |
| `--dry-run` | Print the plan, change nothing, download nothing | off |

Set `PYTHON` to choose the interpreter, for example `PYTHON=python3.11`.

## What it does

1. Finds Python 3.9 or later and stops with install hints if there is none.
2. Picks the release archive for the platform: macOS or Linux, `aarch64` or `x86_64`.
3. Downloads it from the Quickwit release page over HTTPS.
4. Computes the SHA-256 of the archive and compares it with `quickwit-0.9.3.sha256`. On a
   mismatch it stops. Nothing is unpacked and nothing from the archive is run.
5. Unpacks the archive to `<install dir>/quickwit-v0.9.3` and runs `quickwit --version`.
6. Creates the data directory with mode `0700` (it will hold the metadata database) and
   `<data dir>/engine` for Quickwit.
7. Writes `<install dir>/bin/trailgrep-engine`, a launcher that starts Quickwit with the
   right config and data directory.
8. Prints the next commands: start the engine, install Trailgrep in a virtual environment,
   set `TRAILGREP_ENGINE=quickwit`, `trailgrep doctor`, `trailgrep demo`, `trailgrep serve`.

## About the checksums

The Quickwit 0.9.3 release has no separate checksum file. GitHub publishes a SHA-256
digest for each release asset, on the release page and through its API. Those four digests
were read from the API on 24 December 2026 and pinned in `quickwit-0.9.3.sha256`. Pinning
also means a release asset that is replaced later is rejected.

To check the pinned values yourself, compare the file with the digests shown at
`https://github.com/quickwit-oss/quickwit/releases/tag/v0.9.3`.

## Safe to run again

- A verified install is detected through a marker file and left alone. Nothing is
  downloaded the second time.
- An existing data directory is never modified, apart from creating `engine/` inside it.
- The script writes only inside the install directory and the data directory. It never
  uses elevated privileges and never touches system folders.

## Remove

Delete the install directory. Delete the data directory too if you want to remove the
indexed data and the metadata database.

## Limits

- Quickwit supports Linux officially; macOS and `aarch64` builds are published but
  described upstream as not officially supported or experimental.
- On Linux the binary needs glibc and the OpenSSL runtime library.
- Windows is not covered. Use WSL 2 or `deploy/docker`.
