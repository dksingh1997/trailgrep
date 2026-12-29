"""The `trailgrep` command line. See docs/spec/cli.md.

    trailgrep.cli.entry:program  what the system starts (`trailgrep ...`, `python3 -m
                                 trailgrep ...`): SIGTERM is Ctrl-C from the first moment
    trailgrep.cli.main:main      one command: arguments in, exit status out
    trailgrep.cli.parser         the argparse tree
    trailgrep.cli.context        what a command gets: options, streams, the client, the app
    trailgrep.cli.output         tables, JSON and CSV
    trailgrep.cli.times          times and sizes on the command line
    trailgrep.cli.doctor         the checks of `trailgrep doctor`
    trailgrep.cli.completion     shell completion scripts
    trailgrep.cli.docgen         docs/site/cli/reference.md from the argparse tree
    trailgrep.cli.commands.*     the commands, one module per area

Commands that manage state are thin calls on `trailgrep.sdk.Client`. With `--api-url` the
client talks to a running server; without it the client runs against the data directory
in this process (`trailgrep.sdk.LocalTransport`).
"""

__all__ = ["main"]


def main(*args, **kwargs):  # type: ignore[no-untyped-def]
    """Run the command line. See `trailgrep.cli.main.main`."""
    from .main import main as run
    return run(*args, **kwargs)
