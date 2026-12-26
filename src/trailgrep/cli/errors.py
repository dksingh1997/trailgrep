"""Errors a command raises to stop with a message and an exit code.

Exit codes (docs/spec/cli.md): 0 success, 1 failure, 2 bad usage, 3 validation or test
failures (`rules validate`, `rules test`, `doctor`).
"""

__all__ = ["CliError", "UsageError", "ChecksFailed", "EXIT_OK", "EXIT_FAILURE",
           "EXIT_USAGE", "EXIT_CHECKS"]

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_CHECKS = 3


class CliError(Exception):
    """The command failed. `message` is printed on standard error as one line."""

    code = EXIT_FAILURE

    def __init__(self, message: str, code: int = None):  # type: ignore[assignment]
        Exception.__init__(self, message)
        self.message = message
        if code is not None:
            self.code = code


class UsageError(CliError):
    """The command line itself is wrong: a bad value, or options that do not go together."""

    code = EXIT_USAGE


class ChecksFailed(CliError):
    """A validation, a test or a doctor check failed."""

    code = EXIT_CHECKS
