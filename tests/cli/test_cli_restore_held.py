"""The command line on a machine whose restore holds the credentials of the backup.

After `trailgrep restore` into a data directory without a store, the keys and users of
the backup are held until an administrator releases them
(`tests/server/test_server_restore_held.py`). The administrator does that at the
command line of the server, which needs the data directory and no key: look
(`keys list`, `users list`), take away (`keys revoke`), release
(`admin acknowledge-restore`). A command that is run with `--api-url` and a held key
prints the sentence of the server, which says what to do.
"""

from cli_testlib import API_URL, Cli, one_error, session

from trailgrep.sdk import LocalTransport

ANN = "ann@example.com"
RELEASE = ("admin", "acknowledge-restore")


def moved(tmp_path):
    """A workspace made at the command line (`ann`, two keys of hers), its backup, and
    the restore of it on a new machine. Returns `(the command line there, what the
    restore printed, the keys as `keys create` printed them)`."""
    old = Cli(tmp_path / "old")
    old.ok("users", "create", ANN, "--admin")
    keys = [old.ok("--json", "keys", "create", "--name", name, "--role", "admin",
                   "--user", ANN).json() for name in ("ci", "leaked")]
    old.ok("backup", str(tmp_path / "night.tar.gz"))
    new = Cli(tmp_path / "new")
    said = new.ok("restore", str(tmp_path / "night.tar.gz")).out
    return new, said, keys


def remote(cli, app, key, *argv):
    """Run a command as from another machine: `--api-url`, the key, and the server of
    this data directory behind it, which authenticates as over HTTP."""
    cli.deps.transport_factory = lambda base_url: LocalTransport(app, authenticate=True)
    return cli.run(*(list(argv) + ["--api-url", API_URL, "--api-key", key]), data_dir=False)


def test_the_restore_says_what_is_held_and_the_machine_looks_takes_away_and_releases(tmp_path):
    cli, said, (ci, leaked) = moved(tmp_path)
    assert "The keys and users of the backup are held: no API key, password, single " \
           "sign-on connection or SCIM token of the backup signs in until an " \
           "administrator releases them." in said
    assert "then release them: trailgrep admin acknowledge-restore." in said

    # On the machine nothing is asked for: the data directory is the proof.
    listed = cli.ok("keys", "list").out
    assert "ci" in listed and "leaked" in listed
    assert ANN in cli.ok("users", "list").out
    cli.ok("keys", "revoke", leaked["id"])

    with session(cli) as client:
        # From elsewhere the key of the backup is told why it is refused, and how
        # that ends, also when it asks for the release itself.
        for argv in (("keys", "list"), ("status",), RELEASE):
            result = remote(cli, client.app, ci["key"], *argv)
            one_error(result, 1, "This API key is held. The workspace was restored from "
                                 "a backup made ", "trailgrep admin acknowledge-restore")
            assert result.out == ""

        done = cli.ok(*RELEASE).out
        assert done.startswith("Acknowledged: the keys, users and roles of the backup made ")
        assert done.rstrip().endswith("Released, and no longer held: 1 API key and 1 user.")
        # The server that runs lets the key in at once, and the one that was revoked
        # while they were held stays out.
        assert remote(cli, client.app, ci["key"], "keys", "list").code == 0
        one_error(remote(cli, client.app, leaked["key"], "keys", "list"), 1)
        assert "held" not in remote(cli, client.app, leaked["key"], "keys", "list").err

    again = cli.ok(*RELEASE).out
    assert again.startswith("Nothing waits: ")


def test_the_release_answers_in_json_with_what_it_let_in(tmp_path):
    cli, _, (ci, leaked) = moved(tmp_path)
    done = cli.ok("--json", *RELEASE).json()
    assert done["acknowledged"] is True
    assert done["restore"]["mode"] == "not_compared" and done["restore"]["held"] is False
    assert done["restore"]["released"] == {"api_keys": 2, "users": 1}


def test_with_the_flag_nothing_is_held_and_the_command_says_that_it_was_looked_at(tmp_path):
    """`--credentials-as-of-backup` is the word of whoever restores: as before."""
    old = Cli(tmp_path / "old")
    old.ok("users", "create", ANN, "--admin")
    key = old.ok("--json", "keys", "create", "--name", "ci", "--role", "admin",
                 "--user", ANN).json()["key"]
    old.ok("backup", str(tmp_path / "night.tar.gz"))
    cli = Cli(tmp_path / "new")
    said = cli.ok("restore", str(tmp_path / "night.tar.gz"), "--credentials-as-of-backup").out
    assert "is valid again, as you asked." in said and "are held" not in said
    with session(cli) as client:
        assert remote(cli, client.app, key, "keys", "list").code == 0
    done = cli.ok(*RELEASE).out
    assert done.startswith("Acknowledged: ") and "Released" not in done
