"""The health check of the image asks the address its container's process listens on.

A search node does not read TRAILGREP_LISTEN: it listens where `--listen` says, and on
127.0.0.1:8291 without it. The image sets TRAILGREP_LISTEN to the API server's address, so a
check that took a search node's address from that variable asked a port nothing listens on,
and a node started from the image alone (`docker run IMAGE node search`) was unhealthy for
as long as it ran.
"""

import importlib.util
import os

import pytest

import deploy_testlib as lib

DOCKER = os.path.join(lib.DEPLOY, "docker")
#: What the image sets for every container started from it (deploy/docker/Dockerfile).
IMAGE = {"TRAILGREP_LISTEN": "0.0.0.0:8280"}


def load_healthcheck():
    spec = importlib.util.spec_from_file_location(
        "trailgrep_deploy_healthcheck_listen", os.path.join(DOCKER, "healthcheck.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Answer(object):
    status = 200

    def close(self):
        pass


def asked(command, environ=None, role=None):
    """`(exit status, the URLs the check asked)` for a container that runs `command`."""
    seen = []

    def opener(url, timeout=None, **options):
        seen.append(url)
        return Answer()

    status = load_healthcheck().main(dict(IMAGE if environ is None else environ),
                                     opener=opener, role=role, command=command)
    return status, seen


def words(*parts):
    """A command line as the kernel keeps it: its words, each ended by NUL."""
    return b"".join(part.encode("utf-8") + b"\0" for part in parts)


def test_the_image_still_sets_the_address_of_the_api_server():
    """What makes the variable the wrong place to look for a search node's address."""
    dockerfile = lib.read(os.path.join(DOCKER, "Dockerfile"))
    assert "TRAILGREP_LISTEN=%s" % IMAGE["TRAILGREP_LISTEN"] in dockerfile
    assert 'ENTRYPOINT ["trailgrep"]' in dockerfile


def test_a_search_node_started_from_the_image_alone_is_asked_on_its_own_port():
    """`docker run IMAGE node search`: the node is on its default, not on the server's."""
    assert asked(words("trailgrep", "node", "search")) == (0, ["http://127.0.0.1:8291/healthz"])


@pytest.mark.parametrize("command, url", [
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:8291"),
     "http://127.0.0.1:8291/healthz"),
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300", "--workers", "4"),
     "http://127.0.0.1:9300/healthz"),
    (words("trailgrep", "node", "search", "--workers", "4", "--listen=0.0.0.0:9300"),
     "http://127.0.0.1:9300/healthz"),
    (words("trailgrep", "node", "search", "--listen", "[::]:9300"),
     "http://127.0.0.1:9300/healthz"),
    (words("trailgrep", "node", "search", "--listen", "10.0.0.7:9300"),
     "http://10.0.0.7:9300/healthz"),
    # Options every command takes may stand in front of it.
    (words("trailgrep", "--engine-url", "s3://logs/index", "node", "search",
           "--listen", "0.0.0.0:9300"), "http://127.0.0.1:9300/healthz"),
    # An init process, or the interpreter, in front keeps the words.
    (words("/sbin/docker-init", "--", "trailgrep", "node", "search", "--listen", "0.0.0.0:9300"),
     "http://127.0.0.1:9300/healthz"),
    (words("/opt/trailgrep/bin/python", "/opt/trailgrep/bin/trailgrep", "node", "search",
           "--listen", "0.0.0.0:9300"), "http://127.0.0.1:9300/healthz"),
    # A shell that was given one string keeps them inside it, quoted as it was written.
    (words("/bin/sh", "-c", "exec trailgrep node search --listen 0.0.0.0:9300 --workers 4"),
     "http://127.0.0.1:9300/healthz"),
    (words("/bin/sh", "-c", "exec trailgrep node search --listen '0.0.0.0:9300'"),
     "http://127.0.0.1:9300/healthz"),
    (words("/bin/sh", "-c", 'trailgrep node search --listen="0.0.0.0:9300"; echo stopped'),
     "http://127.0.0.1:9300/healthz"),
    (words("/bin/sh", "-c", "trailgrep node search --listen 0.0.0.0:9300; echo stopped"),
     "http://127.0.0.1:9300/healthz"),
    # The last one given is the one the command takes.
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300", "--listen", "0.0.0.0:9301"),
     "http://127.0.0.1:9301/healthz"),
])
def test_a_search_node_is_asked_where_its_command_says_it_listens(command, url):
    assert asked(command) == (0, [url])
    # Naming the role changes the listener's kind, never the place a command spells out.
    assert asked(command, role="reader") == (0, [url])


def test_an_address_of_another_program_in_the_command_is_not_the_nodes():
    command = words("/bin/sh", "-c",
                    "proxy --listen 0.0.0.0:7000 & exec trailgrep node search --workers 2")
    assert asked(command) == (0, ["http://127.0.0.1:8291/healthz"])


def test_the_metrics_address_of_a_search_node_is_not_where_it_is_asked():
    """A search node answers /healthz and /metrics on its one listener; it opens none at
    TRAILGREP_NODE_METRICS_LISTEN, which belongs to an ingest node."""
    environ = dict(IMAGE, TRAILGREP_NODE_METRICS_LISTEN="0.0.0.0:8292")
    assert asked(words("trailgrep", "node", "search"), environ) == \
        (0, ["http://127.0.0.1:8291/healthz"])
    assert asked(words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300"), environ) == \
        (0, ["http://127.0.0.1:9300/healthz"])


def test_a_search_node_with_the_node_certificate_is_asked_over_https_on_its_own_port():
    environ = dict(IMAGE, TRAILGREP_CLUSTER_TLS_CERT="/etc/trailgrep/node/tls.crt",
                   TRAILGREP_CLUSTER_TLS_KEY="/etc/trailgrep/node/tls.key")
    assert asked(words("trailgrep", "node", "search"), environ) == \
        (0, ["https://127.0.0.1:8291/healthz"])


@pytest.mark.parametrize("command", [
    None,                                               # the command cannot be read
    words("/usr/local/bin/start-node.sh"),              # a wrapper script hides it
    words("/bin/sh", "-c", 'exec trailgrep node search --listen "$NODE_LISTEN"'),
    words("/bin/sh", "-c", "exec trailgrep node search --listen ${HOST}:8291"),
])
def test_a_reader_whose_command_does_not_say_is_asked_where_the_environment_says(command):
    """As the Compose file of the cluster sets it, next to the role it names."""
    assert asked(command, {"TRAILGREP_LISTEN": "0.0.0.0:9300"}, role="reader") == \
        (0, ["http://127.0.0.1:9300/healthz"])
    # With nothing said anywhere, a reader is on the default of a search node.
    assert asked(command, {}, role="reader") == (0, ["http://127.0.0.1:8291/healthz"])


def test_an_ingest_node_is_asked_on_its_metrics_listener_alone():
    writer = words("trailgrep", "node", "ingest", "s3://logs/raw")
    environ = dict(IMAGE, TRAILGREP_NODE_METRICS_LISTEN="0.0.0.0:8292")
    assert asked(writer, environ) == (0, ["http://127.0.0.1:8292/healthz"])
    # It listens nowhere without one, and neither address of the others is its own.
    assert asked(writer) == (1, [])
    assert asked(words("trailgrep", "node", "ingest", "s3://logs/raw", "--listen", "0.0.0.0:9300"),
                 environ) == (0, ["http://127.0.0.1:8292/healthz"])


@pytest.mark.parametrize("command, environ, url", [
    # The server reads TRAILGREP_LISTEN, so the image's own value is right for it.
    (words("trailgrep", "serve"), None, "http://127.0.0.1:8280/healthz"),
    (words("trailgrep", "serve"), {"TRAILGREP_LISTEN": "0.0.0.0:9000"},
     "http://127.0.0.1:9000/healthz"),
    (words("trailgrep", "serve"), {}, "http://127.0.0.1:8280/healthz"),
    (words("trailgrep", "serve", "--no-workers"), None, "http://127.0.0.1:8280/healthz"),
    # `--listen` wins over the variable in the server, and so it does in the check.
    (words("trailgrep", "serve", "--listen", "0.0.0.0:9000"), None,
     "http://127.0.0.1:9000/healthz"),
    (words("trailgrep", "serve", "--failover", "--listen=0.0.0.0:9000"), None,
     "http://127.0.0.1:9000/healthz"),
    (words("/sbin/docker-init", "--", "trailgrep", "--data-dir", "/var/lib/trailgrep", "serve",
           "--listen", "0.0.0.0:9000"), None, "http://127.0.0.1:9000/healthz"),
    # Any other command is the API server, as before, on the address of the variable.
    (words("trailgrep", "node", "status", "s3://logs/raw"), None, "http://127.0.0.1:8280/healthz"),
    (None, None, "http://127.0.0.1:8280/healthz"),
])
def test_the_api_server_is_asked_where_it_listens(command, environ, url):
    assert asked(command, environ) == (0, [url])
    assert asked(command, environ, role="planner") == (0, [url])


def test_the_role_named_to_the_check_does_not_borrow_the_address_of_another_role():
    """`planner` named for a container that runs a search node (and the reverse) asks the
    listener of the role that was named: the command's address is its own role's."""
    reader = words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300")
    server = words("trailgrep", "serve", "--listen", "0.0.0.0:9000")
    assert asked(reader, role="planner") == (0, ["http://127.0.0.1:8280/healthz"])
    assert asked(server, {"TRAILGREP_LISTEN": "0.0.0.0:9300"}, role="reader") == \
        (0, ["http://127.0.0.1:9300/healthz"])


def test_the_command_of_the_first_process_is_read_when_the_role_is_named(tmp_path, monkeypatch):
    """`python healthcheck.py reader`, as the Compose file of the cluster spells it, with
    the process's own environment: the address is still the one in `/proc/1/cmdline`."""
    module = load_healthcheck()
    line = tmp_path / "cmdline"
    line.write_bytes(words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300"))
    monkeypatch.setattr(module, "COMMAND", str(line))
    for name in ("TRAILGREP_CLUSTER_TLS_CERT", "TRAILGREP_CLUSTER_TLS_KEY", "TRAILGREP_TLS_CERT",
                 "TRAILGREP_TLS_KEY", "TRAILGREP_NODE_METRICS_LISTEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("TRAILGREP_LISTEN", IMAGE["TRAILGREP_LISTEN"])
    seen = []

    def opener(url, timeout=None, **options):
        seen.append(url)
        return Answer()

    assert module.main(opener=opener, role="reader") == 0
    assert module.main(opener=opener) == 0
    assert seen == ["http://127.0.0.1:9300/healthz"] * 2


def test_the_defaults_of_the_check_are_the_defaults_of_the_commands():
    """The script stands alone in the image, so it spells the two defaults itself."""
    from trailgrep.cli.commands import node

    module = load_healthcheck()
    assert module.READER_LISTEN == node.DEFAULT_LISTEN == "127.0.0.1:8291"
    assert module.DEFAULT_LISTEN == "127.0.0.1:%d" % lib.spec_default_port("LISTEN")


@pytest.mark.parametrize("command, role, listen", [
    (words("trailgrep", "node", "search"), "reader", "127.0.0.1:8291"),
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300"), "reader", "0.0.0.0:9300"),
    (words("trailgrep", "node", "search", "--listen"), "reader", None),
    (words("trailgrep", "node", "search", "--listen", "$NODE_LISTEN"), "reader", None),
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:99999"), "reader", None),
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300"), "planner", None),
    (words("trailgrep", "node", "search", "--listen", "0.0.0.0:9300"), "writer", None),
    (words("trailgrep", "serve"), "planner", None),
    (words("trailgrep", "serve", "--listen", "0.0.0.0:9000"), "planner", "0.0.0.0:9000"),
    (words("trailgrep", "serve", "--listen", "0.0.0.0:9000"), "reader", None),
    (words("trailgrep", "node", "ingest", "s3://logs/raw"), "writer", None),
    (b"", "reader", None),
    (None, "reader", None),
    (None, "planner", None),
])
def test_what_a_command_says_about_the_address_of_a_role(command, role, listen):
    assert load_healthcheck().listen_of(command, role) == listen
