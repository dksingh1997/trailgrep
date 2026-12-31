"""Server settings: `TRAILGREP_*` environment variables and an optional YAML file.

    config = load_config()                         # os.environ, TRAILGREP_CONFIG if set
    config = load_config(env, path="trailgrep.yaml")  # explicit
    config["listen"], config.host, config.port

Order: defaults, then the YAML file, then the environment (the environment wins). Every
problem is collected and reported together in plain words, so one start-up attempt shows
everything that must be fixed.

Secrets (`TRAILGREP_SECRET_KEY`, `TRAILGREP_ADMIN_API_KEY`) are read from the environment only.
They are never accepted from the file and never placed in the settings mapping. The same
holds for the one setting that is a secret, `metrics_token`: the mapping says only
whether it is set, and `Config.metrics_token` holds the value.

One setting that is no secret is read from the environment only as well:
`engine_index_prefix` (`TRAILGREP_ENGINE_INDEX_PREFIX`), the prefix of this deployment's index
names in the engine. `trailgrep.engine` reads it itself, and so do the ingest worker
processes and the command line, so the file and the command line cannot set it. The
mapping holds the validated value so that it is shown with the other settings.

The data directory defaults to `./trailgrep-data`. Before that it was `./data`; a server
started where an earlier one left `./data/trailgrep.db` keeps using that folder and says so
in one line (`Config.notices`).
"""

import os
import re
import urllib.parse
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from trailgrep.core.plugins import PluginError, load_plugins
from trailgrep.searchlimits import DEFAULT_VALUE_CHARS, MIN_VALUE_CHARS, MOST_VALUE_CHARS

from .ratelimit import DEFAULT_RATES, format_rates, parse_rates

__all__ = ["Config", "ConfigError", "load_config", "SETTINGS", "settings_markdown",
           "DEFAULT_DATA_DIR", "LEGACY_DATA_DIR", "SECRET_SETTINGS", "SET_MARK",
           "ENVIRONMENT_ONLY"]

#: The data directory when none is configured, relative to the working directory. The
#: `trailgrep` command uses the same name (`trailgrep.cli.context.DEFAULT_DATA_DIR`).
DEFAULT_DATA_DIR = "trailgrep-data"
#: The default before it was `trailgrep-data`. Still read when it holds a database.
LEGACY_DATA_DIR = "data"
#: Settings whose value is a secret: environment only, never in the mapping.
SECRET_SETTINGS = ("metrics_token",)
#: What the mapping holds for a secret setting that is set.
SET_MARK = "(set)"
#: Settings that are not secret and are still read from the environment only, with the
#: reason each is. The engine reads the prefix itself (`trailgrep.engine`), when it is first
#: imported, and so do the ingest worker processes and the command line: a value in the
#: file or on a command line would reach this process and not those.
ENVIRONMENT_ONLY = {
    "engine_index_prefix": "the server, its ingest worker processes and the trailgrep "
                           "command must all run with the same value",
    # Read by `trailgrep.searchlimits`, wherever the query language runs.
    "query_max_value_chars": "every process that runs a query reads it for itself: the "
                             "server, and the trailgrep command when it tests a rule",
}
MIN_TOKEN_CHARS = 16

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")
_KEY = re.compile(r"^tgk_[0-9a-f]{32}$")
_HOST = re.compile(r"^[A-Za-z0-9.\-]+$")
_SECRET_NAMES = ("secret_key", "secret_key_old", "admin_api_key")
_OBJSTORE_SCHEMES = ("file", "s3", "gs", "az")
_PLUGIN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*(:[A-Za-z_][A-Za-z0-9_]*)?$")

#: Where an engine that keeps its data in a folder keeps it when `engine_url` is not
#: set: this folder inside the data folder.
ENGINE_FOLDER = "chunks"

# name: (kind, default, description). The environment variable is TRAILGREP_<NAME>.
SETTINGS = {
    "data_dir": ("path", None, "Folder for the metadata database and local files"),
    "engine": ("engine", "chunk", "Which search engine stores and searches the events: "
                                  "chunk (Trailgrep's own, which needs no service), "
                                  "quickwit, or a provider of your own "
                                  "written as package.module:Class"),
    "engine_url": ("engine_url", "trailgrep-data/chunks",
                   "Where the search engine is. For the chunk engine, the folder it keeps "
                   "its indexes in (default: chunks in the data folder, which is the one "
                   "shown when the data folder is the default) or a bucket such as "
                   "s3://bucket/prefix. For quickwit, the URL the service listens at; "
                   "when unset, its usual address on this machine "
                   "(http://127.0.0.1:7280)"),
    "engine_index_prefix": ("prefix", "trailgrep-", "What this deployment puts before its "
                                                 "index names in the engine, so several "
                                                 "deployments can share one engine; "
                                                 "environment only, 2 to 32 characters, "
                                                 "lowercase letters, digits and hyphens, "
                                                 "ending with a hyphen"),
    "plugins": ("plugins", None, "Modules of your own to load when the server, an ingest "
                                 "worker or the command line starts, as package.module or "
                                 "package.module:function, separated by commas; the file "
                                 "may hold a list"),
    "listen": ("listen", "127.0.0.1:8280", "Address and port the API server binds"),
    "public_url": ("url", None, "The URL people and identity providers reach the server "
                                "at; defaults to http://<listen>"),
    "objstore_url": ("objstore", None, "Where collected objects are kept: file:///folder, "
                                       "s3://bucket/prefix, gs://bucket/prefix or "
                                       "az://container/prefix; defaults to a folder in "
                                       "data_dir"),
    "web_dir": ("path", None, "Folder that holds the web app; defaults to the web/ folder "
                              "shipped with Trailgrep"),
    "workspace_name": ("text", "Trailgrep", "Name shown in the top bar of the web app"),
    "max_body_bytes": ("int", 32 * 1024 * 1024, "Largest request body accepted"),
    "request_timeout": ("int", 30, "Seconds a connection may stay idle while a request "
                                   "is read or a response is written"),
    "gzip_min_bytes": ("int", 1024, "Smallest JSON response that is compressed"),
    "search_max_concurrent": ("int", 8, "Maximum executing queries per API process"),
    "search_queue_size": ("int", 32, "Maximum waiting queries, zero rejects immediately"),
    "search_queue_timeout_ms": ("int", 1000, "Maximum time waiting for a planner slot"),
    "search_max_queue_bytes": ("int", 64 << 20, "Combined UTF-8 text bytes of waiting queries"),
    "search_timeout_seconds": ("number", 30, "End-to-end query deadline including admission"),
    "search_max_aggregation_bytes": ("int", 256 << 20, "Estimated retained aggregation bytes"),
    "search_max_buckets": ("int", 50000, "Maximum new groups per query"),
    "search_allow_partial_results": ("bool", False, "Allow answers with unresolved receipts"),
    "query_max_scan": ("int", 200000, "Events a query may read when it does not say"),
    "query_max_scan_limit": ("int", 5000000, "Most events any one query may read"),
    "query_max_limit": ("int", 10000, "Most events one query may return"),
    "query_jobs_max_per_owner": ("int", 10, "Most background query jobs one caller may "
                                            "have queued or running"),
    "query_jobs_max_active": ("int", 100, "Most background query jobs queued or running "
                                          "in one server process"),
    "query_jobs_max_result_bytes": ("int", 512 << 20, "Estimated memory the rows held by "
                                                      "background query jobs may take"),
    "query_max_value_chars": ("int", DEFAULT_VALUE_CHARS,
                              "Most characters of a text that one function of a query may "
                              "make; a longer one is null; environment only, from %d to %d"
                              % (MIN_VALUE_CHARS, MOST_VALUE_CHARS)),
    "scheduler": ("bool", True, "Run service ticks and housekeeping in this process"),
    "access_log": ("bool", True, "Write one log line per request"),
    "trust_proxy": ("bool", False, "Take the caller's address from X-Forwarded-For; turn "
                                   "on only behind a proxy you run"),
    "tls_cert": ("path", None, "PEM file with the server certificate and its "
                               "intermediates; with tls_key it makes the server speak "
                               "HTTPS"),
    "tls_key": ("path", None, "PEM file with the private key of tls_cert, without a "
                              "passphrase"),
    "rate_limit": ("rates", DEFAULT_RATES, "Requests per minute: api for each API key or "
                                           "session, anonymous for each address without "
                                           "one, ingest for each address that pushes "
                                           "events; 0 turns a bucket off"),
    "metrics_token": ("secret", None, "Bearer token that may read /metrics without "
                                      "signing in; environment only, at least 16 "
                                      "characters"),
    # Read by trailgrep.detect. The defaults repeat that package's own.
    "detect_lag_seconds": ("number", 30, "Seconds a scheduled rule waits after a window "
                                         "ends before it reads it, so late events are in"),
    "detect_catch_up_seconds": ("number", 86400, "How far back windows missed during "
                                                 "downtime or a pause are evaluated; 0 "
                                                 "turns catching up off"),
    "detect_catch_up_max_windows": ("int", 288, "Most missed windows evaluated for one "
                                                "rule in one tick"),
    "detect_catch_up_budget_seconds": ("number", 20, "Seconds of catch-up work in one "
                                                     "tick; the rest goes on at the next"),
    "detect_backtest_workers": ("int", 4, "Queries a backtest or a retro hunt runs at "
                                          "once, from 1 to 16"),
    "detect_threat_intel_hunt": ("bool", True, "After a threat-intelligence feed brought "
                                               "new indicators, check the past days "
                                               "against the rules that read its table"),
    "detect_threat_intel_hunt_days": ("int", 30, "Days of past events that check reads"),
    "detect_threat_intel_open_alerts": ("bool", False, "Let that check open alerts for "
                                                       "what it finds; when off it only "
                                                       "reports"),
    # Read by trailgrep.connections. Unset means that package's own default.
    "backfill_workers": ("int", None, "Workers a backfill reads files with, from 1 to "
                                      "32; defaults to 4, or the number of CPUs when "
                                      "that is smaller"),
    "backfill_split_mb": ("number", None, "Megabytes per piece when a backfill cuts one "
                                          "large plain file into ranges; defaults to 16, "
                                          "0 turns splitting off"),
    "commit_timeout_secs": ("number", None, "Seconds the engine may hold accepted events "
                                            "before they are searchable; defaults to the "
                                            "10 seconds indexes are created with"),
    "landed_retention_days": ("int", 0, "Days Trailgrep keeps the objects it wrote for "
                                        "pushed, pulled and streamed events before it "
                                        "deletes them; 0 keeps them forever. Files in "
                                        "the bucket of a bucket connection are never "
                                        "deleted"),
    "streams_file": ("path", None, "YAML file that lists the Kinesis and Kafka streams "
                                   "to read; without it no stream is read from "
                                   "configuration"),
    "threat_feeds": ("feeds", None, "Threat-intelligence feeds to keep fresh: all, or "
                                    "names separated by commas; the file may hold a "
                                    "list with feed definitions; unset fetches none"),
    "service_role_arn": ("role_arn", None, "The IAM role this server runs as, offered "
                                           "when a bucket is linked"),
    "log_access_template_url": ("https", None, "https URL of the log access template in "
                                               "S3, for the one-click CloudFormation "
                                               "link"),
    "setup_from_anywhere": ("bool", False, "Let the first administrator be created from "
                                           "any address while no admin API key is set. "
                                           "Whoever reaches the port first then owns the "
                                           "install"),
    "role": ("choice", "auto", "What this process does beside serving the API: auto runs "
                               "the background work unless another process on the data "
                               "directory already does, api never runs it, worker runs it "
                               "and answers health requests only"),
    "lease_timeout": ("number", 30, "Seconds without a renewal after which another "
                                    "process takes over the background work"),
    "log_format": ("choice", "text", "How log lines are written: text, or json with one "
                                     "object per line"),
    "log_queries": ("bool", False, "Write the text of each query to the log. Query text "
                                   "can hold names and addresses, so it is off unless "
                                   "you are debugging"),
    "intake_allow_low_ports": ("bool", False, "Let a syslog listener use a port below "
                                              "1024, such as 514. The server must be "
                                              "allowed to bind such ports"),
    "intake_udp_max_bytes": ("int", 65536, "Largest syslog message a UDP listener "
                                           "accepts, in bytes; a larger one is counted "
                                           "and dropped"),
    "intake_tcp_max_bytes": ("int", 262144, "Largest syslog message a TCP or TLS "
                                            "listener accepts, in bytes; a larger one is "
                                            "counted and dropped"),
}  # type: Dict[str, Tuple[str, Any, str]]

#: The values a `choice` setting may have.
CHOICES = {"role": ("auto", "api", "worker"), "log_format": ("text", "json")}

#: Whole-number settings with an upper bound: (smallest, largest).
_RANGES = {"search_max_concurrent": (1, 1024), "search_queue_size": (0, 10000),
           "search_queue_timeout_ms": (1, 600000), "detect_backtest_workers": (1, 16), "backfill_workers": (1, 32),
           "landed_retention_days": (0, 36500),
           "query_jobs_max_per_owner": (1, 100000),
           "query_jobs_max_active": (1, 100000),
           "query_jobs_max_result_bytes": (1 << 20, 1 << 40),
           "query_max_value_chars": (MIN_VALUE_CHARS, MOST_VALUE_CHARS)}
#: Number settings that 0 does not make sense for.
_ABOVE_ZERO = ("search_timeout_seconds", "commit_timeout_secs", "lease_timeout")
#: Settings that are a wait in seconds, and the longest one that is taken. No machine can
#: wait much longer than this: a longer `request_timeout` was accepted, and the server
#: then started and dropped every connection, because a socket cannot be given it.
_WAITS = ("request_timeout", "search_timeout_seconds", "commit_timeout_secs", "lease_timeout")
_LONGEST_WAIT = 365 * 86400
# The same rule as trailgrep.connections.awslink, which is what reads the setting.
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$")


class ConfigError(ValueError):
    """The settings cannot be used. `problems` lists every fault found."""

    def __init__(self, problems: List[str]):
        self.problems = list(problems)
        if len(self.problems) == 1:
            text = self.problems[0]
        else:
            text = "%d settings need fixing:\n%s" % (
                len(self.problems), "\n".join("  - " + item for item in self.problems))
        ValueError.__init__(self, text)


class Config(Mapping):
    """Validated settings. Reads like a dict; `host`, `port` and `secure` are derived."""

    def __init__(self, values: Dict[str, Any], sources: Optional[Dict[str, str]] = None,
                 secrets: Optional[Dict[str, str]] = None,
                 notices: Optional[List[str]] = None):
        self._values = dict(values)
        self.sources = dict(sources or {})
        self._secrets = dict(secrets or {})
        #: One-line remarks for whoever starts the server (an old default still in use).
        self.notices = list(notices or [])

    def __getitem__(self, name: str) -> Any:
        return self._values[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return "Config(%r)" % (self._values,)

    @property
    def host(self) -> str:
        return split_listen(self._values["listen"])[0]

    @property
    def port(self) -> int:
        return split_listen(self._values["listen"])[1]

    @property
    def tls(self) -> Optional[Tuple[str, str]]:
        """`(certificate file, key file)` when the server itself speaks HTTPS."""
        cert, key = self._values.get("tls_cert"), self._values.get("tls_key")
        return (cert, key) if cert and key else None

    @property
    def secure(self) -> bool:
        """True when people reach the server over HTTPS: it serves TLS itself or the
        public URL is HTTPS (a proxy ends TLS). Cookies then get the `Secure` flag and
        responses carry `Strict-Transport-Security`."""
        return self.tls is not None or \
            str(self._values.get("public_url") or "").lower().startswith("https://")

    @property
    def rates(self) -> Dict[str, int]:
        """Requests per minute for each rate limit bucket."""
        return parse_rates(self._values.get("rate_limit"))

    @property
    def metrics_token(self) -> Optional[str]:
        """The token that may read `/metrics`, or None when none is set."""
        return self._secrets.get("metrics_token") or None

    @property
    def db_path(self) -> str:
        return os.path.join(self._values["data_dir"], "trailgrep.db")

    def to_public(self) -> Dict[str, Any]:
        """The settings that are safe to show in `GET /v1/status`."""
        shown = {name: self._values[name] for name in
                 ("listen", "public_url", "engine", "engine_url", "data_dir",
                  "workspace_name")}
        shown["tls"] = self.tls is not None
        return shown


def split_listen(value: str) -> Tuple[str, int]:
    """`127.0.0.1:8280` or `[::1]:8280` to (host, port). Raises ValueError."""
    text = str(value).strip()
    host, sep, port = text.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError("use host:port, for example 127.0.0.1:8280")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if ":" not in host:
            raise ValueError("square brackets are only for IPv6 addresses")
    elif not _HOST.match(host):
        raise ValueError("the host part %r is not a host name or an address" % host)
    number = int(port)
    if number > 65535:
        raise ValueError("the port must be between 0 and 65535")
    return host, number


def _convert(name: str, kind: str, raw: Any, where: str) -> Any:
    """One raw value (text from the environment, or a YAML value) to its typed form."""
    label = "%s (%s)" % (name, where)
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        text = str(raw).strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
        raise ValueError("%s must be true or false, not %r" % (label, raw))
    if kind == "int":
        if isinstance(raw, bool) or (not isinstance(raw, int) and not (
                isinstance(raw, str) and raw.strip().isdigit())):
            raise ValueError("%s must be a whole number, not %r" % (label, raw))
        number = int(raw)
        low, high = _RANGES.get(name, (1, None))
        if number < low or (high is not None and number > high):
            raise ValueError("%s must be at least %d" % (label, low) if high is None else
                             "%s must be between %d and %d, not %d" % (label, low, high,
                                                                      number))
        _not_too_long(name, number, label)
        return number
    if kind == "number":
        return _number(name, raw, label)
    if kind == "choice":
        text = raw.strip().lower() if isinstance(raw, str) else raw
        if text not in CHOICES[name]:
            raise ValueError("%s must be %s, not %r" % (
                label, " or ".join(", ".join(CHOICES[name]).rsplit(", ", 1)), raw))
        return text
    if kind == "prefix":
        return _prefix(raw)
    if kind == "engine":
        return _engine(raw, label)
    if kind == "feeds":
        return _feeds(raw, label)
    if kind == "plugins":
        return _plugins(raw, label)
    if kind == "rates":
        try:
            return format_rates(parse_rates(raw))
        except ValueError as err:
            raise ValueError("%s is not usable (%r): %s" % (label, raw, err))
    if not isinstance(raw, str) or not raw.strip():
        if kind == "secret":
            raise ValueError("%s must be non-empty text" % label)
        raise ValueError("%s must be non-empty text, not %r" % (label, raw))
    text = raw.strip()
    if kind == "secret":
        if len(text) < MIN_TOKEN_CHARS:
            raise ValueError("%s is too short; use at least %d characters, for example "
                             "the output of: python3 -c \"import secrets; "
                             "print(secrets.token_urlsafe(32))\"" % (label, MIN_TOKEN_CHARS))
        return text
    if kind == "role_arn":
        if not _ROLE_ARN.match(text):
            raise ValueError("%s must be an IAM role ARN such as "
                             "arn:aws:iam::111122223333:role/trailgrep-server, not %r"
                             % (label, text))
        return text
    if kind == "https":
        parts = urllib.parse.urlsplit(text)
        if parts.scheme != "https" or not parts.netloc or not parts.path.strip("/"):
            raise ValueError("%s must be the https:// URL of a file, not %r" % (label, text))
        return text
    if kind == "listen":
        try:
            split_listen(text)
        except ValueError as err:
            raise ValueError("%s is not usable (%r): %s" % (label, text, err))
        return text
    if kind == "url":
        parts = urllib.parse.urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("%s must be an http:// or https:// URL, not %r" % (label, text))
        return text.rstrip("/")
    if kind == "engine_url":
        # A URL for an engine that is a service, a folder for one that keeps its own
        # files. Which of the two the selected engine wants is checked in `load`, once
        # both settings are known.
        return text.rstrip("/") or text
    if kind == "objstore":
        parts = urllib.parse.urlsplit(text)
        if parts.scheme not in _OBJSTORE_SCHEMES and parts.scheme not in _added_schemes():
            raise ValueError("%s must start with file://, s3://, gs:// or az://, not %r"
                             % (label, text))
        if parts.scheme == "file" and not parts.path.startswith("/"):
            raise ValueError("%s must look like file:///absolute/folder, not %r"
                             % (label, text))
        if parts.scheme != "file" and not parts.netloc:
            raise ValueError("%s needs a bucket or container name, as in %s://name/prefix"
                             % (label, parts.scheme))
        return text
    if kind == "path":
        return os.path.abspath(os.path.expanduser(text))
    return text


def _number(name: str, raw: Any, label: str) -> Any:
    """A number at or above zero: a whole number stays one, `2.5` stays a fraction."""
    value = None  # type: Any
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        value = raw
    elif isinstance(raw, str):
        try:
            value = float(raw.strip())
        except ValueError:
            value = None
    if value is None or value != value or value in (float("inf"), float("-inf")):
        raise ValueError("%s must be a number, not %r" % (label, raw))
    if value < 0:
        raise ValueError("%s cannot be below 0" % label)
    if name in _ABOVE_ZERO and value == 0:
        raise ValueError("%s must be above 0; leave it out for the default" % label)
    _not_too_long(name, value, label)
    return int(value) if float(value).is_integer() else float(value)


def _not_too_long(name: str, value: Any, label: str) -> None:
    """Refuse a wait in seconds that is longer than a year."""
    if name in _WAITS and value > _LONGEST_WAIT:
        raise ValueError("%s cannot be more than %d, a year of seconds"
                         % (label, _LONGEST_WAIT))


def _prefix(raw: Any) -> str:
    """The engine index prefix, by the engine's own rule and in its own words.

    `trailgrep.engine` is imported here and not at the top: with a malformed value in the
    environment of the process that module refuses to load, and the settings must still
    be read so that the fault is reported with every other one."""
    try:
        from trailgrep import engine
    except ValueError as err:
        raise ValueError(str(err))
    return engine.index_prefix_from({engine.PREFIX_VARIABLE: raw if isinstance(raw, str)
                                     else str(raw)})


def _engine(raw: Any, label: str) -> str:
    """The search engine provider: a name the engine package knows, in lowercase, or a
    `package.module:Class` path as written. The path is only checked for its form here;
    the class is loaded when the engine is opened.

    The default never needs the engine package. For any other name the package is
    imported here and not at the top, for the reason `_prefix` gives."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("%s must be non-empty text, not %r" % (label, raw))
    text = raw.strip()
    if ":" not in text and text.lower() == SETTINGS["engine"][1]:
        return text.lower()
    try:
        from trailgrep import engine
        return engine.resolve_provider(text, {})
    except ValueError as err:
        raise ValueError("%s is not usable (%r): %s" % (label, raw, err))


def _keeps_a_folder(provider: str) -> bool:
    """True when the selected engine keeps its data itself, in a folder of this machine
    or a bucket, and its address is that place, not the URL of a service. The default
    engine does, and is answered without loading the engine package."""
    if provider == SETTINGS["engine"][1]:
        return True
    try:
        from trailgrep import engine
        return engine.address_kind(provider) == "folder"
    except ValueError:              # said where the provider itself is checked
        return False


def _engine_url(text: str, folder: bool, label: str, provider: str) -> str:
    """The engine's address in the form the selected engine takes."""
    parts = urllib.parse.urlsplit(text)
    served = parts.scheme in ("http", "https")
    if not folder:
        if not served or not parts.netloc:
            raise ValueError("%s must be an http:// or https:// URL, not %r" % (label, text))
        return text.rstrip("/")
    if served:
        raise ValueError("%s must be a folder or a bucket, because the %s engine keeps "
                         "its indexes in one: a path such as /var/lib/trailgrep/chunks or "
                         "a bucket such as s3://bucket/prefix, not %r"
                         % (label, provider, text))
    if "://" in text and parts.scheme != "file":
        # A bucket (s3://bucket/prefix, gs://, az://): the engine that keeps a folder
        # says itself whether it can keep its indexes there, when it is opened.
        if not parts.netloc:
            raise ValueError("%s names no bucket: %r" % (label, text))
        return text.rstrip("/")
    if parts.scheme == "file":
        text = urllib.parse.unquote((parts.netloc or "") + (parts.path or ""))
        if not text:
            raise ValueError("%s names no folder: %r" % (label, text))
    return os.path.abspath(os.path.expanduser(text))


def _served(text: Any) -> bool:
    """True when an engine address is the URL of a service."""
    return urllib.parse.urlsplit(str(text or "")).scheme in ("http", "https")


def _engine_address(provider: str) -> str:
    """Where the selected engine listens when `engine_url` is not set."""
    from trailgrep import engine
    return engine.default_url(provider)


def _feeds(raw: Any, label: str) -> Any:
    """`all`, names separated by commas, or (from the file) a list of names and feed
    definitions. What each entry means is checked where the feeds are fetched."""
    if raw is True:
        return "all"
    if raw is False:
        return None
    if isinstance(raw, str) and raw.strip():
        names = [part.strip() for part in raw.split(",") if part.strip()]
        if not names:
            raise ValueError("%s names no feed: %r" % (label, raw))
        return ",".join(names)
    if isinstance(raw, (list, tuple)) and raw and all(
            (isinstance(item, str) and item.strip()) or isinstance(item, dict)
            for item in raw):
        return [item.strip() if isinstance(item, str) else item for item in raw]
    raise ValueError("%s must be all, feed names separated by commas, or a list of names "
                     "and feed definitions, not %r" % (label, raw))


def _added_schemes() -> List[str]:
    """The object store schemes a plugin added (`trailgrep.objstore.register_scheme`)."""
    from trailgrep import objstore
    return [name for name in objstore.store_schemes() if name not in _OBJSTORE_SCHEMES]


def _plugins(raw: Any, label: str) -> Any:
    """Module names separated by commas, or (from the file) a list of them. What comes
    back is the names with one comma between them, or None when there is none."""
    if isinstance(raw, str):
        items = raw.split(",")  # type: Any
    elif isinstance(raw, (list, tuple)) and all(isinstance(item, str) for item in raw):
        items = raw
    else:
        raise ValueError("%s must be module names separated by commas, or a list of them, "
                         "not %r" % (label, raw))
    names = []  # type: List[str]
    for item in items:
        name = item.strip()
        if not name:
            continue
        if not _PLUGIN.match(name):
            raise ValueError("%s names %r, which is not a module name: write a plugin as "
                             "package.module or package.module:function" % (label, name))
        if name not in names:
            names.append(name)
    return ",".join(names) or None


def _load_plugins(values: Dict[str, Any], problems: List[str]) -> None:
    """Load the plugins the settings name, before the other settings are checked: a
    plugin may add what a setting names, such as a search engine under a short name. A
    plugin that cannot be loaded is a problem of the settings like any other."""
    if "plugins" not in values:
        return
    raw, where = values["plugins"]
    try:
        names = _plugins(raw, "plugins (%s)" % where)
    except ValueError:
        return  # said with the other settings, where the value is converted
    try:
        load_plugins(names or "")
    except PluginError as err:
        problems.append(str(err))


def _read_file(path: str, problems: List[str]) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as err:
        problems.append("the config file %s cannot be read: %s" % (path, err.strerror or err))
        return {}
    import yaml
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as err:
        problems.append("the config file %s is not valid YAML: %s"
                        % (path, " ".join(str(err).split())))
        return {}
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        problems.append("the config file %s must hold settings as `name: value` lines" % path)
        return {}
    return loaded


def default_web_dir() -> Optional[str]:
    """The `web/` folder next to `src/` in a source checkout, else the copy a wheel
    carries inside the package; None when neither holds an `index.html`."""
    from trailgrep.core.resources import shipped_dir
    candidate = shipped_dir("web")
    if candidate and os.path.isfile(os.path.join(candidate, "index.html")):
        return candidate
    return None


def load_config(env: Optional[Mapping[str, str]] = None, path: Optional[str] = None,
                overrides: Optional[Mapping[str, Any]] = None) -> Config:
    """Read and validate the settings. Raises `ConfigError` listing every problem.

    env: the environment (default `os.environ`). path: a YAML file; without it
    `TRAILGREP_CONFIG` names one, and no file at all is fine. overrides: values that win over
    both (command-line flags, tests).
    """
    env = os.environ if env is None else env
    problems = []  # type: List[str]
    values = {}  # type: Dict[str, Any]
    sources = {}  # type: Dict[str, str]

    path = path or (env.get("TRAILGREP_CONFIG") or "").strip() or None
    if path:
        loaded = _read_file(path, problems)
        for name in sorted(loaded, key=str):
            key = str(name).strip().lower().replace("-", "_")
            if key.startswith("trailgrep_"):
                key = key[len("trailgrep_"):]
            if key in _SECRET_NAMES or key in SECRET_SETTINGS:
                problems.append("%s does not belong in the config file; set TRAILGREP_%s in "
                                "the environment instead" % (name, key.upper()))
            elif key in ENVIRONMENT_ONLY:
                problems.append("%s cannot be set in the config file, because %s; set "
                                "TRAILGREP_%s in the environment instead"
                                % (name, ENVIRONMENT_ONLY[key], key.upper()))
            elif key not in SETTINGS:
                problems.append("unknown setting %r in %s; known settings: %s"
                                % (name, path, ", ".join(sorted(SETTINGS))))
            else:
                values[key] = (loaded[name], "config file")

    for name in SETTINGS:
        raw = env.get("TRAILGREP_" + name.upper())
        if raw is not None and str(raw).strip() != "":
            values[name] = (raw, "TRAILGREP_" + name.upper())
    for name, value in (overrides or {}).items():
        if name not in SETTINGS:
            problems.append("unknown setting %r; known settings: %s"
                            % (name, ", ".join(sorted(SETTINGS))))
        elif name in ENVIRONMENT_ONLY:
            # Repeating what the environment says changes nothing and is let through, so
            # that settings read from one `Config` can be given to the next.
            if value is not None and value != (values.get(name) or (
                    SETTINGS[name][1], None))[0]:
                problems.append("%s cannot be set here, because %s; set TRAILGREP_%s in the "
                                "environment instead"
                                % (name, ENVIRONMENT_ONLY[name], name.upper()))
        elif value is not None:
            values[name] = (value, "command line")

    _load_plugins(values, problems)
    typed = {}  # type: Dict[str, Any]
    for name, (kind, default, _) in SETTINGS.items():
        if name not in values:
            typed[name] = default
            sources[name] = "default"
            continue
        raw, where = values[name]
        sources[name] = where
        try:
            typed[name] = _convert(name, kind, raw, where)
        except ValueError as err:
            problems.append(str(err))
            typed[name] = default

    folder_engine = _keeps_a_folder(typed["engine"])
    if sources["engine_url"] == "default" and not folder_engine:
        # No address was given: the engine that was selected says where it usually is.
        try:
            typed["engine_url"] = _engine_address(typed["engine"]).rstrip("/")
        except ValueError as err:
            if not any(str(err) in problem for problem in problems):
                problems.append(str(err))
    elif sources["engine_url"] != "default":
        try:
            typed["engine_url"] = _engine_url(
                typed["engine_url"], folder_engine,
                "engine_url (%s)" % sources["engine_url"], typed["engine"])
        except ValueError as err:
            problem = str(err)
            if sources["engine"] == "default" and _served(typed["engine_url"]):
                # The address of a service and no engine named: what was meant is
                # that service, and the default engine is not one.
                problem += (". No engine is named, and the engine that is used then is "
                            "Trailgrep's own (chunk). To use the service at that address, "
                            "name its engine: TRAILGREP_ENGINE=quickwit")
            problems.append(problem)
            typed["engine_url"] = SETTINGS["engine_url"][1]

    notices = []  # type: List[str]
    if typed["data_dir"] is None:
        typed["data_dir"] = os.path.abspath(os.path.join(os.getcwd(), DEFAULT_DATA_DIR))
        legacy = os.path.abspath(os.path.join(os.getcwd(), LEGACY_DATA_DIR))
        if not os.path.exists(os.path.join(typed["data_dir"], "trailgrep.db")) \
                and os.path.isfile(os.path.join(legacy, "trailgrep.db")):
            notices.append(
                "Using the existing data directory %s. The default is now ./%s: set "
                "TRAILGREP_DATA_DIR=%s to keep this folder without this notice, or stop the "
                "server and rename the folder." % (legacy, DEFAULT_DATA_DIR, legacy))
            typed["data_dir"] = legacy
            sources["data_dir"] = "existing ./%s" % LEGACY_DATA_DIR
    if os.path.exists(typed["data_dir"]) and not os.path.isdir(typed["data_dir"]):
        problems.append("data_dir %s exists but is a file; choose a folder"
                        % typed["data_dir"])
    if folder_engine and sources["engine_url"] == "default":
        # An engine that keeps its own files keeps them with the rest of the data.
        typed["engine_url"] = os.path.join(typed["data_dir"], ENGINE_FOLDER)
    if bool(typed["tls_cert"]) != bool(typed["tls_key"]):
        problems.append("tls_%s is set but tls_%s is not; set both (TRAILGREP_TLS_CERT and "
                        "TRAILGREP_TLS_KEY) or neither" % (
                            ("cert", "key") if typed["tls_cert"] else ("key", "cert")))
    if typed["public_url"] is None:
        host, port = split_listen(typed["listen"])
        shown = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
        scheme = "https" if typed["tls_cert"] and typed["tls_key"] else "http"
        typed["public_url"] = "%s://%s:%d" % (
            scheme, "[%s]" % shown if ":" in shown else shown, port)
    if typed["objstore_url"] is None:
        typed["objstore_url"] = "file://" + os.path.join(typed["data_dir"], "objects")
    if typed["web_dir"] is None:
        typed["web_dir"] = default_web_dir()
    elif not os.path.isdir(typed["web_dir"]):
        problems.append("web_dir %s is not a folder; point it at the folder that holds "
                        "index.html, or remove the setting" % typed["web_dir"])
    if typed["query_max_scan"] > typed["query_max_scan_limit"]:
        problems.append("query_max_scan (%d) cannot be larger than query_max_scan_limit (%d)"
                        % (typed["query_max_scan"], typed["query_max_scan_limit"]))

    key = (env.get("TRAILGREP_ADMIN_API_KEY") or "").strip()
    if key and not _KEY.match(key):
        problems.append("TRAILGREP_ADMIN_API_KEY must be tgk_ followed by 32 lower-case hex "
                        "characters; make one with: python3 -c \"import secrets; "
                        "print('tgk_' + secrets.token_hex(16))\"")
    secret = env.get("TRAILGREP_SECRET_KEY")
    if secret is not None and secret.strip() and len(secret.strip()) < 16:
        problems.append("TRAILGREP_SECRET_KEY is too short; use at least 16 characters, for "
                        "example the output of: python3 -c \"import secrets; "
                        "print(secrets.token_urlsafe(32))\"")
    if problems:
        raise ConfigError(problems)
    held = {}  # type: Dict[str, str]
    for name in SECRET_SETTINGS:
        if typed.get(name):
            held[name] = typed[name]
            typed[name] = SET_MARK
    return Config(typed, sources, held, notices)


def from_mapping(values: Optional[Mapping[str, Any]] = None) -> Config:
    """Settings from a plain mapping, with defaults for the rest and no environment.
    For tests and for callers that build an `App` in process."""
    if isinstance(values, Config):
        return values
    return load_config(env={}, overrides=dict(values or {}))


def settings_markdown() -> str:
    """The settings as a Markdown table. The documentation embeds this output."""
    lines = ["| Variable | Default | Meaning |", "|---|---|---|"]
    for name, (_, default, description) in SETTINGS.items():
        shown = "" if default is None else ("true" if default is True else
                                            "false" if default is False else str(default))
        lines.append("| `TRAILGREP_%s` | %s | %s |" % (name.upper(), shown or "(derived)",
                                                   description))
    return "\n".join(lines)
