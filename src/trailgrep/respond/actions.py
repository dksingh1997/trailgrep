"""The action framework: what an action declares, and what it is given when it runs.

An action is a small object with a name, a risk (`low` or `high`), whether repeating it
is safe (`idempotent`), the parameters it takes and one method, `run(env)`. The same
`run` serves a real run and a dry run: `env.send(...)` records the request with secrets
masked and, in a dry run, stops there. So what a dry run shows is built by the very code
that would send it.

Templates use the alert template language of `trailgrep.sinks` with five names: `alert`,
`input`, `run`, `playbook` and `steps`. Step settings and secrets are never in that
scope. Unlike an alert message, a playbook template is strict: a placeholder with no
value for the run stops the step, unless it says `| default("...")` (see `strict.py`).

`steps.<step id>.<name>` is what an earlier step of the same run gave back: the key of
the ticket it opened, the security groups an instance had. An action lists the names it
gives back in `outputs`. In a dry run the earlier step has not run, so a name that is
only known afterwards reads as a stand-in that says so (`promised`).

An action that has a counterpart which takes its change back names it in `undo`.
"""

import re
from typing import Any, Callable, Dict, Iterable, List, Optional
from urllib.parse import quote

from trailgrep.sinks import escape
from trailgrep.sinks.errors import (PermanentTransportError, SinkError, TemplateError,
                                 TransportError, UrlNotAllowed)
from trailgrep.sinks.model import Request, Response
from trailgrep.sinks.redact import MASK, Redactor
from trailgrep.sinks.template import compile_template, render_plain, render_url, validate_template
from trailgrep.sinks.urlcheck import check_url
from trailgrep.store.kinds import is_secret_key
from trailgrep.store.secrets import is_marker, is_reference

from . import strict

__all__ = ["Action", "ActionError", "Env", "HIGH", "LOW", "Mask", "Param", "ParamError",
           "get_action", "list_actions", "register", "check_template", "check_url_template",
           "check_json", "check_leaf", "promised", "given", "SCOPE_NAMES"]

LOW, HIGH = "low", "high"
DEFAULT_TIMEOUT, MIN_TIMEOUT, MAX_TIMEOUT = 15, 1, 60
MAX_TEMPLATE_CHARS = 8000
MAX_SHOWN_BODY = 8192
USER_AGENT = "trailgrep-respond/1"
SCOPE_NAMES = strict.SCOPE_NAMES
_HOST = re.compile(r"^(?=.{1,253}\Z)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
                   r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_ACTIONS = {}  # type: Dict[str, "Action"]


class ParamError(ValueError):
    """A step setting is wrong. `field` is its path inside the step, such as `params.url`."""

    def __init__(self, message: str, field: Optional[str] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.field = field


class ActionError(Exception):
    """A step could not be carried out. `retryable` says whether the same request might
    work later; the engine still retries only an action that is idempotent."""

    def __init__(self, message: str, retryable: bool = False, status: Optional[int] = None):
        Exception.__init__(self, message)
        self.message = message
        self.retryable = retryable
        self.status = status


def check_template(source: Any, field: str, limit: int = MAX_TEMPLATE_CHARS) -> str:
    if not isinstance(source, str) or not source.strip():
        raise ParamError("%s must be text" % field, field)
    if len(source) > limit:
        raise ParamError("%s is longer than %d characters" % (field, limit), field)
    try:
        validate_template(source)
    except TemplateError as err:
        raise ParamError("%s is not a valid template: %s" % (field, err), field)
    return source


def _refusal(error: Exception) -> str:
    """The reason an address was refused. The check is shared with sinks and words its
    advice for them; here the setting it names belongs to the step."""
    return str(error).replace("on the sink", "on the step")


def check_url_template(source: Any, field: str, allow_private: bool = False,
                       allow_http: bool = False) -> str:
    """A URL whose scheme and host are plain text. A placeholder may only come after
    them, so alert data can fill in a path or a query value and never choose the host."""
    check_template(source, field)
    written = ""
    for node in compile_template(source).nodes:
        if node[0] == "text":
            written += node[1]
            continue
        if not escape.origin_is_fixed(written):
            raise ParamError(
                "%s: a placeholder may appear only after the host; write the scheme and the "
                "host as plain text, for example https://hooks.example.com/run/{{ alert.id }}"
                % field, field)
        break
    try:
        check_url(written.strip(), allow_private, allow_http, what="address")
    except UrlNotAllowed as err:
        raise ParamError("%s: %s" % (field, _refusal(err)), field)
    return source


def check_leaf(key: str, item: Any, field: str) -> Any:
    """One named value inside a map or a JSON body. A name that looks like a secret
    (`Authorization`, `api_key`) holds a secret: the store encrypts it and it is sent as
    it is. Any other text is a template."""
    if is_secret_key(key):
        if is_marker(item) or (isinstance(item, str) and item.strip()):
            return item
        raise ParamError("%s is named like a secret, so it must be text" % field, field)
    if is_marker(item):
        raise ParamError("%s is not a secret, so it cannot be kept as stored; send its value"
                         % field, field)
    if isinstance(item, (int, float)) and not isinstance(item, bool):
        return str(item)
    return check_template(item, field)


def check_json(value: Any, field: str, depth: int = 0) -> Any:
    """A JSON value whose texts are templates. Numbers, booleans and null stay as they are."""
    if depth > 8:
        raise ParamError("%s is nested too deeply" % field, field)
    if isinstance(value, dict):
        if len(value) > 100 or not all(isinstance(key, str) for key in value):
            raise ParamError("%s must be an object with text names" % field, field)
        out = {}
        for key, item in value.items():
            where = "%s.%s" % (field, key)
            if is_secret_key(key) or (isinstance(item, str) and item.strip()):
                out[key] = check_leaf(key, item, where)
            else:
                out[key] = check_json(item, where, depth + 1)
        return out
    if isinstance(value, list):
        if len(value) > 100:
            raise ParamError("%s has more than 100 items" % field, field)
        return [check_json(item, "%s.%d" % (field, index), depth + 1)
                if not (isinstance(item, str) and item.strip())
                else check_template(item, "%s.%d" % (field, index))
                for index, item in enumerate(value)]
    if is_marker(value):
        raise ParamError("%s is not a secret, so it cannot be kept as stored" % field, field)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    raise ParamError("%s is not a JSON value" % field, field)


class Param(object):
    """One setting of an action.

    kind: `text` (fixed text), `host` (a host name), `template`, `secret`, `bool`, `int`,
    `choice`, `map` (name to template), `json` (a JSON value whose texts are templates)
    or `strings`.
    """

    __slots__ = ("name", "kind", "required", "help", "choices", "default", "minimum", "maximum")

    def __init__(self, name: str, kind: str = "text", required: bool = False, help: str = "",
                 choices: Optional[Iterable[str]] = None, default: Any = None,
                 minimum: Optional[int] = None, maximum: Optional[int] = None):
        self.name, self.kind, self.required, self.help = name, kind, required, help
        self.choices = tuple(choices) if choices is not None else None
        self.default, self.minimum, self.maximum = default, minimum, maximum

    @property
    def secret(self) -> bool:
        return self.kind == "secret"

    def to_dict(self) -> Dict[str, Any]:
        out = {"name": self.name, "kind": self.kind, "required": self.required,
               "secret": self.secret, "help": self.help}  # type: Dict[str, Any]
        if self.choices is not None:
            out["choices"] = list(self.choices)
        if self.default is not None:
            out["default"] = self.default
        return out

    def clean(self, value: Any, field: str) -> Any:
        kind = self.kind
        if kind == "secret":
            if is_marker(value):
                return value
            if not isinstance(value, str) or not value.strip():
                raise ParamError("%s must be the secret as text, or a reference such as "
                                 "env:TRAILGREP_SECRET_NAME" % field, field)
            return value if is_reference(value) else value.strip()
        if is_marker(value):
            raise ParamError("%s is not a secret setting, so it cannot be kept as stored; "
                             "send its value" % field, field)
        if kind == "template":
            return check_template(value, field)
        if kind in ("text", "host"):
            if not isinstance(value, str) or not value.strip() or len(value) > 500 \
                    or _CONTROL.search(value):
                raise ParamError("%s must be a short line of text" % field, field)
            value = value.strip()
            if "{{" in value or "{%" in value:
                raise ParamError("%s is fixed text and cannot hold a placeholder" % field, field)
            if kind == "host":
                value = value.lower()
                if not _HOST.match(value):
                    raise ParamError("%s must be a host name such as example.okta.com, "
                                     "without https:// and without a path" % field, field)
            return value
        if kind == "bool":
            if not isinstance(value, bool):
                raise ParamError("%s must be true or false" % field, field)
            return value
        if kind == "int":
            if isinstance(value, bool) or not isinstance(value, int) \
                    or (self.minimum is not None and value < self.minimum) \
                    or (self.maximum is not None and value > self.maximum):
                raise ParamError("%s must be a whole number from %s to %s"
                                 % (field, self.minimum, self.maximum), field)
            return value
        if kind == "choice":
            if value not in (self.choices or ()):
                raise ParamError("%s must be one of: %s"
                                 % (field, ", ".join(self.choices or ())), field)
            return value
        if kind == "strings":
            if not isinstance(value, list) or len(value) > 50 or not all(
                    isinstance(item, str) and item.strip() and len(item) <= 200 for item in value):
                raise ParamError("%s must be a list of short texts" % field, field)
            return [item.strip() for item in value]
        if kind == "map":
            if not isinstance(value, dict) or not value or len(value) > 50:
                raise ParamError("%s must be a map of name to value" % field, field)
            out = {}
            for key, item in value.items():
                if not isinstance(key, str) or not key.strip() or len(key) > 200:
                    raise ParamError("%s has a name that is not text" % field, field)
                out[key] = check_leaf(key, item, "%s.%s" % (field, key))
            return out
        if kind == "json":
            return check_json(value, field)
        raise ParamError("%s has an unknown kind" % field, field)


class Action(object):
    """One kind of step. Subclasses set the class attributes and implement `run`."""

    name = ""
    label = ""
    risk = LOW
    idempotent = False
    about = ""
    needs_alert = False
    params = ()   # type: tuple
    binding = ()  # type: tuple  # settings that say where the step's secrets are sent
    undo = None   # type: Optional[str]  # the action that takes this one's change back
    outputs = ()  # type: tuple  # names in the result a later step may read as steps.<id>.<name>

    def param(self, name: str) -> Optional[Param]:
        for item in self.params:
            if item.name == name:
                return item
        return None

    def check(self, params: Any, field: str = "params") -> Dict[str, Any]:
        """The settings in a clean form. Raises ParamError naming what is wrong."""
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise ParamError("%s must be a map of settings" % field, field)
        known = [item.name for item in self.params]
        for key in params:
            if key not in known:
                raise ParamError("%s is not a setting of %s; it takes: %s"
                                 % (key, self.name, ", ".join(known) or "nothing"),
                                 "%s.%s" % (field, key))
        out = {}  # type: Dict[str, Any]
        for item in self.params:
            value = params.get(item.name)
            if value is None or value == "":
                if item.required:
                    raise ParamError("%s needs %s%s" % (self.name, item.name,
                                                       ": " + item.help if item.help else ""),
                                     "%s.%s" % (field, item.name))
                continue
            out[item.name] = item.clean(value, "%s.%s" % (field, item.name))
        self.extra(out, field)
        return out

    def extra(self, params: Dict[str, Any], field: str) -> None:
        """Checks that involve more than one setting."""

    def is_idempotent(self, params: Dict[str, Any]) -> bool:
        return self.idempotent

    def run(self, env: "Env") -> Dict[str, Any]:
        raise NotImplementedError

    def describe(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label, "risk": self.risk,
                "requires_approval": self.risk == HIGH, "idempotent": self.idempotent,
                "about": self.about, "needs_alert": self.needs_alert,
                "undo": self.undo, "outputs": list(self.outputs),
                "params": [item.to_dict() for item in self.params]}


def promised(action: Action, step_id: str, detail: Any = None) -> Dict[str, Any]:
    """What a later step reads as `steps.<step_id>` before this step has run: the
    values a dry run already knows, and for every other output a stand-in that says the
    value is known only once the step has run."""
    known = detail if isinstance(detail, dict) else {}
    out = {}  # type: Dict[str, Any]
    for name in action.outputs:
        value = known.get(name)
        out[name] = value if value not in (None, "", [], {}) else (
            "(%s of step %s, known once it has run)" % (name, step_id))
    return out


def given(detail: Any) -> Dict[str, Any]:
    """What a later step reads as `steps.<step id>` once this step has succeeded: what it
    kept, without the names that hold nothing. A step can succeed and still have no
    address to give (the service returned none); a template that reads it is then
    stopped like any other placeholder with no value, and is not filled with nothing."""
    known = detail if isinstance(detail, dict) else {}
    return {name: value for name, value in known.items() if value not in (None, "", [], {})}


def register(action: Action) -> Action:
    for item in action.params:
        if item.secret and not is_secret_key(item.name):
            raise ValueError("%s.%s would be stored in clear: rename it so the store "
                             "encrypts it" % (action.name, item.name))
    _ACTIONS[action.name] = action
    return action


def get_action(name: Any) -> Action:
    found = _ACTIONS.get(name) if isinstance(name, str) else None
    if found is None:
        raise ParamError("%r is not an action. Known actions: %s"
                         % (name, ", ".join(sorted(_ACTIONS))), "action")
    return found


def list_actions() -> List[Action]:
    return [_ACTIONS[name] for name in sorted(_ACTIONS)]


class Mask(object):
    """Hides secrets in anything that is shown, stored or logged.

    `text` replaces the step's own secret values (also in their URL-quoted and base64
    forms) and anything shaped like a credential. `known` replaces only the step's own
    secret values; it is for the one-line summary, which names the target of the action
    and must stay readable.
    """

    def __init__(self, secrets: Iterable[Any] = ()):
        self._secrets = [item for item in secrets if isinstance(item, str) and len(item) >= 4]
        self._redactor = Redactor(self._secrets)

    def add(self, *secrets: Any) -> None:
        self._secrets.extend(item for item in secrets if isinstance(item, str) and len(item) >= 4)
        self._redactor = Redactor(self._secrets)

    def text(self, value: Any) -> str:
        return self._redactor.text(value)

    def known(self, value: Any) -> str:
        text = value if isinstance(value, str) else str(value)
        for secret in sorted(self._secrets, key=len, reverse=True):
            for form in (secret, quote(secret, safe="")):
                text = text.replace(form, MASK)
        return text

    def value(self, item: Any) -> Any:
        return self._redactor.value(item)

    def snippet(self, body: Any, limit: int = 300) -> str:
        return self._redactor.snippet(body, limit)

    def request(self, request: Request) -> Dict[str, Any]:
        """A request as it is shown: every header and the whole body, secrets masked."""
        body = bytes(request.body or b"")
        text = self.text(body[:MAX_SHOWN_BODY].decode("utf-8", "replace"))
        url = self.text(request.url)
        if url == MASK:  # the whole address is a secret, as with a chat webhook: keep the host
            url = self._redactor.url(request.url, secret=True)
        shown = {"method": request.method, "url": url,
                 "headers": self._redactor.headers(request.headers), "body": text,
                 "body_bytes": len(body)}  # type: Dict[str, Any]
        if request.kind != "http":
            shown["kind"] = request.kind
        if len(body) > MAX_SHOWN_BODY:
            shown["truncated"] = True
        return shown


class Env(object):
    """What an action is given: its settings (secrets in clear), the template scope, and
    the only way to send anything.

    Two times. `now` is the clock at this attempt: what a signature or a freshness
    header needs. `started` is the moment the step was first started in its run, and it
    is the same for every attempt, also for the one a restarted server makes days
    later. A time that is part of what the step asks for (revoke the sessions issued
    before ...) is taken from `started`, so that a repeat asks for the same thing as
    the first attempt and not for more. In a dry run the two are equal."""

    def __init__(self, app: Any, params: Dict[str, Any], scope: Dict[str, Any],
                 transport: Optional[Callable[[Request], Response]], dry: bool = False,
                 timeout: float = DEFAULT_TIMEOUT, key: str = "", actor: Any = None,
                 now: float = 0.0, secrets: Iterable[Any] = (),
                 sleep: Optional[Callable[[float], Any]] = None,
                 started: Optional[float] = None):
        self.app, self.params, self.scope = app, params, scope
        self.transport, self.dry, self.timeout = transport, dry, float(timeout)
        self.key, self.actor, self.now, self.sleep = key, actor, now, sleep
        self.started = now if started is None else float(started)
        self.mask = Mask(secrets)
        self.requests = []  # type: List[Dict[str, Any]]
        self.summary = ""

    @property
    def alert(self) -> Optional[Dict[str, Any]]:
        found = self.scope.get("alert")
        return found if isinstance(found, dict) and found.get("id") else None

    def _strict(self, template: str, what: str) -> None:
        """Stop the step when a placeholder it would print has no value for this run. A
        response step must never be built around an empty name."""
        try:
            strict.check(template, self.scope)
        except strict.Unresolved as err:
            raise ActionError("%s cannot be filled in: %s." % (what, err.message))

    def render(self, template: str, what: str = "a setting") -> str:
        try:
            self._strict(template, what)
            return render_plain(template, self.scope).strip()
        except TemplateError as err:
            raise ActionError("The template of %s could not be rendered: %s." % (what, err))

    def text(self, name: str, default: str = "", limit: int = 4000) -> str:
        """The rendered value of the template setting `name`."""
        template = self.params.get(name)
        if template is None:
            return default
        return self.render(str(template), name)[:limit]

    def need(self, name: str, limit: int = 256) -> str:
        """Like `text`, for a value the step cannot do without, such as the user to
        suspend. An empty result stops the step: it must never act on nothing."""
        value = self.text(name, limit=limit + 1)
        if not value or len(value) > limit or _CONTROL.search(value):
            raise ActionError("`%s` is empty or not usable for this run. Its template is %r; "
                              "check that the alert or the input has that value."
                              % (name, self.params.get(name)))
        return value

    def segment(self, name: str) -> str:
        """`need(name)`, percent-encoded so that it stays one path segment of a URL."""
        value = self.need(name)
        if value in (".", ".."):
            raise ActionError("`%s` is %r, which is not a usable identifier." % (name, value))
        return quote(value, safe="")

    def url(self, name: str) -> str:
        """The rendered URL of the setting `name`; data from the scope is percent-encoded
        and never allowed to choose the host."""
        try:
            self._strict(str(self.params.get(name) or ""), name)
            found = render_url(str(self.params.get(name) or ""), self.scope)
        except TemplateError as err:
            raise ActionError("The template of %s could not be rendered: %s." % (name, err))
        if not found:
            raise ActionError("`%s` did not render to an https address with a fixed host."
                              % name)
        return found

    def send(self, method: str, url: str, headers: Optional[Dict[str, str]] = None,
             body: bytes = b"", ok: Optional[Iterable[int]] = None, what: str = "The service",
             allow_private: bool = False, allow_http: bool = False) -> Optional[Response]:
        """Send one HTTP request through the transport. Returns the response, or None in
        a dry run, where the request is only recorded. Raises ActionError when the
        address is refused, the request fails, or the answer is not a success."""
        try:
            check_url(url, allow_private, allow_http, what="address")
        except UrlNotAllowed as err:
            raise ActionError("Nothing was sent: %s." % _refusal(err))
        request = Request(method=method, url=url, headers=dict(headers or {}), body=body,
                          timeout=self.timeout, meta={"allow_private": allow_private})
        shown = self.mask.request(request)
        shown["sent"] = False
        self.requests.append(shown)
        if self.dry:
            return None
        if self.transport is None:
            raise ActionError("Nothing was sent: no transport is configured.")
        try:
            shown["sent"] = True
            response = self.transport(request)
        except PermanentTransportError as err:
            raise ActionError("%s could not be reached: %s." % (what, self.mask.text(str(err))))
        except TransportError as err:
            raise ActionError("%s could not be reached within %d seconds or the connection "
                              "failed: %s." % (what, int(self.timeout),
                                               self.mask.text(str(err))), retryable=True)
        except SinkError as err:
            raise ActionError("Nothing was sent: %s." % self.mask.text(str(err)))
        except Exception as err:  # noqa: BLE001 - a transport fault must not escape a step
            raise ActionError("%s could not be reached (%s)." % (what, type(err).__name__))
        status = int(response.status)
        shown["status"] = status
        if not (status in tuple(ok) if ok is not None else 200 <= status < 300):
            raise ActionError("%s answered %d: %s" % (
                what, status, self.mask.snippet(response.body) or "no details"),
                retryable=status in (408, 429) or status >= 500, status=status)
        return response
