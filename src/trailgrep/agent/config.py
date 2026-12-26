"""Configuration of the AI analyst, read from the environment.

    TRAILGREP_AGENT_BACKEND          messages (default) or managed
    TRAILGREP_AGENT_MODEL            default claude-opus-5-6
    TRAILGREP_AGENT_EFFORT           low, medium (default), high, xhigh or max
    TRAILGREP_AGENT_MAX_STEPS        model calls per run, default 20
    TRAILGREP_AGENT_MAX_TOKENS       input plus output tokens per run, default 400000
    TRAILGREP_AGENT_MAX_SECONDS      wall time per run, default 300
    TRAILGREP_AGENT_FALLBACKS        default (default) or off: server-side refusal fallbacks
    TRAILGREP_AGENT_CREDENTIALS      set to `profile` when the SDK finds credentials itself
                                  (`ant auth login`, workload identity) and no key
                                  variable is set
    ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN   the credential, read by the SDK

    Managed backend only:
    TRAILGREP_AGENT_ID, TRAILGREP_AGENT_ENVIRONMENT_ID, TRAILGREP_AGENT_VAULT_ID
    TRAILGREP_AGENT_BUDGET_CENTS     spend cap per session in US cents, default 200
    TRAILGREP_AGENT_ASYNC_TOOLS      on (default) or off

The analyst is configured when a credential is present, the SDK is installed and, for
the managed backend, the three ids are set. Nothing calls a model otherwise.
"""

import importlib.util
import os
from typing import Any, Dict, Mapping, Optional

__all__ = ["AgentConfig", "DEFAULT_MODEL", "BACKENDS", "EFFORTS", "INSTALL_HINT"]

DEFAULT_MODEL = "claude-opus-5-6"
BACKENDS = ("messages", "managed")
EFFORTS = ("low", "medium", "high", "xhigh", "max")
INSTALL_HINT = ("The AI analyst needs the Python package `anthropic`, which is not installed. "
                "Install it with `pip install anthropic` and restart the server. The rest of "
                "Trailgrep works without it.")
_CREDENTIAL_VARIABLES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
_OFF = ("0", "off", "false", "no", "none")


def _number(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = (env.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError("%s must be a whole number, not %r" % (name, raw))
    if not low <= value <= high:
        raise ValueError("%s must be between %d and %d" % (name, low, high))
    return value


def sdk_installed() -> bool:
    try:
        return importlib.util.find_spec("anthropic") is not None
    except (ImportError, ValueError):
        return False


class AgentConfig(object):
    """Settings of the analyst. Build one with `from_env`."""

    def __init__(self, backend: str = "messages", model: str = DEFAULT_MODEL,
                 effort: str = "medium", max_steps: int = 20, max_tokens: int = 400000,
                 max_seconds: int = 300, max_output_tokens: int = 16000,
                 fallbacks: bool = True, credential: Optional[str] = None,
                 agent_id: Optional[str] = None, environment_id: Optional[str] = None,
                 vault_id: Optional[str] = None, budget_cents: int = 200,
                 async_tools: bool = True, sdk_present: Optional[bool] = None,
                 problem: Optional[str] = None):
        self.backend = backend
        self.model = model
        self.effort = effort
        self.max_steps = max_steps
        self.max_tokens = max_tokens
        self.max_seconds = max_seconds
        self.max_output_tokens = max_output_tokens
        self.fallbacks = fallbacks
        #: Where the credential comes from: a variable name, "profile", or None.
        self.credential = credential
        self.agent_id = agent_id
        self.environment_id = environment_id
        self.vault_id = vault_id
        self.budget_cents = budget_cents
        self.async_tools = async_tools
        self.sdk_present = sdk_installed() if sdk_present is None else bool(sdk_present)
        #: A setting that could not be read; the analyst stays off until it is fixed.
        self.problem = problem

    @classmethod
    def from_env(cls, environ: Optional[Mapping[str, str]] = None,
                 sdk_present: Optional[bool] = None) -> "AgentConfig":
        env = os.environ if environ is None else environ
        credential = None
        for name in _CREDENTIAL_VARIABLES:
            if (env.get(name) or "").strip():
                credential = name
                break
        if credential is None and (env.get("TRAILGREP_AGENT_CREDENTIALS") or "").strip().lower() \
                == "profile":
            credential = "profile"
        problem = None
        backend = (env.get("TRAILGREP_AGENT_BACKEND") or "messages").strip().lower()
        effort = (env.get("TRAILGREP_AGENT_EFFORT") or "medium").strip().lower()
        numbers = {"max_steps": 20, "max_tokens": 400000, "max_seconds": 300,
                   "budget_cents": 200}
        try:
            if backend not in BACKENDS:
                raise ValueError("TRAILGREP_AGENT_BACKEND must be messages or managed, not %r"
                                 % backend)
            if effort not in EFFORTS:
                raise ValueError("TRAILGREP_AGENT_EFFORT must be one of %s" % ", ".join(EFFORTS))
            numbers["max_steps"] = _number(env, "TRAILGREP_AGENT_MAX_STEPS", 20, 1, 200)
            numbers["max_tokens"] = _number(env, "TRAILGREP_AGENT_MAX_TOKENS", 400000, 1000,
                                            20000000)
            numbers["max_seconds"] = _number(env, "TRAILGREP_AGENT_MAX_SECONDS", 300, 5, 3600)
            numbers["budget_cents"] = _number(env, "TRAILGREP_AGENT_BUDGET_CENTS", 200, 1, 100000)
        except ValueError as err:
            problem = str(err)
            backend = backend if backend in BACKENDS else "messages"
            effort = effort if effort in EFFORTS else "medium"
        return cls(
            backend=backend,
            model=(env.get("TRAILGREP_AGENT_MODEL") or DEFAULT_MODEL).strip(),
            effort=effort, max_steps=numbers["max_steps"], max_tokens=numbers["max_tokens"],
            max_seconds=numbers["max_seconds"],
            fallbacks=(env.get("TRAILGREP_AGENT_FALLBACKS") or "default").strip().lower()
            not in _OFF,
            credential=credential,
            agent_id=(env.get("TRAILGREP_AGENT_ID") or "").strip() or None,
            environment_id=(env.get("TRAILGREP_AGENT_ENVIRONMENT_ID") or "").strip() or None,
            vault_id=(env.get("TRAILGREP_AGENT_VAULT_ID") or "").strip() or None,
            budget_cents=numbers["budget_cents"],
            async_tools=(env.get("TRAILGREP_AGENT_ASYNC_TOOLS") or "on").strip().lower()
            not in _OFF,
            sdk_present=sdk_present, problem=problem)

    def reason(self) -> Optional[str]:
        """Why the analyst cannot run, or None when it can."""
        if self.problem:
            return "A setting is not valid: %s." % self.problem
        if self.credential is None:
            return ("No API credential is configured. Set ANTHROPIC_API_KEY for the server, "
                    "or sign in with `ant auth login` and set TRAILGREP_AGENT_CREDENTIALS=profile. "
                    "Until then no model is called and everything else works.")
        if not self.sdk_present:
            return INSTALL_HINT
        if self.backend == "managed":
            missing = [name for name, value in (
                ("TRAILGREP_AGENT_ID", self.agent_id),
                ("TRAILGREP_AGENT_ENVIRONMENT_ID", self.environment_id),
                ("TRAILGREP_AGENT_VAULT_ID", self.vault_id)) if not value]
            if missing:
                return ("The managed backend needs %s. Apply the recipe in "
                        "src/trailgrep/agent/recipe and set the ids it prints."
                        % " and ".join(missing))
        return None

    @property
    def configured(self) -> bool:
        return self.reason() is None

    def status(self) -> Dict[str, Any]:
        """What `GET /v1/agent/status` returns. It never includes the credential."""
        reason = self.reason()
        out = {
            "configured": reason is None,
            "reason": reason or "Ready.",
            "backend": self.backend,
            "model": self.model,
            "effort": self.effort,
            "credential": self.credential,
            "sdk_installed": self.sdk_present,
            "fallbacks": "default" if self.fallbacks else "off",
            "limits": {"max_steps": self.max_steps, "max_tokens": self.max_tokens,
                       "max_seconds": self.max_seconds},
        }  # type: Dict[str, Any]
        if self.backend == "managed":
            out["managed"] = {"agent_id": self.agent_id,
                              "environment_id": self.environment_id,
                              "vault_id": self.vault_id, "budget_cents": self.budget_cents,
                              "async_tools": self.async_tools}
        return out
