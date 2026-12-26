"""Authentication settings, kept in the store as the setting named `auth`.

    store.set_setting("auth", {"lockout_threshold": 10}, actor=principal)

Any key left out keeps its default. Values outside the allowed range are refused when the
setting is written, so a typo cannot weaken sign-in.
"""

from typing import Any, Dict, Mapping, Optional, Tuple

MIN_PASSWORD_ITERATIONS = 600000

# name: (default, minimum, maximum). Booleans have no range.
LIMITS = {
    "password_min_length": (12, 8, 128),
    "password_iterations": (MIN_PASSWORD_ITERATIONS, MIN_PASSWORD_ITERATIONS, 10000000),
    "lockout_threshold": (5, 1, 100),
    "lockout_seconds": (900, 1, 86400),
    "session_ttl_seconds": (12 * 3600, 300, 30 * 86400),
    "session_idle_seconds": (3600, 60, 30 * 86400),
    "api_key_max_days": (0, 0, 3650),
}  # type: Dict[str, Tuple[int, int, int]]
FLAGS = {
    "self_service_keys": True,
    "password_login": True,
}  # type: Dict[str, bool]

# Two-step sign-in, the password policy and session housekeeping. They are kept apart from
# the tables above only so that `settings_markdown()` keeps printing the table the
# authentication page embeds; `sign_in_security_markdown()` prints these.
MORE_LIMITS = {
    "mfa_challenge_seconds": (300, 60, 900),
    "mfa_challenge_attempts": (5, 1, 20),
}  # type: Dict[str, Tuple[int, int, int]]
MORE_FLAGS = {
    "keys_for_other_people": True,
    "require_mfa": False,
    "password_reject_common": True,
    "password_reject_username": True,
}  # type: Dict[str, bool]

DESCRIPTIONS = {
    "password_min_length": "Shortest password accepted",
    "password_iterations": "PBKDF2 rounds for new password hashes",
    "lockout_threshold": "Failed sign-ins in a row before the account locks",
    "lockout_seconds": "How long a locked account stays locked",
    "session_ttl_seconds": "Longest life of a session, whatever the activity",
    "session_idle_seconds": "A session ends after this long without a request",
    "api_key_max_days": "Longest life of a new API key in days; 0 means no limit",
    "self_service_keys": "Signed-in users may create and revoke their own API keys",
    "password_login": "Allow sign-in with a password (turn off to require single sign-on)",
    "mfa_challenge_seconds": "How long a sign-in may wait for its second step",
    "mfa_challenge_attempts": "Wrong codes accepted in one sign-in before it must start over",
    "require_mfa": "Everyone who signs in with a password must use two-step sign-in",
    "keys_for_other_people": "Holders of keys:manage may create an API key for another "
                             "person; a key for a service account is always allowed",
    "password_reject_common": "Refuse passwords from the built-in list of common ones",
    "password_reject_username": "Refuse passwords that contain the user name",
}


def settings_problem(value: Any) -> Optional[Tuple[str, str]]:
    """(key, message) for the first fault in an `auth` setting value, or None."""
    if not isinstance(value, Mapping):
        return ("", "the auth setting must be an object")
    limits, flags = all_limits(), all_flags()
    for key, item in value.items():
        if key in flags:
            if not isinstance(item, bool):
                return (key, "%s must be true or false" % key)
        elif key in limits:
            _, low, high = limits[key]
            if isinstance(item, bool) or not isinstance(item, int) or not low <= item <= high:
                return (key, "%s must be a whole number from %d to %d" % (key, low, high))
        else:
            return (key, "unknown auth setting %r; known settings: %s"
                    % (key, ", ".join(sorted(list(limits) + list(flags)))))
    ttl = value.get("session_ttl_seconds", LIMITS["session_ttl_seconds"][0])
    idle = value.get("session_idle_seconds", LIMITS["session_idle_seconds"][0])
    if idle > ttl:
        return ("session_idle_seconds", "session_idle_seconds cannot exceed "
                                        "session_ttl_seconds")
    return None


def all_limits() -> Dict[str, Tuple[int, int, int]]:
    """Every numeric setting: name -> (default, minimum, maximum)."""
    merged = dict(LIMITS)
    merged.update(MORE_LIMITS)
    return merged


def all_flags() -> Dict[str, bool]:
    """Every true-or-false setting: name -> default."""
    merged = dict(FLAGS)
    merged.update(MORE_FLAGS)
    return merged


def defaults() -> Dict[str, Any]:
    values = {key: limit[0] for key, limit in all_limits().items()}  # type: Dict[str, Any]
    values.update(all_flags())
    return values


def load(store: Any, overrides: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Defaults, then the stored `auth` setting, then explicit overrides (tests only)."""
    values = defaults()
    stored = store.get_setting("auth", None)
    if isinstance(stored, Mapping):
        values.update({key: item for key, item in stored.items() if key in values})
    if overrides:
        values.update(overrides)
    return values


def _table(limits: Mapping[str, Tuple[int, int, int]], flags: Mapping[str, bool]) -> str:
    lines = ["| Setting | Default | Allowed | Meaning |", "|---|---|---|---|"]
    for key, (default, low, high) in limits.items():
        lines.append("| `%s` | %s | %s to %s | %s |"
                     % (key, format(default, ","), format(low, ","), format(high, ","),
                        DESCRIPTIONS[key]))
    for key, default in flags.items():
        lines.append("| `%s` | %s | true or false | %s |"
                     % (key, "true" if default else "false", DESCRIPTIONS[key]))
    return "\n".join(lines)


def settings_markdown() -> str:
    """The settings as a Markdown table. The documentation embeds this output."""
    return _table(LIMITS, FLAGS)


def sign_in_security_markdown() -> str:
    """The two-step sign-in, password policy and session settings as a Markdown table,
    for the two-step sign-in page."""
    limits = {key: LIMITS[key] for key in ("password_min_length", "session_ttl_seconds",
                                           "session_idle_seconds")}
    limits.update(MORE_LIMITS)
    return _table(limits, MORE_FLAGS)
