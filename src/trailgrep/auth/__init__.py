"""Authentication, API keys, roles and permissions, single sign-on and SCIM.

    from trailgrep.store import Store
    from trailgrep.auth import Auth

    auth = Auth(Store(path))
    principal = auth.authenticate(authorization="Bearer tgk_...")
    auth.access.authorize(principal, "rules:write")
    indexes, filters, masked = auth.access.data_scope(principal)

Nothing here opens a socket. Single sign-on and SCIM take an injected transport and
plain request values, so the API server mounts them and tests call them directly.
"""

from .errors import (AccountLocked, AuthError, CredentialsHeld, CsrfError, Forbidden,
                     MfaRequired, MfaUnavailable, SsoError, TokenError, Unauthenticated,
                     UnknownPermission, WeakPassword)
from .passwords import hash_password, needs_rehash, password_policy, verify_password
from .permissions import (BUILTIN_ROLES, CATALOGUE, KIND_PERMISSIONS, PERMISSIONS,
                          catalogue, catalogue_markdown)
from .rbac import Access, AccessControl, Principal
from .scope import DataScope, Grant, IndexScope
from .service import Auth

__all__ = [
    "Auth", "AccessControl", "Access", "Principal", "DataScope", "IndexScope", "Grant",
    "CATALOGUE", "PERMISSIONS", "BUILTIN_ROLES", "KIND_PERMISSIONS", "catalogue",
    "catalogue_markdown", "hash_password", "verify_password", "needs_rehash",
    "password_policy", "AuthError", "Unauthenticated", "AccountLocked", "Forbidden",
    "UnknownPermission", "CsrfError", "WeakPassword", "TokenError", "SsoError",
    "MfaRequired", "MfaUnavailable", "CredentialsHeld",
]
