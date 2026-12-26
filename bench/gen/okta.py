"""Synthetic Okta System Log events.

`event` builds one event in the shape of the System Log API. `OktaSource` fills a file
with ordinary activity: people signing in with a second factor and opening apps,
administrators managing users, service clients fetching tokens, provisioning jobs, and a
trickle of failed logins from the internet. The attack scenarios reuse `event` and the
context helpers.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Partition, Sink, Unit, employee_network, place_of
from .rhythm import Rhythm, TimeSampler
from .rng import (
    Weighted,
    between,
    pick,
    rand_b62,
    rand_hex,
    rand_uuid,
    stable_b62,
    stable_hex,
    stable_uuid,
)
from .timefmt import Clock, HOUR_MS, hour_of_week
from .world import DOMAIN, Employee, OktaApp, Place, World, ipv4

TYPE_ID = "okta:system"

# event type -> (display message, legacy event type or None, severity)
MESSAGES = {
    "user.session.start": ("User login to Okta", "core.user_auth.login_success", "INFO"),
    "user.session.end": ("User logout from Okta", "core.user_auth.logout_success", "INFO"),
    "policy.evaluate_sign_on": ("Evaluation of sign-on policy", None, "INFO"),
    "user.authentication.auth_via_mfa": (
        "Authentication of user via MFA",
        "core.user.factor.attempt_success",
        "INFO",
    ),
    "user.authentication.verify": ("Verify user identity", None, "INFO"),
    "system.push.send_factor_verify_push": (
        "A push was sent to a user for verification",
        None,
        "INFO",
    ),
    "user.mfa.okta_verify.deny_push": (
        "User rejected Okta push verify",
        "core.user.factor.attempt_fail",
        "INFO",
    ),
    "user.authentication.sso": ("User single sign on to app", "app.auth.sso", "INFO"),
    "app.oauth2.authorize.code": ("OAuth2 authorization code request", None, "INFO"),
    "app.oauth2.token.grant.id_token": ("OIDC id token is granted", None, "INFO"),
    "app.oauth2.token.grant.access_token": ("OAuth2 access token is granted", None, "INFO"),
    "app.oauth2.token.grant.refresh_token": ("OAuth2 refresh token is granted", None, "INFO"),
    "app.oauth2.as.token.grant.access_token": ("OAuth2 access token is granted", None, "INFO"),
    "app.oauth2.as.authorize.code": ("OAuth2 authorization code request", None, "INFO"),
    "user.account.lock": ("Max sign in attempts exceeded", "core.user_auth.account_locked", "WARN"),
    "user.account.privilege.grant": (
        "Grant user privilege",
        "core.user.admin_privilege.granted",
        "INFO",
    ),
    "user.session.access_admin_app": (
        "User accessing Okta admin app",
        "app.admin.sso.login.success",
        "INFO",
    ),
    "system.api_token.create": ("Create API token", "api.token.create", "INFO"),
    "security.threat.detected": ("Request from suspicious actor", None, "WARN"),
    "security.request.blocked": (
        "Request blocked due to block list rule",
        "core.user_auth.login_denied",
        "WARN",
    ),
}

# The long tail of self-service events a person causes: (event type, message, weight).
SELF_SERVICE = (
    ("user.session.end", "User logout from Okta", 30),
    ("user.account.update_profile", "Update user profile for Okta", 8),
    ("user.account.update_password", "User update password for Okta", 5),
    ("user.account.reset_password", "User reset password for Okta (by admin)", 1.5),
    ("user.mfa.factor.activate", "Activate factor or authenticator enrollment for user", 2),
    ("user.mfa.factor.update", "Update factor for user", 1.5),
    ("user.mfa.factor.deactivate", "Reset factor or authenticator enrollment for user", 0.4),
    ("device.enrollment.create", "Device enrolled", 1),
    ("device.lifecycle.activate", "Activate device", 0.6),
    ("user.authentication.authenticate", "Authenticate user with AD agent", 3),
    ("user.authentication.auth_via_IDP", "Authenticate user via IDP", 1.5),
    ("user.account.unlock_token", "User unlocked account by token", 0.2),
    ("user.account.update_primary_email", "User primary email updated", 0.1),
    ("user.account.update_secondary_email", "User secondary email updated", 0.1),
    ("system.email.send_factor_verify_message", "Send email for factor verification", 2),
    ("system.sms.send_factor_verify_message", "Send sms for factor verification", 1.2),
    ("system.email.password_reset.sent_message", "Send self-service password reset email", 0.8),
    ("app.generic.unauth_app_access_attempt", "User attempted unauthorized access to app", 1.2),
    ("application.policy.sign_on.deny_access", "Sign-on policy denied access", 0.5),
    ("user.authentication.slo", "User single logout from app", 2),
    ("app.access_request.request", "Access request made", 0.4),
    ("user.account.use_token", "User performed single-use token account action", 0.3),
)

# What administrators do: (event type, message, weight, target kind).
ADMIN_ACTIONS = (
    ("group.user_membership.add", "Add user to group membership", 14, "group"),
    ("group.user_membership.remove", "Remove user from group membership", 6, "group"),
    ("application.user_membership.add", "Add user to application membership", 10, "app"),
    ("application.user_membership.remove", "Remove user's application membership", 5, "app"),
    ("application.user_membership.update", "Update user's application membership", 4, "app"),
    ("user.lifecycle.create", "Create Okta user", 2, "user"),
    ("user.lifecycle.activate", "Activate Okta user", 2, "user"),
    ("user.lifecycle.deactivate", "Deactivate Okta user", 1.2, "user"),
    ("user.lifecycle.suspend", "Suspend Okta user", 0.5, "user"),
    ("user.lifecycle.unsuspend", "Unsuspend Okta user", 0.4, "user"),
    ("user.lifecycle.reactivate", "Reactivate Okta user", 0.3, "user"),
    ("user.account.reset_password", "User reset password for Okta (by admin)", 3, "user"),
    ("user.account.unlock_by_admin", "Admin unlocked user account for Okta", 1.5, "user"),
    ("user.mfa.factor.reset_all", "Reset all factors for user", 0.6, "user"),
    ("user.account.expire_password", "User's Okta password expired", 0.6, "user"),
    ("user.session.clear", "Clear user session", 0.8, "user"),
    ("application.lifecycle.update", "Update application", 2, "app"),
    ("application.lifecycle.create", "Create application", 0.3, "app"),
    ("application.lifecycle.activate", "Activate application", 0.2, "app"),
    ("application.lifecycle.deactivate", "Deactivate application", 0.1, "app"),
    ("group.lifecycle.create", "Create Okta group", 0.3, "group"),
    ("group.profile.update", "Okta group profile update", 0.4, "group"),
    ("group.application_assignment.add", "Add assigned application to group", 0.5, "group"),
    ("policy.lifecycle.update", "Update policy", 0.6, "policy"),
    ("policy.rule.update", "Update policy rule", 0.8, "policy"),
    ("policy.rule.add", "Add policy rule", 0.2, "policy"),
    ("policy.rule.activate", "Activate policy rule", 0.1, "policy"),
    ("zone.update", "Update network zone", 0.15, "policy"),
    ("system.log_stream.lifecycle.update", "Update log stream", 0.02, "policy"),
    ("event_hook.updated", "Event hook updated", 0.03, "policy"),
    ("iam.resourceset.bindings.add", "Add resource set binding", 0.02, "policy"),
    ("system.org.rate_limit.violation", "Rate limit violation", 0.2, "none"),
    ("user.session.context.change", "User session context changed", 0.5, "user"),
)

# Background jobs: (event type, message, weight).
SYSTEM_EVENTS = (
    ("application.provision.user.push_profile", "Push user's profile to external application", 20),
    ("application.provision.user.sync", "Sync user in external application", 16),
    ("application.provision.user.push", "Push new user to external application", 3),
    ("application.provision.user.deactivate", "Deactivate user in external application", 1),
    ("application.provision.group.push", "Push group to external application", 3),
    ("app.user_management.push_profile_update", "Pushed profile update to app", 6),
    ("app.user_management.user_group_import.upsert_success", "Group import upsert success", 4),
    ("system.import.start", "Start import", 2),
    ("system.import.complete", "Import complete", 2),
    ("system.import.user.match", "Imported user matched", 5),
    ("system.import.group.create", "Import new group", 0.5),
    ("system.agent.ad.read_ldap", "Perform LDAP read by AD agent", 6),
    ("system.agent.ad.connect", "Connect AD agent to Okta", 0.6),
    ("system.agent.ad.reactivate", "Reactivate AD agent", 0.1),
    ("system.org.rate_limit.warning", "Rate limit warning", 1.5),
    ("user.session.expire", "User session expired", 6),
    ("scheduled_action.user_suspension.completed", "Scheduled user suspension completed", 0.3),
    ("system.directory.debugger.query_executed", "Directory debugger query executed", 0.2),
    ("user.authentication.auth_via_radius", "Authentication of user via Radius", 5),
    (
        "system.email.new_device_notification.sent_message",
        "Send user new device notification email",
        1.5,
    ),
    ("system.operation.rate_limit.warning", "Operation rate limit warning", 0.4),
    ("app.realtimesync.import.details.add_user", "Real time sync added user", 0.6),
    ("user.account.update_user_type", "User type updated", 0.1),
    ("workflows.user.delegatedflow.run", "Delegated flow run", 0.8),
)

SERVICE_CLIENTS = (
    "billing-backend",
    "partner-gateway",
    "mobile-bff",
    "internal-tools",
    "data-sync",
    "reporting-service",
    "notification-worker",
    "support-console-api",
    "edge-auth",
    "search-indexer",
    "ledger-service",
    "ml-feature-store",
    "webhook-dispatcher",
    "scim-bridge",
    "terraform-okta",
)
FACTORS = (
    ("OKTA_VERIFY_PUSH", "Okta Verify", 55),
    ("FIDO_WEBAUTHN", "Security Key or Biometric", 20),
    ("OKTA_SOFT_TOKEN", "Okta Verify", 15),
    ("GOOGLE_AUTHENTICATOR", "Google Authenticator", 7),
    ("SMS_FACTOR", "Phone", 3),
)


def geo(place: Place, lat: float, lon: float) -> Dict[str, Any]:
    """Okta's `geographicalContext`."""
    return {
        "city": place.city,
        "state": place.state,
        "country": place.country_name,
        "postalCode": place.postal,
        "geolocation": {"lat": lat, "lon": lon},
    }


def client_context(
    ip: str,
    place: Place,
    lat: float,
    lon: float,
    user_agent: str,
    os_name: str,
    browser: str,
    device: str = "Computer",
    zone: str = "null",
) -> Dict[str, Any]:
    """Okta's `client` object for a request."""
    return {
        "userAgent": {"rawUserAgent": user_agent, "os": os_name, "browser": browser},
        "zone": zone,
        "device": device,
        "id": None,
        "ipAddress": ip,
        "geographicalContext": geo(place, lat, lon),
    }


def security_context(place: Place, corporate: bool = False, proxy: bool = False) -> Dict[str, Any]:
    """Okta's `securityContext`: the network the request came through."""
    if corporate:
        return {
            "asNumber": 64999,
            "asOrg": "example corp",
            "isp": "example corp",
            "domain": DOMAIN,
            "isProxy": False,
        }
    return {
        "asNumber": place.asn,
        "asOrg": place.isp.lower(),
        "isp": place.isp.lower(),
        "domain": place.isp_domain,
        "isProxy": proxy,
    }


def user_actor(person: Employee) -> Dict[str, Any]:
    return {
        "id": person.okta_id,
        "type": "User",
        "alternateId": person.email,
        "displayName": person.name,
        "detailEntry": None,
    }


def user_target(person: Employee) -> Dict[str, Any]:
    return {
        "id": person.okta_id,
        "type": "User",
        "alternateId": person.email,
        "displayName": person.name,
        "detailEntry": None,
    }


def app_target(app: OktaApp) -> Dict[str, Any]:
    return {
        "id": app.id,
        "type": "AppInstance",
        "alternateId": app.label,
        "displayName": app.label,
        "detailEntry": {"signOnModeType": app.sign_on},
    }


def app_user_target(app: OktaApp, person: Employee) -> Dict[str, Any]:
    return {
        "id": "0ua" + stable_b62(17, app.id, person.email),
        "type": "AppUser",
        "alternateId": person.email,
        "displayName": person.name,
        "detailEntry": None,
    }


def factor_target(person: Employee, label: str = "Okta Verify") -> Dict[str, Any]:
    return {
        "id": "opf" + stable_b62(17, person.okta_id, label),
        "type": "AuthenticatorEnrollment",
        "alternateId": "unknown",
        "displayName": label,
        "detailEntry": None,
    }


def session_id(person: Employee, ms: int, salt: Any = 0) -> str:
    """A session id that one person keeps for half a day."""
    return "102" + stable_b62(22, "okta-session", person.okta_id, ms // (12 * HOUR_MS), salt)


def event(
    rng: Any,
    when: str,
    actor: Dict[str, Any],
    client: Dict[str, Any],
    security: Dict[str, Any],
    event_type: str,
    message: Optional[str] = None,
    result: str = "SUCCESS",
    reason: Optional[str] = None,
    targets: Optional[List[Dict[str, Any]]] = None,
    session: Optional[str] = None,
    auth: Optional[Dict[str, Any]] = None,
    debug: Optional[Dict[str, Any]] = None,
    uri: str = "/api/v1/authn",
    severity: Optional[str] = None,
    transaction: str = "WEB",
) -> Dict[str, Any]:
    """One System Log event. `when` is `2026-12-20T10:00:01.123Z`."""
    known = MESSAGES.get(event_type)
    request_id = rand_hex(rng, 32)
    context = {
        "authenticationProvider": None,
        "credentialProvider": None,
        "credentialType": None,
        "issuer": None,
        "interface": None,
        "authenticationStep": 0,
        "rootSessionId": session,
        "externalSessionId": session,
    }
    if auth:
        context.update(auth)
    data = {
        "requestId": request_id,
        "dtHash": stable_hex(64, "dt", actor.get("id"), client["userAgent"]["rawUserAgent"]),
        "requestUri": uri,
        "url": uri + "?",
        "threatSuspected": "false",
    }
    if debug:
        data.update(debug)
    place = client["geographicalContext"]
    return {
        "actor": actor,
        "client": client,
        "device": None,
        "authenticationContext": context,
        "displayMessage": message or (known[0] if known else event_type),
        "eventType": event_type,
        "outcome": {"result": result, "reason": reason},
        "published": when,
        "securityContext": security,
        "severity": severity
        or (known[2] if known else ("WARN" if result == "FAILURE" else "INFO")),
        "debugContext": {"debugData": data},
        "legacyEventType": known[1] if known else None,
        "transaction": {"type": transaction, "id": request_id, "detail": {}},
        "uuid": rand_uuid(rng),
        "version": "0",
        "request": {
            "ipChain": [
                {
                    "ip": client["ipAddress"],
                    "geographicalContext": place,
                    "version": "V4",
                    "source": None,
                }
            ]
        },
        "target": targets,
    }


class OktaSource(object):
    """Generates ordinary Okta activity for the whole company."""

    name = "okta"
    type_id = TYPE_ID

    def __init__(self, world: World, rhythm: Rhythm):
        self.world = world
        self.rhythm = rhythm
        self.clock = Clock()
        rhythm.add_group("okta", [person.idx for person in world.employees])
        self.rate, self.p_human = rhythm.mixed("okta", 0.8)
        self.self_service = Weighted(
            [((kind, message), weight) for kind, message, weight in SELF_SERVICE]
        )
        self.admin_actions = Weighted(
            [((kind, message, target), weight) for kind, message, weight, target in ADMIN_ACTIONS]
        )
        self.system_events = Weighted(
            [((kind, message), weight) for kind, message, weight in SYSTEM_EVENTS]
        )
        self.factors = Weighted([((code, label), weight) for code, label, weight in FACTORS])
        self.app_pickers = {}  # type: Dict[int, Weighted]
        self.system_actor = {
            "id": "00u" + stable_b62(17, world.seed, "okta-system"),
            "type": "SystemPrincipal",
            "alternateId": "system@okta.com",
            "displayName": "Okta System",
            "detailEntry": None,
        }
        self.clients = [
            {
                "id": "0oa" + stable_b62(17, world.seed, "client", name),
                "type": "PublicClientApp",
                "alternateId": name,
                "displayName": name,
                "detailEntry": None,
            }
            for name in SERVICE_CLIENTS
        ]
        self.server_place = world.places[1]

    # -- planning ------------------------------------------------------------------

    def partitions(self) -> List[Partition]:
        return [Partition("okta", 1.0, self.rate)]

    def path(self, partition: str, end: int, tag: str) -> str:
        """Where a log stream delivery ending at `end` lands: `okta/<yyyy>/<mm>/<dd>/...`."""
        stamp = self.clock.seconds(end)[:19].replace("T", "-").replace(":", "-")
        return "okta/%s/okta-system-log-1-%s-%s.json.gz" % (self.clock.day_path(end), stamp, tag)

    @staticmethod
    def file_tag(seed: int, partition: str, index: int) -> str:
        return stable_uuid(seed, "okta-file", index)

    @staticmethod
    def wrap(texts: List[str]) -> bytes:
        """The file body: one JSON event per line."""
        return ("\n".join(texts) + "\n").encode("ascii")

    # -- generation ----------------------------------------------------------------

    def generate(self, unit: Unit, rng: Any) -> Sink:
        sampler = TimeSampler(unit.start, unit.end, self.rate)
        sink = Sink(unit.budget)
        last = unit.end - 1
        while not sink.full:
            ms = sampler.sample(rng)
            hour = hour_of_week(ms)
            if rng.random() < self.p_human[hour]:
                person = self.rhythm.pick(rng, "okta", hour)
                roll = rng.random()
                if person.okta_admin and roll < 0.55:
                    self._admin(sink, rng, person, ms, last)
                elif roll < 0.2:
                    self._login(sink, rng, person, ms, last)
                elif roll < 0.93:
                    self._sso(sink, rng, person, ms, last)
                else:
                    self._self_service(sink, rng, person, ms)
            else:
                roll = rng.random()
                if roll < 0.55:
                    self._service_token(sink, rng, ms)
                elif roll < 0.88:
                    self._system(sink, rng, ms)
                else:
                    self._internet_noise(sink, rng, ms)
        return sink

    def _context(
        self, person: Employee, ms: int
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], str]:
        """Actor, client, security context and session id for a person at a time."""
        ip, kind = employee_network(self.world, person, ms)
        place = place_of(self.world, person, kind)
        if kind == "mobile":
            client = client_context(
                ip,
                place,
                person.lat,
                person.lon,
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_%d like Mac OS X) AppleWebKit/605.1.15 "
                "(KHTML, like Gecko) Version/17.%d Mobile/15E148 Safari/604.1"
                % (person.idx % 7, person.idx % 7),
                "iOS",
                "SAFARI",
                device="Mobile",
            )
        elif kind in ("office", "vpn"):
            client = client_context(
                ip,
                place,
                place.lat,
                place.lon,
                person.browser_ua,
                person.os,
                person.browser,
                zone="CorporateNetwork",
            )
        else:
            client = client_context(
                ip, place, person.lat, person.lon, person.browser_ua, person.os, person.browser
            )
        security = security_context(place, corporate=kind in ("office", "vpn"))
        return user_actor(person), client, security, session_id(person, ms)

    def _login(self, sink: Sink, rng: Any, person: Employee, ms: int, last: int) -> None:
        actor, client, security, session = self._context(person, ms)
        stamp = self.clock.millis
        password = {
            "authenticationProvider": "OKTA_AUTHENTICATION_PROVIDER",
            "credentialProvider": "OKTA_CREDENTIAL_PROVIDER",
            "credentialType": "PASSWORD",
        }
        failures = 0
        while rng.random() < 0.035 and failures < 6:  # mistyped passwords
            failures += 1
            if not sink.add(
                ms,
                event(
                    rng,
                    stamp(ms),
                    actor,
                    client,
                    security,
                    "user.session.start",
                    result="FAILURE",
                    reason="INVALID_CREDENTIALS",
                    auth=password,
                    severity="WARN",
                ),
            ):
                return
            ms = min(last, ms + between(rng, 2000, 9000))
        if failures >= 5:
            sink.add(
                ms,
                event(
                    rng,
                    stamp(ms),
                    actor,
                    client,
                    security,
                    "user.account.lock",
                    result="FAILURE",
                    reason="LOCKED_OUT",
                    targets=[user_target(person)],
                ),
            )
            return
        code, label = self.factors.pick(rng)
        factor = {"factor": code}
        steps = [
            ("user.session.start", "SUCCESS", None, None, password, None, "/api/v1/authn"),
            (
                "policy.evaluate_sign_on",
                "CHALLENGE",
                "Sign-on policy evaluation resulted in CHALLENGE",
                [
                    {
                        "id": "0pr" + stable_b62(17, "rule", person.department),
                        "type": "PolicyRule",
                        "alternateId": "unknown",
                        "displayName": "%s MFA rule" % person.department,
                        "detailEntry": None,
                    }
                ],
                None,
                None,
                "/api/v1/authn",
            ),
        ]
        if code == "OKTA_VERIFY_PUSH":
            steps.append(
                (
                    "system.push.send_factor_verify_push",
                    "SUCCESS",
                    None,
                    [factor_target(person)],
                    None,
                    factor,
                    "/api/v1/authn/factors/opf/verify",
                )
            )
            if rng.random() < 0.006:  # one mistaken tap on "No, it's not me", then a retry
                steps.append(
                    (
                        "user.mfa.okta_verify.deny_push",
                        "SUCCESS",
                        None,
                        [factor_target(person)],
                        None,
                        factor,
                        "/api/v1/authn/factors/opf/verify",
                    )
                )
                steps.append(
                    (
                        "user.authentication.auth_via_mfa",
                        "FAILURE",
                        "INVALID_CREDENTIALS",
                        [user_target(person), factor_target(person)],
                        None,
                        factor,
                        "/api/v1/authn/factors/opf/verify",
                    )
                )
                steps.append(
                    (
                        "system.push.send_factor_verify_push",
                        "SUCCESS",
                        None,
                        [factor_target(person)],
                        None,
                        factor,
                        "/api/v1/authn/factors/opf/verify",
                    )
                )
        mfa_auth = {
            "authenticationProvider": "FACTOR_PROVIDER",
            "credentialType": "OTP" if "TOKEN" in code else None,
        }
        steps.append(
            (
                "user.authentication.auth_via_mfa",
                "SUCCESS",
                None,
                [user_target(person), factor_target(person, label)],
                mfa_auth,
                factor,
                "/api/v1/authn/factors/opf/verify",
            )
        )
        if rng.random() < 0.5:
            steps.append(
                (
                    "user.authentication.verify",
                    "SUCCESS",
                    None,
                    [user_target(person)],
                    None,
                    None,
                    "/idp/idx/identify",
                )
            )
        for kind, result, reason, targets, auth, debug, uri in steps:
            if not sink.add(
                ms,
                event(
                    rng,
                    stamp(ms),
                    actor,
                    client,
                    security,
                    kind,
                    result=result,
                    reason=reason,
                    targets=targets,
                    session=session,
                    auth=auth,
                    debug=debug,
                    uri=uri,
                ),
            ):
                return
            ms = min(last, ms + between(rng, 300, 6000))

    def _app_for(self, rng: Any, person: Employee) -> OktaApp:
        picker = self.app_pickers.get(person.idx)
        if picker is None:
            picker = Weighted([(index, self.world.apps[index].weight) for index in person.apps])
            self.app_pickers[person.idx] = picker
        return self.world.apps[picker.pick(rng)]

    def _sso(self, sink: Sink, rng: Any, person: Employee, ms: int, last: int) -> None:
        actor, client, security, session = self._context(person, ms)
        stamp = self.clock.millis
        for _ in range(1 + int(rng.random() * rng.random() * 4)):
            app = self._app_for(rng, person)
            targets = [app_target(app), app_user_target(app, person)]
            slug = app.label.lower().replace(" ", "_")
            if app.sign_on == "SAML_2_0":
                steps = [
                    ("user.authentication.sso", "/app/%s/%s/sso/saml" % (slug, app.id[3:]), None)
                ]
            else:
                grant = {
                    "grantType": "authorization_code",
                    "requestedScopes": "openid profile email",
                    "clientAuthType": "client_secret_basic",
                }
                steps = [
                    ("app.oauth2.authorize.code", "/oauth2/v1/authorize", grant),
                    ("app.oauth2.token.grant.id_token", "/oauth2/v1/token", grant),
                    ("app.oauth2.token.grant.access_token", "/oauth2/v1/token", grant),
                ]
                if rng.random() < 0.3:
                    steps.append(
                        ("app.oauth2.token.grant.refresh_token", "/oauth2/v1/token", grant)
                    )
                if rng.random() < 0.6:
                    steps.insert(0, ("user.authentication.sso", "/oauth2/v1/authorize", None))
            if rng.random() < 0.25:
                steps.insert(
                    0, ("policy.evaluate_sign_on", "/app/%s/%s/sso/saml" % (slug, app.id[3:]), None)
                )
            for kind, uri, debug in steps:
                result, reason = "SUCCESS", None
                if kind == "policy.evaluate_sign_on":
                    result, reason = "ALLOW", "Sign-on policy evaluation resulted in ALLOW"
                if not sink.add(
                    ms,
                    event(
                        rng,
                        stamp(ms),
                        actor,
                        client,
                        security,
                        kind,
                        result=result,
                        reason=reason,
                        targets=targets,
                        session=session,
                        debug=debug,
                        uri=uri,
                    ),
                ):
                    return
                ms = min(last, ms + between(rng, 80, 1500))
            ms = min(last, ms + between(rng, 5000, 240000))

    def _self_service(self, sink: Sink, rng: Any, person: Employee, ms: int) -> None:
        actor, client, security, session = self._context(person, ms)
        kind, message = self.self_service.pick(rng)
        targets = [user_target(person)]
        result, reason = "SUCCESS", None
        if kind in (
            "app.generic.unauth_app_access_attempt",
            "application.policy.sign_on.deny_access",
        ):
            app = self.world.apps[int(rng.random() * len(self.world.apps))]
            targets = [app_target(app)]
            result, reason = "FAILURE", "User is not assigned to the application"
        elif "factor" in kind:
            targets.append(factor_target(person, self.factors.pick(rng)[1]))
        sink.add(
            ms,
            event(
                rng,
                self.clock.millis(ms),
                actor,
                client,
                security,
                kind,
                message,
                result=result,
                reason=reason,
                targets=targets,
                session=session,
                uri="/enduser/api/v1/" + kind.split(".")[1],
            ),
        )

    def _admin(self, sink: Sink, rng: Any, person: Employee, ms: int, last: int) -> None:
        actor, client, security, session = self._context(person, ms)
        stamp = self.clock.millis
        if rng.random() < 0.3:
            admin_app = {
                "id": "0oa" + stable_b62(17, self.world.seed, "admin-console"),
                "type": "AppInstance",
                "alternateId": "Okta Admin Console",
                "displayName": "Okta Admin Console",
                "detailEntry": None,
            }
            if not sink.add(
                ms,
                event(
                    rng,
                    stamp(ms),
                    actor,
                    client,
                    security,
                    "user.session.access_admin_app",
                    targets=[admin_app],
                    session=session,
                    uri="/admin/dashboard",
                ),
            ):
                return
            ms = min(last, ms + between(rng, 1000, 20000))
        people = self.world.employees
        for _ in range(1 + int(rng.expovariate(1.0 / 3.0))):
            kind, message, target_kind = self.admin_actions.pick(rng)
            subject = people[int(rng.random() * len(people))]
            targets = [user_target(subject)]
            if target_kind == "group":
                name, group_id = self.world.groups[int(rng.random() * len(self.world.groups))]
                targets.append(
                    {
                        "id": group_id,
                        "type": "UserGroup",
                        "alternateId": "unknown",
                        "displayName": name,
                        "detailEntry": None,
                    }
                )
            elif target_kind == "app":
                app = self.world.apps[int(rng.random() * len(self.world.apps))]
                targets = [app_user_target(app, subject), app_target(app), user_target(subject)]
            elif target_kind == "policy":
                targets = [
                    {
                        "id": "00p" + stable_b62(17, "policy", kind, int(rng.random() * 12)),
                        "type": "PolicyEntity",
                        "alternateId": "unknown",
                        "displayName": pick(
                            rng,
                            (
                                "Default Policy",
                                "Engineering MFA",
                                "Contractors",
                                "Legacy apps",
                                "Corporate network",
                            ),
                        ),
                        "detailEntry": None,
                    }
                ]
            elif target_kind == "none":
                targets = None
            if not sink.add(
                ms,
                event(
                    rng,
                    stamp(ms),
                    actor,
                    client,
                    security,
                    kind,
                    message,
                    targets=targets,
                    session=session,
                    uri="/api/v1/%s" % kind.split(".")[0],
                ),
            ):
                return
            ms = min(last, ms + between(rng, 800, 45000))

    def _server_client(self, rng: Any, slot: int) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        place = self.server_place
        ip = ipv4("198.19.64.0", (slot * 37) % 2000 + 1)
        agent = pick(
            rng,
            (
                "okta-sdk-java/14.0.0 java/17.0.9 Linux/5.10",
                "python-requests/2.31.0",
                "okhttp/4.12.0",
                "Go-http-client/2.0",
                "node-fetch/3.3.2",
                "okta-auth-js/7.5.1",
            ),
        )
        return (
            client_context(
                ip, place, place.lat, place.lon, agent, "Unknown", "UNKNOWN", device="Unknown"
            ),
            security_context(place, corporate=True),
        )

    def _service_token(self, sink: Sink, rng: Any, ms: int) -> None:
        index = int(rng.random() * rng.random() * len(self.clients))
        actor = self.clients[index]
        client, security = self._server_client(rng, index * 5 + int(rng.random() * 5))
        grant = {
            "grantType": "client_credentials",
            "requestedScopes": pick(
                rng,
                ("api.read", "api.read api.write", "events.publish", "users.read", "ledger.write"),
            ),
            "clientAuthType": pick(rng, ("client_secret_basic", "private_key_jwt")),
            "authnRequestId": rand_b62(rng, 27),
        }
        server = {
            "id": "aus" + stable_b62(17, "auth-server", index % 4),
            "type": "AuthorizationServer",
            "alternateId": "unknown",
            "displayName": pick(rng, ("default", "internal-apis", "partner-apis")),
            "detailEntry": None,
        }
        token = {
            "id": "AT." + rand_b62(rng, 43),
            "type": "access_token",
            "alternateId": "unknown",
            "displayName": "Access Token",
            "detailEntry": {"expires": self.clock.millis(ms + HOUR_MS)},
        }
        result, reason = ("SUCCESS", None) if rng.random() > 0.01 else ("FAILURE", "invalid_client")
        sink.add(
            ms,
            event(
                rng,
                self.clock.millis(ms),
                actor,
                client,
                security,
                "app.oauth2.as.token.grant.access_token",
                result=result,
                reason=reason,
                targets=[server, token],
                debug=grant,
                uri="/oauth2/%s/v1/token" % server["id"],
                transaction="WEB",
            ),
        )

    def _system(self, sink: Sink, rng: Any, ms: int) -> None:
        kind, message = self.system_events.pick(rng)
        people = self.world.employees
        subject = people[int(rng.random() * len(people))]
        app = self.world.apps[int(rng.random() * rng.random() * len(self.world.apps))]
        client, security = self._server_client(rng, int(rng.random() * 12))
        targets = (
            [app_user_target(app, subject), app_target(app)]
            if kind.startswith(("application.", "app."))
            else [user_target(subject)]
        )
        result, reason = (
            ("SUCCESS", None)
            if rng.random() > 0.02
            else ("FAILURE", "Could not connect to the application")
        )
        sink.add(
            ms,
            event(
                rng,
                self.clock.millis(ms),
                self.system_actor,
                client,
                security,
                kind,
                message,
                result=result,
                reason=reason,
                targets=targets,
                uri="/api/internal/jobs",
                transaction="JOB",
            ),
        )

    def _internet_noise(self, sink: Sink, rng: Any, ms: int) -> None:
        """Failed sign-ins from addresses that have nothing to do with the company."""
        place = self.world.places[int(rng.random() * len(self.world.places))]
        ip = ipv4("100.112.0.0", between(rng, 1, 900000))
        agent = pick(
            rng,
            (
                "python-requests/2.28.1",
                "curl/8.4.0",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/109.0.0.0 Safari/537.36",
                "Go-http-client/1.1",
            ),
        )
        client = client_context(
            ip,
            place,
            round(place.lat + rng.random(), 4),
            round(place.lon + rng.random(), 4),
            agent,
            "Unknown",
            "UNKNOWN",
            device="Unknown",
        )
        security = security_context(place, proxy=rng.random() < 0.3)
        roll = rng.random()
        if roll < 0.75:
            people = self.world.employees
            if rng.random() < 0.5:
                person = people[int(rng.random() * len(people))]
                actor, targets = user_actor(person), [user_target(person)]
            else:
                name = "%s.%s@%s" % (
                    pick(rng, ("admin", "test", "info", "hr", "jsmith", "support", "it")),
                    rand_hex(rng, 3),
                    DOMAIN,
                )
                actor = {
                    "id": "unknown",
                    "type": "User",
                    "alternateId": name,
                    "displayName": "unknown",
                    "detailEntry": None,
                }
                targets = None
            sink.add(
                ms,
                event(
                    rng,
                    self.clock.millis(ms),
                    actor,
                    client,
                    security,
                    "user.session.start",
                    result="FAILURE",
                    reason=pick(rng, ("VERIFICATION_ERROR", "INVALID_CREDENTIALS")),
                    targets=targets,
                    severity="WARN",
                ),
            )
        else:
            actor = {
                "id": "unknown",
                "type": "User",
                "alternateId": "unknown",
                "displayName": "unknown",
                "detailEntry": None,
            }
            kind = "security.threat.detected" if roll < 0.92 else "security.request.blocked"
            sink.add(
                ms,
                event(
                    rng,
                    self.clock.millis(ms),
                    actor,
                    client,
                    security,
                    kind,
                    result="DENY",
                    reason="Password Spray"
                    if kind == "security.threat.detected"
                    else "IP address blocked",
                    debug={
                        "threatSuspected": "true",
                        "threatDetections": '{"Password Spray":"MEDIUM"}',
                    },
                ),
            )
