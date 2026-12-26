"""Containment on the endpoint and at the edge, each built as plain HTTP requests.

    crowdstrike.host.contain            POST /devices/entities/devices-actions/v2
                                             ?action_name=contain
    crowdstrike.host.lift_containment   the same with action_name=lift_containment
    sentinelone.agent.disconnect        POST /web/api/v2.1/agents/actions/disconnect
    sentinelone.agent.reconnect         POST /web/api/v2.1/agents/actions/connect
    cloudflare.block_ip                 POST   .../firewall/access_rules/rules   {"mode": "block"}
    cloudflare.unblock_ip               DELETE .../firewall/access_rules/rules/{rule id}

All are high risk, so each waits for approval, and each names the action that takes its
change back (`undo`). No vendor library is used.

Not tested against the real services: every test uses a transport that records the
request and answers from a script. The requests follow each vendor's public API
reference as remembered when this was written. What is less certain than the rest:

- CrowdStrike: the device query `GET /devices/queries/devices/v1?filter=hostname:'NAME'`
  used when a step gives a host name instead of a device id (the filter syntax), and
  whether containing a host that is already contained is an error. So neither CrowdStrike
  action is repeated after a failure.
- SentinelOne: what `affected` is for an agent that is already disconnected. A step
  that affected no agent fails and says both readings.
- Cloudflare: the names of the query parameters that find an existing rule
  (`configuration.target`, `configuration.value`, `mode`), and the prefix lengths an
  `ip_range` rule accepts (/16 and /24 for IPv4; /32, /48 and /64 for IPv6).
"""

import ipaddress
import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlencode

from .actions import HIGH, Action, ActionError, Env, Param, ParamError, register
from .vendors import _json_headers, _token

__all__ = ["network_of", "json_body", "MAX_IPV4_RANGE", "MAX_IPV6_RANGE"]

#: The widest range a step may block: a /16 of IPv4 or a /32 of IPv6. Anything wider
#: is a mistake far more often than an intention, so it is done by hand.
MAX_IPV4_RANGE, MAX_IPV6_RANGE = 16, 32
ID_PLACEHOLDER = "id-from-the-request-above"
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}\Z")
_SHORT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:#/-]{0,199}\Z")
_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}\Z")
_AGENT_ID = re.compile(r"^[0-9]{6,32}\Z")
_UUID = re.compile(r"^[0-9a-fA-F-]{32,36}\Z")
_ADDRESS_HELP = "a template, for example {{ alert.group_value }} or {{ input.address }}"


def json_body(response: Any, what: str) -> Dict[str, Any]:
    """The JSON object a service answered with. Anything else stops the step."""
    try:
        found = json.loads(bytes(response.body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError):
        found = None
    if not isinstance(found, dict):
        raise ActionError("%s answered with something that is not a JSON object." % what)
    return found


def short_id(value: Any) -> Optional[str]:
    """An identifier a service returned, kept only when it looks like one: a later step
    may print it, so it is never a long text or one with spaces or control characters."""
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and _SHORT_ID.match(value) else None


def network_of(env: Env, name: str) -> Any:
    """The address or range the template setting `name` renders to, as a network.

    One address is a /32 (or /128) network. A value that is not an address stops the
    step, and so does a range wider than a /16 of IPv4 or a /32 of IPv6, and an address
    that is unspecified, loopback or link-local: blocking those is never what an alert
    asks for."""
    text = env.need(name, limit=64)
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ActionError("`%s` is %r for this run, which is not an IP address or a range "
                          "such as 198.51.100.7 or 198.51.100.0/24." % (name, text))
    widest = MAX_IPV4_RANGE if network.version == 4 else MAX_IPV6_RANGE
    if network.prefixlen < widest:
        raise ActionError("`%s` is %s for this run, a range wider than /%d. A step does "
                          "not block that much; do it by hand if it is meant."
                          % (name, network, widest))
    first = network.network_address
    if first.is_unspecified or first.is_loopback or first.is_link_local or first.is_multicast:
        raise ActionError("`%s` is %s for this run, which is not an address a block list "
                          "is for." % (name, network))
    return network


def _one_of(params: Dict[str, Any], field: str, *names: str) -> None:
    if sum(1 for name in names if name in params) != 1:
        raise ParamError("set exactly one of %s" % " and ".join(names),
                         "%s.%s" % (field, names[0]))


# -------------------------------------------------------------------- CrowdStrike

CROWDSTRIKE_CLOUDS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}


class _CrowdStrike(Action):
    risk = HIGH
    verb = ""
    params = (
        Param("cloud", "choice", choices=tuple(CROWDSTRIKE_CLOUDS), default="us-1",
              help="the Falcon cloud your tenant is in"),
        Param("client_id", "text", True, "the id of an API client with the Hosts write scope"),
        Param("client_secret", "secret", True, "the secret of that API client"),
        Param("device_id", "template", help="the device (agent) id, 32 hex characters, for "
                                            "example {{ input.device_id }}"),
        Param("hostname", "template", help="or the host name; the device id is looked up, "
                                           "and the step stops unless exactly one device "
                                           "has that name"),
    )
    binding = ("cloud", "client_id")
    outputs = ("device_id",)

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _one_of(params, field, "device_id", "hostname")

    def device(self, env: Env, base: str, token: str) -> str:
        if "device_id" in env.params:
            found = env.need("device_id")
            if not _HEX32.match(found):
                raise ActionError("`device_id` is %r for this run, which is not a Falcon "
                                  "device id (32 hex characters)." % found)
            return found.lower()
        name = env.need("hostname")
        if not _HOSTNAME.match(name):
            raise ActionError("`hostname` is %r for this run, which is not a host name."
                              % name)
        response = env.send("GET", "%s/devices/queries/devices/v1?%s" % (base, urlencode(
            {"filter": "hostname:'%s'" % name, "limit": "2"})), _json_headers(token),
            what="CrowdStrike")
        if response is None:
            return ID_PLACEHOLDER
        found = [item for item in json_body(response, "CrowdStrike").get("resources") or []
                 if isinstance(item, str)]
        if len(found) != 1 or not _HEX32.match(found[0]):
            raise ActionError("CrowdStrike knows %s with the host name %s, so nothing was "
                              "changed. Give the device id instead."
                              % ("no device" if not found else "more than one device", name))
        return found[0].lower()

    def run(self, env: Env) -> Dict[str, Any]:
        base = CROWDSTRIKE_CLOUDS[env.params.get("cloud") or "us-1"]
        target = env.need("device_id" if "device_id" in env.params else "hostname")
        env.summary = self.words % target
        token = _token(env, base + "/oauth2/token", [
            ("client_id", env.params["client_id"]),
            ("client_secret", env.params["client_secret"])], "CrowdStrike sign-in",
            ok=(200, 201))
        device = self.device(env, base, token)
        response = env.send(
            "POST", "%s/devices/entities/devices-actions/v2?action_name=%s" % (base, self.verb),
            _json_headers(token), json.dumps({"ids": [device]}).encode("ascii"),
            what="CrowdStrike")
        if response is not None:
            errors = json_body(response, "CrowdStrike").get("errors") or []
            if errors:
                first = errors[0] if isinstance(errors[0], dict) else {}
                raise ActionError("CrowdStrike did not accept the request: %s"
                                  % env.mask.text(str(first.get("message") or errors[0]))[:300])
        return {"device_id": device, "hostname": env.text("hostname") or None,
                "cloud": env.params.get("cloud") or "us-1"}


class CrowdStrikeContain(_CrowdStrike):
    name = "crowdstrike.host.contain"
    label = "CrowdStrike: contain a host"
    verb = "contain"
    undo = "crowdstrike.host.lift_containment"
    words = "Contain the CrowdStrike host %s: cut its network except to Falcon"
    about = ("Network-contains a host through the Falcon device actions API. The host "
             "keeps its connection to CrowdStrike and loses every other one until the "
             "containment is lifted.")


class CrowdStrikeLift(_CrowdStrike):
    name = "crowdstrike.host.lift_containment"
    label = "CrowdStrike: lift the containment of a host"
    verb = "lift_containment"
    undo = "crowdstrike.host.contain"
    words = "Lift the containment of the CrowdStrike host %s"
    about = "Gives a contained host its network back."


# -------------------------------------------------------------------- SentinelOne

class _SentinelOne(Action):
    risk = HIGH
    path = ""
    params = (
        Param("console", "host", True, "your management console, such as "
                                       "example.sentinelone.net"),
        Param("api_token", "secret", True, "an API token of a user who may run agent "
                                           "actions"),
        Param("agent_id", "template", help="the agent id, for example {{ input.agent_id }}"),
        Param("uuid", "template", help="or the agent's UUID"),
    )
    binding = ("console",)
    outputs = ("agent",)

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _one_of(params, field, "agent_id", "uuid")

    def run(self, env: Env) -> Dict[str, Any]:
        by_id = "agent_id" in env.params
        agent = env.need("agent_id" if by_id else "uuid")
        if not (_AGENT_ID if by_id else _UUID).match(agent):
            raise ActionError("`%s` is %r for this run, which is not a SentinelOne agent %s."
                              % ("agent_id" if by_id else "uuid", agent,
                                 "id" if by_id else "UUID"))
        env.summary = self.words % (agent, env.params["console"])
        body = {"filter": {"ids" if by_id else "uuids": [agent]}}
        response = env.send(
            "POST", "https://%s/web/api/v2.1/agents/actions/%s" % (env.params["console"],
                                                                   self.path),
            _json_headers(env.params["api_token"], "ApiToken"),
            json.dumps(body).encode("ascii"), what="SentinelOne")
        if response is None:
            return {"agent": agent, "console": env.params["console"]}
        data = json_body(response, "SentinelOne").get("data")
        affected = data.get("affected") if isinstance(data, dict) else None
        if not isinstance(affected, int) or isinstance(affected, bool) or affected < 1:
            raise ActionError("SentinelOne accepted the request and changed no agent: either "
                              "no agent has that %s, or it was in that state already. Check "
                              "the agent in the console." % ("id" if by_id else "UUID"))
        return {"agent": agent, "console": env.params["console"], "affected": affected}


class SentinelOneDisconnect(_SentinelOne):
    name = "sentinelone.agent.disconnect"
    label = "SentinelOne: disconnect an agent from the network"
    path = "disconnect"
    undo = "sentinelone.agent.reconnect"
    words = "Disconnect the SentinelOne agent %s from the network (console %s)"
    about = ("Puts an endpoint in network quarantine. The agent keeps talking to the "
             "console and nothing else until it is reconnected.")


class SentinelOneReconnect(_SentinelOne):
    name = "sentinelone.agent.reconnect"
    label = "SentinelOne: reconnect an agent to the network"
    path = "connect"
    undo = "sentinelone.agent.disconnect"
    words = "Reconnect the SentinelOne agent %s to the network (console %s)"
    about = "Ends the network quarantine of an endpoint."


# --------------------------------------------------------------------- Cloudflare

CLOUDFLARE = "https://api.cloudflare.com/client/v4"
_CLOUDFLARE_RANGES = {4: (16, 24), 6: (32, 48, 64)}


class _Cloudflare(Action):
    risk = HIGH
    idempotent = True
    params = (
        Param("api_token", "secret", True, "an API token that may edit firewall access rules"),
        Param("account_id", "text", help="block for every zone of this account"),
        Param("zone_id", "text", help="or for this zone only"),
        Param("address", "template", True, "the address or range; " + _ADDRESS_HELP),
    )
    binding = ("account_id", "zone_id")
    outputs = ("address", "rule_id")

    def extra(self, params: Dict[str, Any], field: str) -> None:
        _one_of(params, field, "account_id", "zone_id")
        for name in ("account_id", "zone_id"):
            if name in params and not _HEX32.match(params[name]):
                raise ParamError("%s must be the 32 hex characters Cloudflare shows as the "
                                 "id" % name, "%s.%s" % (field, name))

    def rules_url(self, env: Env) -> str:
        scope = "accounts" if "account_id" in env.params else "zones"
        return "%s/%s/%s/firewall/access_rules/rules" % (
            CLOUDFLARE, scope, env.params.get("account_id") or env.params.get("zone_id"))

    @staticmethod
    def target(env: Env) -> Dict[str, str]:
        """How Cloudflare names what a rule matches: one address, or a range."""
        network = network_of(env, "address")
        if network.num_addresses == 1:
            return {"target": "ip" if network.version == 4 else "ip6",
                    "value": str(network.network_address)}
        allowed = _CLOUDFLARE_RANGES[network.version]
        if network.prefixlen not in allowed:
            raise ActionError("`address` is %s for this run. A Cloudflare access rule takes "
                              "one address, or a range of /%s; split the range or block it "
                              "in a WAF rule." % (network, " or /".join(map(str, allowed))))
        return {"target": "ip_range", "value": str(network)}

    def answer(self, response: Any) -> Dict[str, Any]:
        found = json_body(response, "Cloudflare")
        if found.get("success") is not True:
            errors = found.get("errors") or []
            first = errors[0] if errors and isinstance(errors[0], dict) else {}
            raise ActionError("Cloudflare did not accept the request: %s"
                              % str(first.get("message") or "no details")[:300])
        return found

    def existing(self, env: Env, target: Dict[str, str]) -> Optional[List[str]]:
        """The ids of the block rules for this target; None in a dry run."""
        query = urlencode({"configuration.target": target["target"],
                           "configuration.value": target["value"], "mode": "block",
                           "per_page": "50"})
        response = env.send("GET", "%s?%s" % (self.rules_url(env), query),
                            _json_headers(env.params["api_token"]), what="Cloudflare")
        if response is None:
            return None
        found = []
        for rule in self.answer(response).get("result") or []:
            held = rule.get("configuration") if isinstance(rule, dict) else None
            if isinstance(held, dict) and held.get("value") == target["value"] \
                    and rule.get("mode") == "block" and short_id(rule.get("id")):
                found.append(rule["id"])
        return found

    def where(self, env: Env) -> str:
        return "account" if "account_id" in env.params else "zone"


class CloudflareBlock(_Cloudflare):
    name = "cloudflare.block_ip"
    label = "Cloudflare: block an address"
    undo = "cloudflare.unblock_ip"
    about = ("Adds an IP access rule with the mode block for one address or range, for an "
             "account or for one zone. An address that already has a block rule is left "
             "as it is.")
    params = _Cloudflare.params + (
        Param("note", "template", help="kept on the rule; the playbook and the run when "
                                       "left out"),)

    def run(self, env: Env) -> Dict[str, Any]:
        target = self.target(env)
        env.summary = "Block %s at Cloudflare for the %s" % (target["value"], self.where(env))
        found = self.existing(env, target)
        if found:
            return {"address": target["value"], "rule_id": found[0], "already_blocked": True}
        note = env.text("note", limit=500) or "Trailgrep playbook %s, run %s" % (
            (env.scope.get("playbook") or {}).get("name") or "",
            (env.scope.get("run") or {}).get("id") or "dry run")
        body = {"mode": "block", "configuration": target, "notes": note}
        response = env.send("POST", self.rules_url(env), _json_headers(env.params["api_token"]),
                            json.dumps(body, sort_keys=True).encode("utf-8"), what="Cloudflare")
        if response is None:
            return {"address": target["value"]}
        result = self.answer(response).get("result")
        rule_id = result.get("id") if isinstance(result, dict) else None
        return {"address": target["value"],
                "rule_id": short_id(rule_id)}


class CloudflareUnblock(_Cloudflare):
    name = "cloudflare.unblock_ip"
    label = "Cloudflare: remove the block of an address"
    undo = "cloudflare.block_ip"
    about = ("Finds the block rules for one address or range and deletes them. An address "
             "with no block rule is left as it is.")

    def run(self, env: Env) -> Dict[str, Any]:
        target = self.target(env)
        env.summary = "Remove the Cloudflare block of %s for the %s" % (target["value"],
                                                                        self.where(env))
        found = self.existing(env, target)
        if found is not None and not found:
            return {"address": target["value"], "already_unblocked": True}
        for rule_id in found if found is not None else [ID_PLACEHOLDER]:
            response = env.send("DELETE", "%s/%s" % (self.rules_url(env),
                                                     quote(rule_id, safe="")),
                                _json_headers(env.params["api_token"]), what="Cloudflare")
            if response is not None:
                self.answer(response)
        return {"address": target["value"], "rule_id": (found or [None])[0],
                "removed": len(found or [])}


for _action in (CrowdStrikeContain(), CrowdStrikeLift(), SentinelOneDisconnect(),
                SentinelOneReconnect(), CloudflareBlock(), CloudflareUnblock()):
    register(_action)
