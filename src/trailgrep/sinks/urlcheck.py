"""Checks on outbound addresses, to stop server-side request forgery.

A sink's URL is set by a user of the API, and Trailgrep then connects to it from inside
your network. Without checks, that user could point a sink at a cloud metadata service
or an internal admin page and read the answer in the delivery log.

Rules: https only (unless the sink sets `allow_http`), no credentials in the URL, and no
loopback, link-local, private, carrier-grade NAT, multicast or reserved address (unless
the sink sets `allow_private`). A cloud metadata service is refused even with
`allow_private`, because no alert destination lives there and its answers hold
credentials. The host is checked as written and again after DNS resolution, and the
connection is then made to the address that was checked.
"""

import ipaddress
import socket
from typing import Callable, List, Optional, Tuple, Union
from urllib.parse import urlsplit

from .errors import UrlNotAllowed

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
Resolver = Callable[[str, int], List[str]]

_BLOCKED_V4 = [ipaddress.ip_network(net) for net in (
    "0.0.0.0/8",        # "this" network
    "10.0.0.0/8",       # private
    "100.64.0.0/10",    # carrier-grade NAT
    "127.0.0.0/8",      # loopback
    "169.254.0.0/16",   # link-local, cloud metadata
    "172.16.0.0/12",    # private
    "192.0.0.0/24",     # IETF protocol assignments
    "192.168.0.0/16",   # private
    "198.18.0.0/15",    # benchmarking
    "224.0.0.0/4",      # multicast
    "240.0.0.0/4",      # reserved, broadcast
)]
_BLOCKED_V6 = [ipaddress.ip_network(net) for net in (
    "::/128",           # unspecified
    "::1/128",          # loopback
    "fc00::/7",         # unique local
    "fe80::/10",        # link-local
    "fec0::/10",        # site-local (deprecated)
    "ff00::/8",         # multicast
)]
# Instance metadata and credential endpoints of the large clouds. Never an alert receiver.
_METADATA = [ipaddress.ip_network(net) for net in (
    "169.254.169.254/32",   # AWS, Azure, Google Cloud, OpenStack and others
    "169.254.170.2/32",     # AWS container credentials
    "169.254.170.23/32",    # AWS EKS Pod Identity
    "100.100.100.200/32",   # Alibaba Cloud
    "192.0.0.192/32",       # Oracle Cloud
    "168.63.129.16/32",     # Azure platform (WireServer)
    "fd00:ec2::254/128",    # AWS over IPv6
    "fd00:ec2::23/128",     # AWS EKS Pod Identity over IPv6
)]
_METADATA_NAMES = ("metadata", "metadata.google.internal", "instance-data",
                   "instance-data.ec2.internal")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_BLOCKED_NAMES = ("localhost", "metadata", "metadata.google.internal", "instance-data")
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")


def _embedded_v4(address: IPAddress) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address carried inside an IPv6 one (mapped, NAT64 or 6to4), if any."""
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in _SIX_TO_FOUR:
        return ipaddress.IPv4Address((int(address) >> 80) & 0xFFFFFFFF)
    return None


def is_blocked_ip(address: IPAddress) -> bool:
    """True for an address that a sink may not reach unless `allow_private` is set."""
    inner = _embedded_v4(address)
    if inner is not None:
        return is_blocked_ip(inner)
    if isinstance(address, ipaddress.IPv6Address):
        return any(address in network for network in _BLOCKED_V6)
    return any(address in network for network in _BLOCKED_V4)


def is_metadata_ip(address: IPAddress) -> bool:
    """True for a cloud metadata address, which no sink may reach whatever its settings."""
    inner = _embedded_v4(address)
    if inner is not None:
        return is_metadata_ip(inner)
    return any(address.version == network.version and address in network
               for network in _METADATA)


def _refuse_metadata(what: str) -> UrlNotAllowed:
    return UrlNotAllowed("the %s points at a cloud metadata service, which a sink may never "
                         "reach" % what, what)


def literal_ip(host: str) -> Optional[IPAddress]:
    """The address `host` denotes when it is written as an IP in any accepted spelling.

    Besides the usual forms this understands the short and numeric IPv4 spellings that
    the C library accepts (`127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`).
    """
    host = host.strip().strip("[]")
    if "%" in host:  # IPv6 zone id
        host = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    numbers = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                numbers.append(int(part, 16))
            elif part.startswith("0") and len(part) > 1:
                numbers.append(int(part, 8))
            elif part.isdigit():
                numbers.append(int(part))
            else:
                return None
        except ValueError:
            return None
    if any(number > 255 for number in numbers[:-1]):
        return None
    tail_bytes = 5 - len(numbers)
    if numbers[-1] >= 256 ** tail_bytes:
        return None
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number << (8 * (3 - index))
    return ipaddress.IPv4Address(value)


def system_resolver(host: str, port: int) -> List[str]:
    """Every address the system resolver returns for `host`."""
    found = []  # type: List[str]
    for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        address = info[4][0]
        if address not in found:
            found.append(address)
    return found


def check_host(host: str, allow_private: bool = False, what: str = "host") -> None:
    """Check a host name or IP as written, without resolving it."""
    if not host:
        raise UrlNotAllowed("the %s has no host" % what, what)
    lowered = host.lower().rstrip(".")
    address = literal_ip(lowered)
    if (address is not None and is_metadata_ip(address)) or \
            (address is None and lowered in _METADATA_NAMES):
        raise _refuse_metadata(what)
    if allow_private:
        return
    if address is not None:
        if is_blocked_ip(address):
            raise UrlNotAllowed("the %s points at a private, loopback or link-local address; "
                                "set allow_private on the sink to permit it" % what, what)
        return
    if lowered in _BLOCKED_NAMES or lowered.endswith(_BLOCKED_SUFFIXES) or "." not in lowered:
        raise UrlNotAllowed("the %s names a local or internal host; set allow_private on the "
                            "sink to permit it" % what, what)


def check_url(url: str, allow_private: bool = False, allow_http: bool = False,
              what: str = "url") -> Tuple[str, str, int]:
    """Check a URL as written. Returns (scheme, host, port). Raises UrlNotAllowed.

    The message never repeats the URL, because a webhook URL is itself a secret.
    """
    if not isinstance(url, str) or not url.strip():
        raise UrlNotAllowed("the %s is empty" % what, what)
    if any(ord(char) < 0x21 or ord(char) == 0x7F for char in url.strip()):
        raise UrlNotAllowed("the %s contains a space or control character" % what, what)
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise UrlNotAllowed("the %s is not a valid URL" % what, what)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise UrlNotAllowed("the %s must start with https://" % what, what)
    if scheme == "http" and not allow_http:
        raise UrlNotAllowed("the %s must use https; set allow_http on the sink to send over "
                            "plain http" % what, what)
    if parts.username is not None or parts.password is not None:
        raise UrlNotAllowed("the %s must not contain a user name or password" % what, what)
    host = parts.hostname or ""
    check_host(host, allow_private, what)
    return scheme, host, port or (443 if scheme == "https" else 80)


def resolve_checked(host: str, port: int, allow_private: bool = False,
                    resolver: Optional[Resolver] = None, what: str = "url") -> str:
    """Resolve `host` and return one address to connect to.

    Every address the name resolves to must pass, so a name with one public and one
    private record is refused. Connecting to the returned address, not to the name
    again, closes the gap in which DNS could change its answer.
    """
    literal = literal_ip(host)
    if literal is not None:
        if is_metadata_ip(literal):
            raise _refuse_metadata(what)
        if not allow_private and is_blocked_ip(literal):
            raise UrlNotAllowed("the %s points at a private, loopback or link-local address"
                                % what, what)
        return str(literal)
    try:
        addresses = (resolver or system_resolver)(host, port)
    except (OSError, UnicodeError) as err:
        raise UrlNotAllowed("the host in the %s does not resolve (%s)"
                            % (what, type(err).__name__), what)
    if not addresses:
        raise UrlNotAllowed("the host in the %s does not resolve" % what, what)
    for address in addresses:
        try:
            parsed = ipaddress.ip_address(str(address).split("%", 1)[0])
        except ValueError:
            raise UrlNotAllowed("the host in the %s resolved to something that is not an "
                                "address" % what, what)
        if is_metadata_ip(parsed):
            raise _refuse_metadata(what)
        if not allow_private and is_blocked_ip(parsed):
                raise UrlNotAllowed("the host in the %s resolves to a private, loopback or "
                                    "link-local address; set allow_private on the sink to "
                                    "permit it" % what, what)
    return addresses[0]
