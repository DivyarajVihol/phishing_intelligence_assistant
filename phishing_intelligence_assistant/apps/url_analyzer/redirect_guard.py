"""SSRF and DNS-rebinding guard for controlled redirect checks (plain Python, no Django)."""
import ipaddress
import socket
from dataclasses import dataclass
from typing import Union
from urllib.parse import urlsplit

from apps.url_analyzer.constants import REDIRECT_ALLOWED_PORTS, REDIRECT_ALLOWED_SCHEMES

IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class BlockedTargetError(Exception):
    """Raised when a URL or resolved IP violates redirect security rules."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated target with resolved, pinned IP address."""

    url: str
    scheme: str
    hostname: str
    port: int
    pinned_ip: str


def _non_global_reason(ip_obj: IPAddr) -> str:
    """Return a short reason if IP is non-global (including IPv4-mapped IPv6), else empty."""
    target: IPAddr = ip_obj
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        target = ip_obj.ipv4_mapped
    if target.is_loopback:
        return "loopback address is blocked"
    if target.is_private:
        return "private address is blocked"
    if target.is_link_local:
        return "link-local address is blocked"
    if target.is_multicast:
        return "multicast address is blocked"
    if target.is_reserved:
        return "reserved address is blocked"
    if target.is_unspecified:
        return "unspecified address is blocked"
    if not target.is_global:
        return "non-global address is blocked"
    return ""


def _validate_ip_string(raw_ip: str) -> str:
    """Validate an IP string and return normalized IP if global, else raise BlockedTargetError."""
    clean_ip = raw_ip.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean_ip)
    reason = _non_global_reason(ip_obj)
    if reason:
        raise BlockedTargetError(reason)
    return str(ip_obj)


def _resolve_and_validate_host(hostname: str, port: int) -> str:
    """Resolve hostname via getaddrinfo, validate all records, and return first pinned IP."""
    records = socket.getaddrinfo(hostname, port)
    if not records:
        raise ValueError("DNS resolution returned no addresses")
    validated: list[str] = []
    for entry in records:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        validated.append(_validate_ip_string(str(sockaddr[0])))
    if not validated:
        raise ValueError("DNS resolution returned no usable addresses")
    return validated[0]


def validate_target(url: str) -> ValidatedTarget:
    """Validate scheme, port, hostname, and resolved IP addresses for a redirect hop."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in REDIRECT_ALLOWED_SCHEMES:
        raise BlockedTargetError(f"scheme '{scheme or 'empty'}' is not allowed")
    try:
        port = parts.port
    except ValueError as exc:
        raise BlockedTargetError("malformed port in URL") from exc
    if port is not None and port not in REDIRECT_ALLOWED_PORTS:
        raise BlockedTargetError(f"port {port} is not allowed")
    hostname = (parts.hostname or "").lower().rstrip(".")
    if not hostname:
        raise BlockedTargetError("missing hostname")
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise BlockedTargetError("localhost is blocked")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pinned_ip = _resolve_and_validate_host(hostname, effective_port)
    else:
        pinned_ip = _validate_ip_string(hostname)
    return ValidatedTarget(
        url=url, scheme=scheme, hostname=hostname, port=effective_port, pinned_ip=pinned_ip
    )
