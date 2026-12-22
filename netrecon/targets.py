"""Target validation and DNS resolution."""

import ipaddress
import socket
from urllib.parse import urlparse


def _parse_ip(raw: str) -> str | None:
    candidate = raw.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def normalize_target(value: str) -> str:
    """Normalize a hostname, domain, URL, IPv4 address, or IPv6 address."""
    value = value.strip()
    if not value:
        raise ValueError("Target cannot be empty.")

    direct_ip = _parse_ip(value)
    if direct_ip is not None:
        return direct_ip

    parsed = urlparse(value if "://" in value else f"//{value}")
    host = parsed.hostname
    if not host:
        raise ValueError("Invalid target. Enter a hostname, domain, or IP address.")

    host = host.rstrip(".")
    parsed_host_ip = _parse_ip(host)
    if parsed_host_ip is not None:
        return parsed_host_ip

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Target hostname is not valid.") from exc

    if len(host) > 253 or not host:
        raise ValueError("Target hostname is not valid.")

    labels = host.split(".")
    for label in labels:
        if (not label or len(label) > 63 or label.startswith("-")
                or label.endswith("-")
                or not all(ch.isalnum() or ch == "-" for ch in label)):
            raise ValueError("Target hostname is not valid.")
    return host


def resolve_target(target: str) -> list[str]:
    """Resolve a hostname or return the supplied IP address."""
    direct_ip = _parse_ip(target)
    if direct_ip is not None:
        return [direct_ip]

    try:
        records = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for {target}: {exc}") from exc

    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise ValueError(f"No IP addresses found for {target}.")
    return addresses
