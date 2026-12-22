"""SSRF prevention and strict website URL target validation."""

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

from ..utils.errors import ValidationError

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "0.0.0.0",
    "::1",
    "::",
}

BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def _check_ip_allowed(ip_str: str) -> None:
    """Reject private, loopback, link-local, multicast, reserved, or metadata IP addresses."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address resolved: {ip_str}") from exc

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise ValidationError(f"Target resolves to restricted or private network address ({ip_obj}).")

    for net in BLOCKED_NETWORKS:
        if ip_obj in net:
            raise ValidationError(f"Target resolves to blocked network range ({ip_obj}).")


def validate_target_url(raw_url: str, resolve_dns: bool = True) -> dict:
    """
    Validate a website URL target against SSRF controls:
    - Only http / https schemes
    - No embedded username/password credentials
    - Reject localhost, private/internal IPs, and cloud metadata endpoints
    - Resolve DNS and validate every returned address
    """
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("Target URL is required.")

    cleaned = raw_url.strip()
    if len(cleaned) > 512:
        raise ValidationError("Target URL must not exceed 512 characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValidationError("Only HTTP and HTTPS target URLs are permitted.")

    if not parsed.netloc or not parsed.hostname:
        raise ValidationError("Target URL must include a valid hostname.")

    if parsed.username or parsed.password:
        raise ValidationError("Embedded credentials in URLs are not permitted.")

    hostname = parsed.hostname.lower().strip(".")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise ValidationError("Localhost and internal hostnames are blocked for security.")

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        _check_ip_allowed(hostname)
        resolved_ips = [hostname]
    except ValueError:
        resolved_ips = []
        if resolve_dns:
            try:
                addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
            except socket.gaierror as exc:
                raise ValidationError(f"Unable to resolve target hostname '{hostname}'.") from exc

            for entry in addr_info:
                sockaddr = entry[4]
                if sockaddr:
                    ip_val = sockaddr[0]
                    _check_ip_allowed(ip_val)
                    if ip_val not in resolved_ips:
                        resolved_ips.append(ip_val)

            if not resolved_ips:
                raise ValidationError(f"Target hostname '{hostname}' did not resolve to any valid public IP address.")

    return {
        "normalized_url": cleaned,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "port": parsed.port,
        "resolved_ips": resolved_ips,
    }


def validate_url_redirects(raw_url: str, max_redirects: int = 5, timeout: int = 5) -> dict:
    """
    Validate initial URL and follow redirects manually, revalidating every hop against SSRF rules.
    """
    current_url = raw_url
    hops: list[str] = []

    for _ in range(max_redirects + 1):
        meta = validate_target_url(current_url, resolve_dns=True)
        hops.append(meta["normalized_url"])
        try:
            resp = requests.head(
                meta["normalized_url"],
                allow_redirects=False,
                timeout=timeout,
                headers={"User-Agent": "Zyron-AI-TargetValidator/2.4"},
            )
        except requests.RequestException as exc:
            raise ValidationError(f"Unable to reach target URL: {exc}") from exc

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            if not location:
                break
            next_url = urljoin(meta["normalized_url"], location)
            current_url = next_url
            continue
        return {
            "final_url": meta["normalized_url"],
            "status_code": resp.status_code,
            "hops": hops,
            "resolved_ips": meta["resolved_ips"],
        }

    raise ValidationError(f"Target URL exceeded maximum redirect limit ({max_redirects}).")
