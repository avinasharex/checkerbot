from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any

import aiohttp.abc


class SSRFBlockedError(ValueError):
    """Raised when a hostname resolves to a private, loopback, or reserved IP range."""


_EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
)


def is_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True

    return any(ip in net for net in _EXTRA_BLOCKED_NETWORKS)


async def resolve_and_validate_host(
    host: str, port: int = 80, family: int = socket.AF_UNSPEC
) -> list[dict[str, Any]]:
    clean_host = host.strip().strip("[]").lower()
    if not clean_host or clean_host in {"localhost", "localhost.localdomain"}:
        raise SSRFBlockedError(f"Blocked local hostname: {host}")

    try:
        literal_ip = ipaddress.ip_address(clean_host)
        if is_ip_blocked(literal_ip):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {literal_ip}")
        addr_family = socket.AF_INET6 if literal_ip.version == 6 else socket.AF_INET
        return [
            {
                "hostname": host,
                "host": str(literal_ip),
                "port": port,
                "family": addr_family,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            }
        ]
    except ValueError:
        pass

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(
            clean_host,
            port,
            family=family,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise ConnectionError(f"DNS resolution failed for {host}: {exc}") from exc

    if not infos:
        raise ConnectionError(f"No DNS records found for {host}")

    validated_records: list[dict[str, Any]] = []
    seen_ips: set[str] = set()

    for fam, _socktype, proto, _canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if is_ip_blocked(ip_obj):
            raise SSRFBlockedError(
                f"SSRF protection blocked {host} -> {ip_str} (non-public IP range)"
            )
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            validated_records.append(
                {
                    "hostname": host,
                    "host": ip_str,
                    "port": port,
                    "family": fam,
                    "proto": proto,
                    "flags": socket.AI_NUMERICHOST,
                }
            )

    return validated_records


async def validate_hostname_ssrf(host: str, port: int = 443) -> str:
    records = await resolve_and_validate_host(host, port=port)
    return records[0]["host"]


class SafePinnedResolver(aiohttp.abc.AbstractResolver):
    """Custom aiohttp resolver that blocks private/reserved IPs and pins validated IPs."""

    async def resolve(
        self, host: str, port: int = 0, family: int = socket.AF_INET
    ) -> list[dict[str, Any]]:
        return await resolve_and_validate_host(host, port=port, family=family)

    async def close(self) -> None:
        return None
