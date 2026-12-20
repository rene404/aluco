"""DNS-Umgehung erkennen, Teil 2 (#82): Verbindungen eines Laptops an AdGuard vorbei.

Grundlage sind die Verbindungen, die der Laptop-Agent mit ``ALUCO_AGENT_TRAFFIC`` meldet.
Drei Muster:

- **DoT/DoQ:** Port 853 – DNS über TLS oder QUIC, egal wohin. Dieser Port dient sonst
  kaum etwas anderem.
- **DoH:** Port 443 zu einem bekannten öffentlichen Resolver (Liste unten, ergänzbar mit
  ``ALUCO_AGENT_DOH_EXTRA``). DNS über HTTPS zu einem unbekannten Server ist von gewöhnlichem
  HTTPS nicht zu unterscheiden – das erkennt nur Teil 1 (``dns_silence``) am Ausbleiben der
  Anfragen.
- **DNS:** Port 53 zu einer öffentlichen Adresse – ein fest eingetragener DNS-Server.
"""

from __future__ import annotations

import ipaddress

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# Große öffentliche Resolver mit festen Anycast-Adressen. Bewusst kurz und nur Adressen, die
# die Anbieter selbst als DNS-Server veröffentlichen; Lücken füllt ALUCO_AGENT_DOH_EXTRA.
RESOLVERS: tuple[Network, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        # Cloudflare (auch 1.1.1.2/3: Filter-Varianten)
        "1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "1.1.1.3/32", "1.0.0.3/32",
        "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
        "2606:4700:4700::1112/128", "2606:4700:4700::1002/128",
        "2606:4700:4700::1113/128", "2606:4700:4700::1003/128",
        # Google
        "8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
        # Quad9
        "9.9.9.9/32", "149.112.112.112/32", "9.9.9.10/32", "149.112.112.10/32",
        "9.9.9.11/32", "149.112.112.11/32",
        "2620:fe::fe/128", "2620:fe::9/128", "2620:fe::10/128", "2620:fe::fe:10/128",
        "2620:fe::11/128", "2620:fe::fe:11/128",
        # OpenDNS (Cisco)
        "208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32",
        "2620:119:35::35/128", "2620:119:53::53/128",
        # AdGuard DNS (öffentlicher Dienst, nicht das eigene AdGuard Home)
        "94.140.14.14/32", "94.140.15.15/32", "94.140.14.15/32", "94.140.15.16/32",
        "94.140.14.140/32", "94.140.14.141/32",
        "2a10:50c0::ad1:ff/128", "2a10:50c0::ad2:ff/128",
    )
)  # fmt: skip

DOT_PORT = 853
DOH_PORT = 443
DNS_PORT = 53


def bypass_kind(
    remote: str, port: int, protocol: str, extra: tuple[Network, ...] = ()
) -> str | None:
    """Art der Umgehung ("DoT", "DoQ", "DoH", "DNS"); None, wenn AdGuard nicht umgangen wird."""
    try:
        ip = ipaddress.ip_address(remote.split("%")[0])
    except ValueError:
        return None
    if not ip.is_global:
        return None  # Heimnetz, Tailnet (100.64/10) usw. – dort steht AdGuard
    if port == DOT_PORT:
        return "DoQ" if protocol == "udp" else "DoT"
    if port == DNS_PORT:
        return "DNS"
    if port == DOH_PORT and any(ip in net for net in (*RESOLVERS, *extra)):
        return "DoH"
    return None
