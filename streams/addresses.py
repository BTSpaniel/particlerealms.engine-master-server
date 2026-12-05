# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
The address check: the relay connects only to public IPv4 addresses.

The relay's traffic leaves from the machine it runs on. To that machine,
"private addresses" are its own network: its router, its other services, its
loopback. A name anyone can register may point at any of them. So a name is
resolved here, **every** address it resolves to must pass, and the connection
is then made to one of those addresses, not to the name again.

IPv4 only. Home devices often have public IPv6 addresses, which a check like
this would pass.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket


class AddressRefused(Exception):
    """The name resolves to an address the relay will not connect to."""


class NameNotFound(Exception):
    """The name does not resolve."""


def is_public_ipv4(text: str) -> bool:
    """Whether this is an IPv4 address on the public internet."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return (address.version == 4 and address.is_global and not address.is_multicast and not address.is_reserved
            and not address.is_loopback and not address.is_link_local and not address.is_private
            and not address.is_unspecified)


async def system_resolve(host: str, port: int) -> list[str]:
    """The IPv4 addresses a name resolves to, as the operating system finds them."""
    loop = asyncio.get_running_loop()
    try:
        rows = await loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise NameNotFound(host) from error
    return [row[4][0] for row in rows]


async def resolve_public(host: str, port: int, resolve=system_resolve) -> str:
    """
    Resolve a name and return the one address to connect to.

    Raises NameNotFound when it does not resolve, and AddressRefused when any
    address it resolves to is not a public IPv4 address. An address written
    out is checked the same way.
    """
    try:
        written = ipaddress.ip_address(host)
    except ValueError:
        written = None
    if written is not None:
        # An address written out is not looked up: it is the address.
        if not is_public_ipv4(host):
            raise AddressRefused(host)
        return host
    addresses = await resolve(host, port)
    if not addresses:
        raise NameNotFound(host)
    if not all(is_public_ipv4(address) for address in addresses):
        raise AddressRefused(host)
    return addresses[0]
