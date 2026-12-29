#!/usr/bin/env python3
"""Pure helpers for Cloudflare's IP ranges, kept free of any BunkerWeb import so they can be unit-tested."""

from ipaddress import ip_network
from typing import Iterable, List

# Every address of these ranges is trusted to tell who the visitor is, so an absurdly wide one is refused.
MIN_PREFIX_LENGTH = {4: 8, 6: 16}


def parse_ranges(text: str, version: int) -> List[str]:
    """The ranges of one IP version, one per line. Raises ValueError on any doubt: a list is never half used."""
    ranges = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        network = ip_network(line)
        # Python accepts an IPv6 zone ("fe80::%eth0/64"), nginx refuses the whole configuration for it.
        if network.version != version or "%" in line:
            raise ValueError(f"{line!r} is not an IPv{version} range")
        if network.prefixlen < MIN_PREFIX_LENGTH[version]:
            raise ValueError(f"{line!r} is too wide")
        ranges.append(str(network))
    if not ranges:
        raise ValueError(f"no IPv{version} range")
    return ranges


def render_conf(ranges: Iterable[str]) -> bytes:
    """trusted_ips.conf: included as is by nginx, and parsed by cloudflare_helpers.lua."""
    return "".join(("# Cloudflare's IP ranges, written by cf-trusted-ips-download.py\n", *(f"set_real_ip_from {ip_range};\n" for ip_range in ranges))).encode()
