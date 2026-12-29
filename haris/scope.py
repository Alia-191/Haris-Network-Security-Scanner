"""Target parsing and the authorization guard.

Private and loopback addresses are allowed. Anything else must be listed in a
scope file, which stands for the written permission a tester needs.
"""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path

from .models import Target

MAX_ADDRESSES = 4096

_LOCAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10",
    )
]


class ScopeError(ValueError):
    """A target is malformed, too large or not authorized."""


def load_scope_file(path: str | Path) -> list:
    networks = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise ScopeError(f"{path}, line {number}: {exc}") from exc
    return networks


def is_authorized(ip: str, extra_networks=()) -> bool:
    address = ipaddress.ip_address(ip)
    return any(
        address.version == net.version and address in net
        for net in (*_LOCAL_NETWORKS, *extra_networks)
    )


def _expand(spec: str) -> list[Target]:
    if "/" in spec:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid network '{spec}': {exc}") from exc
        if network.num_addresses > MAX_ADDRESSES:
            raise ScopeError(f"'{spec}' has more than {MAX_ADDRESSES} addresses; split it into smaller networks")
        return [Target(str(ip)) for ip in network.hosts()]
    if "-" in spec:
        first, last = spec.split("-", 1)
        try:
            start = ipaddress.IPv4Address(first)
            end = ipaddress.IPv4Address(last if "." in last else first.rsplit(".", 1)[0] + "." + last)
        except ValueError:
            pass  # a hostname may contain a dash
        else:
            if end < start:
                raise ScopeError(f"range '{spec}' ends before it starts")
            if int(end) - int(start) >= MAX_ADDRESSES:
                raise ScopeError(f"'{spec}' has more than {MAX_ADDRESSES} addresses")
            return [Target(str(ipaddress.IPv4Address(i))) for i in range(int(start), int(end) + 1)]
    try:
        return [Target(str(ipaddress.ip_address(spec)))]
    except ValueError:
        pass
    try:
        info = socket.getaddrinfo(spec, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise ScopeError(f"cannot resolve '{spec}'") from exc
    # Pin the first address: the scan must reach the address that was checked.
    return [Target(info[0][4][0], spec)]


def resolve_targets(specs: list[str], extra_networks=()) -> list[Target]:
    targets: dict[str, Target] = {}
    for spec in specs:
        for target in _expand(spec.strip()):
            if not is_authorized(target.ip, extra_networks):
                raise ScopeError(
                    f"{target.label} is a public address outside the authorized scope. "
                    "Scan it only with written permission from its owner, and list it in a file passed with --scope-file."
                )
            targets.setdefault(target.ip, target)
    if len(targets) > MAX_ADDRESSES:
        raise ScopeError(f"more than {MAX_ADDRESSES} addresses in total")
    return list(targets.values())
