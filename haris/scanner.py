"""Orchestration: discover hosts, find open ports, identify, then check."""

from __future__ import annotations

import asyncio
import errno
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import __version__
from .checks import run_checks
from .models import HostResult, ScanResult, Target
from .net import Endpoint
from .ports import DISCOVERY
from .probes import identify, probe_snmp

_REFUSED = {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", errno.ECONNREFUSED)}
_EXHAUSTED = {errno.EMFILE, errno.ENFILE}


@dataclass
class ScanConfig:
    ports: list[int]
    concurrency: int = 200
    per_host: int = 20
    # Windows retries a refused connection for about two seconds.
    timeout: float = 3.0 if sys.platform == "win32" else 1.5
    udp: bool = True
    skip_discovery: bool = False
    progress: Callable[[str], None] = field(default=lambda message: None)


async def port_state(ip: str, port: int, timeout: float) -> str:
    """Return "open", "closed" (the host answered) or "filtered" (silence)."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (asyncio.TimeoutError, TimeoutError):
        return "filtered"
    except OSError as exc:
        if exc.errno in _EXHAUSTED:
            raise RuntimeError("too many open sockets; use a lower --concurrency") from exc
        return "closed" if exc.errno in _REFUSED else "filtered"
    writer.close()
    return "open"


def ping_command(ip: str, platform: str = sys.platform) -> list[str]:
    if platform == "win32":
        return ["ping", "-n", "1", "-w", "1500", ip]
    if platform == "darwin":
        return ["ping", "-c", "1", "-W", "1500", ip]
    return ["ping", "-c", "1", "-W", "2", ip]


async def ping(ip: str) -> bool:
    try:
        process = await asyncio.create_subprocess_exec(
            *ping_command(ip), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
        )
    except OSError:
        return False
    try:
        output, _ = await asyncio.wait_for(process.communicate(), 5)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        return False
    # Windows exits with 0 for "Destination host unreachable", so look for a real reply.
    return process.returncode == 0 and b"ttl=" in output.lower()


class Scanner:
    def __init__(self, config: ScanConfig):
        self.config = config
        self._slots = asyncio.Semaphore(config.concurrency)
        self._pings = asyncio.Semaphore(32)

    async def _state(self, ip: str, port: int) -> str:
        async with self._slots:
            return await port_state(ip, port, self.config.timeout)

    async def is_alive(self, target: Target) -> bool:
        states = await asyncio.gather(*(self._state(target.ip, p) for p in DISCOVERY))
        if any(state != "filtered" for state in states):
            return True
        async with self._pings:
            return await ping(target.ip)

    async def open_ports(self, ip: str) -> list[int]:
        found: list[int] = []
        queue = iter(self.config.ports)

        async def worker():
            for port in queue:
                if await self._state(ip, port) == "open":
                    found.append(port)

        await asyncio.gather(*(worker() for _ in range(self.config.per_host)))
        return sorted(found)

    async def scan_host(self, target: Target) -> HostResult:
        self.config.progress(f"scanning {target.label}")
        result = HostResult(target.ip, target.name)
        limiter = asyncio.Semaphore(4)  # be gentle with small devices
        endpoints = [
            Endpoint(target.ip, port, max(3.0, self.config.timeout), limiter, target.name)
            for port in await self.open_ports(target.ip)
        ]
        result.services = list(await asyncio.gather(*(identify(e) for e in endpoints)))
        if self.config.udp and (snmp := await probe_snmp(target.ip)):
            result.services.append(snmp)
        for service in result.services:
            result.findings.extend(run_checks(target, service))
        self.config.progress(f"finished {target.label}: {len(result.services)} services, {len(result.findings)} findings")
        return result

    async def run(self, targets: list[Target], specs: list[str]) -> ScanResult:
        started = datetime.now(timezone.utc)
        alive = targets
        if not self.config.skip_discovery:
            self.config.progress(f"looking for live hosts among {len(targets)} addresses")
            flags = await asyncio.gather(*(self.is_alive(t) for t in targets))
            alive = [t for t, up in zip(targets, flags) if up]
            self.config.progress(f"{len(alive)} live hosts")
        hosts_at_once = asyncio.Semaphore(16)

        async def limited(target: Target) -> HostResult:
            async with hosts_at_once:
                return await self.scan_host(target)

        hosts = await asyncio.gather(*(limited(t) for t in alive))
        return ScanResult(
            tool_version=__version__,
            started=started.isoformat(timespec="seconds"),
            finished=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            targets=specs,
            ports=self.config.ports,
            udp=self.config.udp,
            addresses_scanned=len(targets),
            hosts=[h for h in hosts if h.services or not self.config.skip_discovery],
        )
