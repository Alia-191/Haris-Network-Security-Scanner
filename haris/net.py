"""Small asyncio helpers. Every read is bounded in both time and size."""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import warnings
from dataclasses import dataclass

NETWORK_ERRORS = (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError, EOFError)


@dataclass
class Endpoint:
    """One TCP port plus the limits that apply to talking to it."""

    ip: str
    port: int
    timeout: float = 3.0
    limiter: asyncio.Semaphore | None = None
    name: str = ""

    @contextlib.asynccontextmanager
    async def connect(self, tls: ssl.SSLContext | None = None):
        async with self.limiter or contextlib.nullcontext():
            kwargs = {"ssl": tls, "server_hostname": self.name or None} if tls else {}
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.ip, self.port, **kwargs), self.timeout
            )
            try:
                yield reader, writer
            finally:
                writer.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), 1)

    async def exchange(self, payload: bytes, limit: int = 65536, tls=None, until_close: bool = False) -> bytes:
        """Send one payload and return the reply (the first chunk, or all of it)."""
        async with self.connect(tls) as (reader, writer):
            writer.write(payload)
            await writer.drain()
            if until_close:
                return await read_until_close(reader, limit, self.timeout)
            return await asyncio.wait_for(reader.read(limit), self.timeout)


async def read_until_close(reader, limit: int, timeout: float) -> bytes:
    data = b""

    async def pump():
        nonlocal data
        while len(data) < limit:
            chunk = await reader.read(min(16384, limit - len(data)))
            if not chunk:
                return
            data += chunk

    with contextlib.suppress(*NETWORK_ERRORS):
        await asyncio.wait_for(pump(), timeout)
    return data


def permissive_tls() -> ssl.SSLContext:
    """A context that accepts anything: it inspects servers, it does not trust them."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with contextlib.suppress(ssl.SSLError, ValueError), warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.set_ciphers("ALL:@SECLEVEL=0")
        context.minimum_version = ssl.TLSVersion.TLSv1
    return context
