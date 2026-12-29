"""Practice lab: harmless imitations of badly configured services.

Nothing here is really vulnerable. Each service only sends the replies a real
misconfigured one would send, and listens on 127.0.0.1 only.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
import struct
from importlib import resources

from .ports import LAB

HOST = "127.0.0.1"


def _packet(payload: bytes) -> bytes:
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + b"\0" * padding


def kexinit(kex: str, host_key: str, ciphers: str, macs: str) -> bytes:
    fields = (kex, host_key, ciphers, ciphers, macs, macs, "none", "none", "", "")
    body = b"".join(struct.pack(">I", len(f)) + f.encode() for f in fields)
    return b"\x14" + b"\0" * 16 + body + b"\0" * 5


async def _ftp(reader, writer):
    writer.write(b"220 (vsFTPd 2.3.4)\r\n")
    replies = {b"USER": b"331 Please specify the password.\r\n", b"PASS": b"230 Login successful.\r\n"}
    while line := await reader.readline():
        command = line[:4].upper()
        writer.write(replies.get(command, b"221 Goodbye.\r\n" if command == b"QUIT" else b"502 Lab service.\r\n"))
        await writer.drain()
        if command == b"QUIT":
            return


async def _ssh(reader, writer):
    writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
    if (await reader.readline()).startswith(b"SSH-"):
        writer.write(_packet(kexinit(
            "curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519,ssh-dss",
            "chacha20-poly1305@openssh.com,aes256-ctr,3des-cbc", "hmac-sha2-256-etm@openssh.com,hmac-md5",
        )))
        await writer.drain()


async def _telnet(reader, writer):
    writer.write(b"\xff\xfd\x18\xff\xfb\x01\r\nrouter login: ")
    await reader.read(64)


async def _redis(reader, writer):
    while line := await reader.readline():
        if line.upper().startswith(b"PING"):
            writer.write(b"+PONG\r\n")
        elif line.upper().startswith(b"INFO"):
            info = b"# Server\r\nredis_version:7.2.4\r\n"
            writer.write(b"$%d\r\n%s\r\n" % (len(info), info))
        else:
            writer.write(b"-ERR unknown command\r\n")
        await writer.drain()


_PAGES = {
    "/": ("text/html", "<html><title>Router admin</title><form><input name=user><input type='password' name=pass></form></html>"),
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/.env": ("text/plain", "DB_PASSWORD=this-is-a-lab-value\n"),
}


async def _http(reader, writer):
    request = (await reader.readline()).decode("latin-1").split(" ")
    while (await reader.readline()).strip():
        pass
    kind, body = _PAGES.get(request[1] if len(request) > 1 else "", (None, ""))
    status = "200 OK" if kind else "404 Not Found"
    writer.write(
        f"HTTP/1.1 {status}\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: {kind or 'text/plain'}\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode()
    )
    await writer.drain()


async def _https(reader, writer):
    await reader.readline()
    while (await reader.readline()).strip():
        pass
    body = b"<html><title>Intranet</title></html>"
    writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    await writer.drain()


def _guard(handler):
    async def run(reader, writer):
        try:
            await asyncio.wait_for(handler(reader, writer), 30)
        except (OSError, asyncio.TimeoutError, ValueError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()
    return run


@contextlib.asynccontextmanager
async def running_lab():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with resources.as_file(resources.files("haris").joinpath("data/lab.pem")) as path:
        context.load_cert_chain(path)
    handlers = [_ftp, _ssh, _telnet, _redis, _http, _https]
    servers = []
    try:
        for port, handler in zip(LAB, handlers):
            servers.append(await asyncio.start_server(_guard(handler), HOST, port, ssl=context if handler is _https else None))
        yield
    finally:
        for server in servers:
            server.close()


async def serve_forever() -> None:
    async with running_lab():
        await asyncio.Event().wait()
