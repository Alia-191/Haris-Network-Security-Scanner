"""Service identification: find out what really listens on an open port.

Probes are read-only. They never guess passwords and never write data. The two
credential checks are the public defaults: anonymous FTP and SNMP "public".
"""

from __future__ import annotations

import asyncio
import re

from . import ports as port_info
from . import protocols as proto
from .models import Service, clean
from .net import NETWORK_ERRORS, Endpoint, permissive_tls

PROBE_ERRORS = (*NETWORK_ERRORS, ValueError)

_PRODUCTS = [
    ("openssh", re.compile(r"OpenSSH[_ ](\d[\w.]*)")),
    ("vsftpd", re.compile(r"vsFTPd (\d[\w.]*)")),
    ("proftpd", re.compile(r"ProFTPD (\d[\w.]*)")),
    ("exim", re.compile(r"Exim (\d[\w.]*)")),
    ("apache", re.compile(r"Apache/(\d[\w.]*)")),
    ("nginx", re.compile(r"nginx/(\d[\w.]*)")),
    ("iis", re.compile(r"Microsoft-IIS/(\d[\w.]*)")),
    ("dropbear", re.compile(r"dropbear_(\d[\w.]*)")),
]


def identify_product(text: str) -> tuple[str, str]:
    for product, pattern in _PRODUCTS:
        match = pattern.search(text)
        if match:
            return product, match.group(1).rstrip(".")
    return "", ""


# --- Services that speak first -----------------------------------------------

async def probe_banner(endpoint: Endpoint, wait: float) -> Service | None:
    async with endpoint.connect() as (reader, _):
        data = await asyncio.wait_for(reader.read(1024), wait)
    if not data:
        return None
    service = Service(endpoint.port, banner=clean(data))
    service.product, service.version = identify_product(service.banner)
    lowered = service.banner.lower()
    mysql = proto.parse_mysql_greeting(data)
    if re.search(rb"(?m)^SSH-", data):
        service.name = "ssh"
        await _optional(_ssh_algorithms(endpoint, service))
    elif mysql is not None:
        service.name = "mysql"
        service.product = "mariadb" if "mariadb" in mysql.lower() else "mysql"
        service.version = mysql.split("-")[0]
        service.banner = clean(mysql) or "connection refused by server policy"
    elif data.startswith(b"RFB "):
        service.name = "vnc"
        await _optional(_vnc_security(endpoint, service))
    elif data.startswith(b"220"):
        is_ftp = "ftp" in lowered or (endpoint.port in (21, 2121) and "smtp" not in lowered)
        service.name = "ftp" if is_ftp else "smtp"
        if is_ftp:
            await _optional(_ftp_anonymous(endpoint, service))
    elif re.match(rb"\xff[\xfb-\xfe]", data) or re.search(r"(login|username):\s*$", lowered):
        service.name = "telnet"
    elif data.startswith(b"+OK"):
        service.name = "pop3"
    elif data.startswith(b"* OK"):
        service.name = "imap"
    return service


async def _optional(probe) -> None:
    """Run a follow-up probe. Its failure must not hide the service itself."""
    try:
        await probe
    except PROBE_ERRORS:
        pass


async def _ssh_algorithms(endpoint: Endpoint, service: Service) -> None:
    async with endpoint.connect() as (reader, writer):
        async def exchange():
            for _ in range(20):  # a server may send other lines before its version
                line = await reader.readline()
                if line.startswith(b"SSH-") or not line:
                    break
            writer.write(b"SSH-2.0-Haris_1.0\r\n")
            await writer.drain()
            length = int.from_bytes(await reader.readexactly(4), "big")
            if not 2 <= length <= 35000:
                raise ValueError("bad SSH packet length")
            packet = await reader.readexactly(length)
            return proto.parse_kexinit(packet[1:length - packet[0]])

        service.data["algorithms"] = await asyncio.wait_for(exchange(), endpoint.timeout)


async def _vnc_security(endpoint: Endpoint, service: Service) -> None:
    async with endpoint.connect() as (reader, writer):
        async def exchange():
            version = await reader.readexactly(12)
            writer.write(version)
            await writer.drain()
            if version >= b"RFB 003.007":
                count = (await reader.readexactly(1))[0]
                return list(await reader.readexactly(count))
            return [int.from_bytes(await reader.readexactly(4), "big")]

        service.data["security_types"] = await asyncio.wait_for(exchange(), endpoint.timeout)


async def _ftp_anonymous(endpoint: Endpoint, service: Service) -> None:
    async with endpoint.connect() as (reader, writer):
        async def reply() -> bytes:
            while True:
                line = await reader.readline()
                if not line or re.match(rb"\d{3} ", line):
                    return line

        async def exchange() -> bool:
            await reply()
            writer.write(b"USER anonymous\r\n")
            await writer.drain()
            answer = await reply()
            if answer.startswith(b"331"):
                writer.write(b"PASS audit@example.com\r\n")
                await writer.drain()
                answer = await reply()
            writer.write(b"QUIT\r\n")
            return answer.startswith(b"230")

        service.data["anonymous"] = await asyncio.wait_for(exchange(), endpoint.timeout)


# --- Services that wait for a request ----------------------------------------

async def http_get(endpoint: Endpoint, path: str, tls: bool) -> dict:
    host = endpoint.name or (f"[{endpoint.ip}]" if ":" in endpoint.ip else endpoint.ip)
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host}:{endpoint.port}\r\nUser-Agent: Haris/1.0 (security audit)\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()
    raw = await endpoint.exchange(request, tls=permissive_tls() if tls else None, until_close=True)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    match = re.match(r"HTTP/\d\.\d (\d{3})", lines[0])
    if not match:
        raise ValueError("not an HTTP reply")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = clean(value, 500)
    return {"status": int(match.group(1)), "headers": headers, "body": body.decode("utf-8", "replace")}


async def probe_http(endpoint: Endpoint, tls: bool = False) -> Service:
    page = await http_get(endpoint, "/", tls)
    headers, body = page["headers"], page["body"]
    if not tls and page["status"] == 400 and re.search(r"HTTPS (port|server)|SSL-enabled", body, re.I):
        raise ValueError("this port expects TLS")
    service = Service(endpoint.port, name="https" if tls else "http", tls=tls, banner=headers.get("server", ""))
    service.product, service.version = identify_product(service.banner)
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    service.data.update(
        status=page["status"],
        headers={k: v for k, v in headers.items() if k != "set-cookie"},
        title=clean(title.group(1), 100) if title else "",
        password_form=bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", body, re.I)),
        directory_listing=bool(re.search(r"<title>\s*(Index of /|Directory listing for /)", body, re.I)),
        exposed_files=[],
    )
    if '"cluster_name"' in body and '"lucene_version"' in body:
        service.name = service.product = "elasticsearch"
        match = re.search(r'"number"\s*:\s*"([\d.]+)"', body)
        service.version = match.group(1) if match else ""
        return service

    async def fetch(path: str) -> dict:
        try:
            return await http_get(endpoint, path, tls)
        except PROBE_ERRORS:
            return {"status": 0, "headers": {}, "body": ""}

    version = await fetch("/version")
    if version["status"] == 200 and '"ApiVersion"' in version["body"] and '"MinAPIVersion"' in version["body"]:
        service.name = service.product = "docker-api"
        match = re.search(r'"Version"\s*:\s*"([\w.\-]+)"', version["body"])
        service.version = match.group(1) if match else ""
        return service

    git = await fetch("/.git/HEAD")
    if git["status"] == 200 and re.match(r"ref: refs/|[0-9a-f]{40}\s*$", git["body"]):
        service.data["exposed_files"].append("/.git/HEAD")
    env = await fetch("/.env")
    # Only the fact is recorded. The values are secrets and never leave this function.
    if env["status"] == 200 and "<" not in env["body"][:200] and re.search(r"(?m)^[A-Z][A-Z0-9_]*=", env["body"]):
        service.data["exposed_files"].append("/.env")
    return service


async def probe_tls(endpoint: Endpoint) -> Service:
    legacy = []
    for label, version in proto.LEGACY_TLS.items():
        try:
            reply = await endpoint.exchange(proto.legacy_client_hello(version))
            if proto.server_hello_version(reply) == version:
                legacy.append(label)
        except PROBE_ERRORS:
            pass
    details: dict = {"legacy": legacy}
    try:
        async with endpoint.connect(permissive_tls()) as (_, writer):
            session = writer.get_extra_info("ssl_object")
            details["version"] = session.version()
            certificate = session.getpeercert(binary_form=True)
        if certificate:
            details["certificate"] = proto.parse_certificate(certificate)
    except PROBE_ERRORS:
        if not legacy and "version" not in details:
            raise
    try:
        service = await probe_http(endpoint, tls=True)
    except PROBE_ERRORS:
        service = Service(endpoint.port, name="tls", tls=True)
    service.data["tls"] = details
    return service


async def probe_redis(endpoint: Endpoint) -> Service:
    reply = await endpoint.exchange(b"PING\r\n")
    if not reply.startswith((b"+PONG", b"-NOAUTH", b"-DENIED")):
        raise ValueError("not Redis")
    service = Service(endpoint.port, name="redis", product="redis", banner=clean(reply))
    service.data["open"] = reply.startswith(b"+PONG")
    if service.data["open"]:
        info = (await endpoint.exchange(b"INFO server\r\n")).decode("utf-8", "replace")
        if "server_name:valkey" in info:
            service.product = "valkey"
        match = re.search(rf"^{service.product}_version:([\w.]+)", info, re.M)
        service.version = match.group(1) if match else ""
    return service


async def probe_memcached(endpoint: Endpoint) -> Service:
    reply = await endpoint.exchange(b"version\r\n")
    if not reply.startswith(b"VERSION "):
        raise ValueError("not memcached")
    return Service(endpoint.port, name="memcached", product="memcached", version=clean(reply[8:], 30), banner=clean(reply), data={"open": True})


async def probe_mongodb(endpoint: Endpoint) -> Service:
    async def command(name: str, **extra: int) -> dict:
        async with endpoint.connect() as (reader, writer):
            async def exchange():
                writer.write(proto.mongo_command(name, **extra))
                await writer.drain()
                size = await reader.readexactly(4)
                length = int.from_bytes(size, "little")
                if not 26 <= length <= 1_000_000:
                    raise ValueError("not MongoDB")
                return size + await reader.readexactly(length - 4)

            return proto.parse_mongo(await asyncio.wait_for(exchange(), endpoint.timeout))

    build = await command("buildInfo")
    service = Service(endpoint.port, name="mongodb", product="mongodb", version=clean(str(build.get("version", "")), 30))
    listing = await command("listDatabases", nameOnly=1)
    service.data["open"] = listing.get("ok") == 1
    return service


async def probe_mqtt(endpoint: Endpoint) -> Service:
    reply = await endpoint.exchange(proto.mqtt_connect())
    if len(reply) < 4 or reply[:2] != b"\x20\x02":
        raise ValueError("not MQTT")
    return Service(endpoint.port, name="mqtt", data={"open": reply[3] == 0})


async def probe_postgresql(endpoint: Endpoint) -> Service:
    reply = await endpoint.exchange(proto.POSTGRES_SSL_REQUEST, limit=1)
    if reply not in (b"S", b"N"):
        raise ValueError("not PostgreSQL")
    return Service(endpoint.port, name="postgresql", product="postgresql", data={"tls_supported": reply == b"S"})


async def probe_smb(endpoint: Endpoint) -> Service:
    service = Service(endpoint.port, name="smb")
    errors = 0
    try:
        service.data["smb1"] = proto.smb1_accepted(await endpoint.exchange(proto.smb1_negotiate()))
    except PROBE_ERRORS:
        errors += 1
    try:
        service.data.update(proto.parse_smb2_negotiate(await endpoint.exchange(proto.smb2_negotiate())))
    except PROBE_ERRORS:
        errors += 1
    if errors == 2 or (errors and not service.data.get("smb1") and "dialect" not in service.data):
        raise ValueError("not SMB")
    return service


async def probe_rdp(endpoint: Endpoint) -> Service:
    return Service(endpoint.port, name="rdp", data=proto.parse_rdp(await endpoint.exchange(proto.rdp_request())))


async def probe_snmp(ip: str, port: int = 161, timeout: float = 2.0) -> Service | None:
    loop = asyncio.get_running_loop()
    answer: asyncio.Future = loop.create_future()

    class Client(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if not answer.done():
                answer.set_result(data)

        def error_received(self, exc):
            if not answer.done():
                answer.set_exception(exc)

    try:
        transport, _ = await loop.create_datagram_endpoint(Client, remote_addr=(ip, port))
    except OSError:
        return None
    try:
        transport.sendto(proto.snmp_get_sysdescr())
        description = proto.parse_snmp_sysdescr(await asyncio.wait_for(answer, timeout))
    except PROBE_ERRORS:
        return None
    finally:
        transport.close()
    return Service(port, transport="udp", name="snmp", banner=clean(description), data={"open": True})


_ACTIVE = {
    "http": probe_http, "tls": probe_tls, "redis": probe_redis, "memcached": probe_memcached,
    "mongodb": probe_mongodb, "mqtt": probe_mqtt, "postgresql": probe_postgresql, "smb": probe_smb, "rdp": probe_rdp,
}
_FALLBACK = ("tls", "http", "redis", "mongodb", "memcached", "mqtt")


async def identify(endpoint: Endpoint) -> Service:
    """Try the expected protocol first, then listen for a banner, then guess."""
    if endpoint.port in port_info.NEVER_PROBE:
        return Service(endpoint.port, name="printer")
    hint = port_info.PROBE_HINTS.get(endpoint.port)

    async def attempt(name: str) -> Service | None:
        try:
            return await _ACTIVE[name](endpoint)
        except PROBE_ERRORS:
            return None

    if hint and (service := await attempt(hint)):
        return service
    # Mail and FTP servers may look up our name before they greet us.
    slow = endpoint.port in (21, 22, 23, 25, 110, 143, 587, 3306)
    try:
        if service := await probe_banner(endpoint, max(endpoint.timeout, 6.0) if slow else min(endpoint.timeout, 1.5)):
            return service
    except PROBE_ERRORS:
        pass
    if endpoint.port not in port_info.NAMES:
        for name in _FALLBACK:
            if name != hint and (service := await attempt(name)):
                return service
    return Service(endpoint.port, name=port_info.NAMES.get(endpoint.port, "unknown"))
