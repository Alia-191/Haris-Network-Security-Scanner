"""End-to-end tests against services on the loopback interface."""

import asyncio
import contextlib
import json
import shutil
import socket
import struct
import subprocess
import time

import pytest

from haris import lab, probes, protocols as proto
from haris.cli import main
from haris.models import Target
from haris.net import Endpoint
from haris.ports import LAB
from haris.scanner import ScanConfig, Scanner, ping_command


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.asynccontextmanager
async def serve(handler):
    async def run(reader, writer):
        with contextlib.suppress(Exception):
            await handler(reader, writer)
        writer.close()
    server = await asyncio.start_server(run, "127.0.0.1", 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


def replying(answer):
    async def handler(reader, writer):
        await reader.read(4096)
        writer.write(answer)
        await writer.drain()
    return handler


def test_lab_scan_finds_every_planted_issue():
    async def go():
        async with lab.running_lab():
            return await Scanner(ScanConfig(LAB, udp=False)).run([Target("127.0.0.1")], ["127.0.0.1"])

    result = asyncio.run(go())
    assert [s.name for s in result.hosts[0].services] == ["ftp", "ssh", "telnet", "redis", "http", "https"]
    found = {f.id for f in result.findings}
    assert found >= {
        "FTP-ANON", "FTP-PLAIN", "SSH-WEAK", "SSH-TERRAPIN", "TELNET", "REDIS-OPEN", "HTTP-LOGIN-PLAIN", "WEB-GIT",
        "WEB-ENV", "TLS-EXPIRED", "TLS-SELFSIGNED", "CVE-2011-2523", "CVE-2021-41773", "CVE-2024-6387", "CVE-2025-49844",
    }
    assert "TLS-LEGACY" not in found
    # The secret value in /.env must never reach the results.
    assert "this-is-a-lab-value" not in json.dumps(result.to_dict())


def test_silent_and_garbage_services_do_not_break_a_scan():
    async def silent(reader, writer):
        await asyncio.sleep(30)

    async def noisy(reader, writer):
        writer.write(b"\x00\xff" * 3000)
        await writer.drain()

    async def go():
        async with serve(silent) as a, serve(noisy) as b:
            for port in (a, b):
                assert (await probes.identify(Endpoint("127.0.0.1", port, 0.3))).name == "unknown"

    asyncio.run(go())


def test_printer_port_receives_no_data():
    assert asyncio.run(probes.identify(Endpoint("127.0.0.1", 9100))).name == "printer"


def test_mongodb_open_and_protected():
    def reply(fields):
        document = struct.pack("<i", len(fields) + 5) + fields + b"\0"
        return struct.pack("<iiiiI", len(document) + 21, 1, 1, 2013, 0) + b"\0" + document

    ok = b"\x01ok\0" + struct.pack("<d", 1.0)
    denied = b"\x01ok\0" + struct.pack("<d", 0.0) + b"\x10code\0" + struct.pack("<i", 13)
    version = b"\x02version\0" + struct.pack("<i", 7) + b"7.0.12\0"

    async def go(listing):
        async def handler(reader, writer):
            request = await reader.read(4096)
            writer.write(reply(version + ok if b"buildInfo" in request else listing))
            await writer.drain()
        async with serve(handler) as port:
            return await probes.probe_mongodb(Endpoint("127.0.0.1", port))

    service = asyncio.run(go(ok))
    assert service.version == "7.0.12" and service.data["open"]
    assert not asyncio.run(go(denied)).data["open"]


@pytest.mark.parametrize("probe, answer, expected", [
    (probes.probe_mqtt, b"\x20\x02\x00\x00", {"open": True}),
    (probes.probe_mqtt, b"\x20\x02\x00\x05", {"open": False}),
    (probes.probe_postgresql, b"N", {"tls_supported": False}),
    (probes.probe_memcached, b"VERSION 1.6.21\r\n", {"open": True}),
    (probes.probe_rdp, bytes.fromhex("030000130ed000001234000300080005000000"), {"nla_required": True, "tls_required": True}),
])
def test_single_reply_probes(probe, answer, expected):
    async def go():
        async with serve(replying(answer)) as port:
            return await probe(Endpoint("127.0.0.1", port))
    assert asyncio.run(go()).data == expected


def test_vnc_without_password():
    async def handler(reader, writer):
        writer.write(b"RFB 003.008\n")
        await writer.drain()
        if await reader.read(12):
            writer.write(b"\x01\x01")
            await writer.drain()

    async def go():
        async with serve(handler) as port:
            return await probes.probe_banner(Endpoint("127.0.0.1", port), 1)
    service = asyncio.run(go())
    assert service.name == "vnc" and service.data["security_types"] == [1]


def test_snmp_probe():
    class Agent(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            assert b"public" in data
            name = proto._SYS_DESCR + proto._ber(4, b"Lab router")
            pdu = proto._ber(0xA2, proto._ber(2, b"\x21") + proto._ber(2, b"\0") * 2 + proto._ber(0x30, proto._ber(0x30, name)))
            self.transport.sendto(proto._ber(0x30, proto._ber(2, b"\x01") + proto._ber(4, b"public") + pdu), addr)

    async def go():
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(Agent, local_addr=("127.0.0.1", 0))
        try:
            port = transport.get_extra_info("sockname")[1]
            return await probes.probe_snmp("127.0.0.1", port), await probes.probe_snmp("127.0.0.1", free_port(), 0.3)
        finally:
            transport.close()

    answered, silent = asyncio.run(go())
    assert answered.banner == "Lab router" and silent is None


@pytest.mark.skipif(not shutil.which("redis-server"), reason="needs redis-server")
@pytest.mark.parametrize("arguments, is_open", [([], True), (["--requirepass", "x"], False)])
def test_real_redis(arguments, is_open, tmp_path):
    port = free_port()
    process = subprocess.Popen(
        ["redis-server", "--port", str(port), "--bind", "127.0.0.1", "--save", "", "--dir", str(tmp_path), *arguments],
        stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            time.sleep(0.1)
        service = asyncio.run(probes.identify(Endpoint("127.0.0.1", port)))
        assert service.name == "redis" and service.data["open"] is is_open
        assert bool(service.version) is is_open
    finally:
        process.terminate()
        process.wait()


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")
def test_real_openssl_server_with_legacy_tls(tmp_path):
    from importlib import resources
    port = free_port()
    pem = str(resources.files("haris").joinpath("data/lab.pem"))
    process = subprocess.Popen(
        ["openssl", "s_server", "-accept", str(port), "-cert", pem, "-key", pem, "-www", "-cipher", "ALL:@SECLEVEL=0", "-min_protocol", "TLSv1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            time.sleep(0.1)
        service = asyncio.run(probes.probe_tls(Endpoint("127.0.0.1", port)))
        assert service.data["tls"]["legacy"] == ["TLS 1.0", "TLS 1.1"]
        assert service.data["tls"]["certificate"]["subject"] == "haris-lab.invalid"
        assert service.data["tls"]["certificate"]["rsa_bits"] == 2048
    finally:
        process.terminate()
        process.wait()


def test_cli_writes_reports_and_exit_code(tmp_path, capsys):
    port = free_port()  # nothing listens here
    out = tmp_path / "r"
    arguments = ["scan", "127.0.0.1", "--ports", str(port), "--no-udp", "-o", str(out)]
    assert main(arguments) == 0
    assert 'dir="rtl"' in (out / "report.html").read_text(encoding="utf-8")
    assert main([*arguments, "--compare", str(out / "scan.json")]) == 0
    assert "مفيش تغيير" in (out / "report.html").read_text(encoding="utf-8")
    assert main(["diff", str(out / "scan.json"), str(out / "scan.json")]) == 0
    assert main(["diff", str(out / "report.html"), str(out / "scan.json")]) == 1


def test_cli_refuses_public_and_unconfirmed_targets(capsys, monkeypatch):
    assert main(["scan", "8.8.8.8", "--yes"]) == 1
    assert "written permission" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", open("/dev/null") if shutil.which("true") else open("nul"))
    assert main(["scan", "10.0.0.1"]) == 1


def test_ping_command_per_platform():
    assert ping_command("10.0.0.1", "win32")[:2] == ["ping", "-n"]
    assert ping_command("10.0.0.1", "linux")[:2] == ["ping", "-c"]
