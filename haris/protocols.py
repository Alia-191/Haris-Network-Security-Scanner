"""Hand-built packets and parsers for the protocols Haris inspects.

Pure functions with no I/O, so they can be tested on fixed bytes. Parsers get
data from untrusted servers: malformed input raises ValueError.
"""

from __future__ import annotations

import os
import struct
from datetime import datetime, timezone

# --- SSH ---------------------------------------------------------------------

_KEXINIT_FIELDS = (
    "kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c",
)


def parse_kexinit(packet: bytes) -> dict[str, list[str]]:
    """Parse the payload of SSH_MSG_KEXINIT (RFC 4253, section 7.1)."""
    if len(packet) < 17 or packet[0] != 20:
        raise ValueError("not a KEXINIT message")
    offset, fields = 17, {}
    for name in _KEXINIT_FIELDS:
        if offset + 4 > len(packet):
            raise ValueError("truncated KEXINIT")
        (length,) = struct.unpack_from(">I", packet, offset)
        offset += 4
        if offset + length > len(packet):
            raise ValueError("truncated KEXINIT")
        text = packet[offset:offset + length].decode("ascii", "replace")
        fields[name] = [a for a in text.split(",") if a]
        offset += length
    return fields


# --- SMB ---------------------------------------------------------------------

def _netbios(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def smb1_negotiate() -> bytes:
    header = struct.pack("<4sBIBHH8sHHHHH", b"\xffSMB", 0x72, 0, 0x18, 0xC801, 0, b"\0" * 8, 0, 0, 1, 0, 0)
    dialect = b"\x02NT LM 0.12\x00"
    return _netbios(header + b"\x00" + struct.pack("<H", len(dialect)) + dialect)


def smb1_accepted(reply: bytes) -> bool:
    body = reply[4:]
    if len(body) < 35 or body[:5] != b"\xffSMB\x72":
        return False
    (status,) = struct.unpack_from("<I", body, 5)
    (dialect,) = struct.unpack_from("<H", body, 33)
    return status == 0 and body[32] > 0 and dialect != 0xFFFF


def smb2_negotiate() -> bytes:
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, b"\0" * 16)
    dialects = (0x0202, 0x0210, 0x0300, 0x0302)
    body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, os.urandom(16), 0)
    return _netbios(header + body + struct.pack(f"<{len(dialects)}H", *dialects))


def parse_smb2_negotiate(reply: bytes) -> dict:
    body = reply[4:]
    if len(body) < 70 or body[:4] != b"\xfeSMB":
        raise ValueError("not an SMB2 reply")
    size, mode, dialect = struct.unpack_from("<HHH", body, 64)
    if size != 65:
        raise ValueError("SMB2 negotiation failed")
    return {"dialect": f"{dialect >> 8}.{(dialect >> 4) & 15}.{dialect & 15}", "signing_required": bool(mode & 2)}


# --- RDP ---------------------------------------------------------------------

def rdp_request() -> bytes:
    """Connection request that offers only the legacy security layer."""
    return bytes.fromhex("030000130ee000000000000100080000000000")


def parse_rdp(reply: bytes) -> dict:
    if len(reply) < 11 or reply[0] != 3 or reply[5] & 0xF0 != 0xD0:
        raise ValueError("not an RDP reply")
    if len(reply) >= 19 and reply[11] == 3:
        (code,) = struct.unpack_from("<I", reply, 15)
        # 5: HYBRID_REQUIRED_BY_SERVER, so NLA is enforced. 1: TLS is enough.
        return {"nla_required": code in (5, 6), "tls_required": code in (1, 5, 6)}
    return {"nla_required": False, "tls_required": False}


# --- SNMP --------------------------------------------------------------------

_SYS_DESCR = bytes.fromhex("06082b06010201010100")


def _ber(tag: int, content: bytes) -> bytes:
    return bytes([tag, len(content)]) + content


def snmp_get_sysdescr(community: bytes = b"public") -> bytes:
    varbind = _ber(0x30, _ber(0x30, _SYS_DESCR + b"\x05\x00"))
    pdu = _ber(0xA0, _ber(2, b"\x21") + _ber(2, b"\0") + _ber(2, b"\0") + varbind)
    return _ber(0x30, _ber(2, b"\x01") + _ber(4, community) + pdu)


def parse_snmp_sysdescr(reply: bytes) -> bytes:
    index = reply.find(_SYS_DESCR)
    if index < 0 or b"\xa2" not in reply[:index]:
        raise ValueError("not an SNMP response")
    tag, value, _ = der_read(reply, index + len(_SYS_DESCR))
    if tag != 4:
        raise ValueError("no sysDescr value")
    return value


# --- MQTT, PostgreSQL --------------------------------------------------------

def mqtt_connect() -> bytes:
    client_id = b"haris-audit"
    body = b"\x00\x04MQTT\x04\x02\x00\x0a" + struct.pack(">H", len(client_id)) + client_id
    return bytes([0x10, len(body)]) + body


POSTGRES_SSL_REQUEST = struct.pack(">II", 8, 80877103)


# --- MongoDB -----------------------------------------------------------------

def mongo_command(name: str, **extra: int) -> bytes:
    fields = b"".join(b"\x10" + k.encode() + b"\0" + struct.pack("<i", v) for k, v in {name: 1, **extra}.items())
    fields += b"\x02$db\0" + struct.pack("<i", 6) + b"admin\0"
    document = struct.pack("<i", len(fields) + 5) + fields + b"\0"
    body = struct.pack("<I", 0) + b"\0" + document
    return struct.pack("<iiii", len(body) + 16, 1, 0, 2013) + body


def parse_mongo(reply: bytes) -> dict:
    if len(reply) < 26 or struct.unpack_from("<i", reply, 12)[0] != 2013:
        raise ValueError("not a MongoDB reply")
    return parse_bson(reply[21:])


_BSON_FIXED = {0x01: ("<d", 8), 0x09: ("<q", 8), 0x10: ("<i", 4), 0x11: ("<Q", 8), 0x12: ("<q", 8)}


def parse_bson(data: bytes, depth: int = 0) -> dict:
    if depth > 20:
        raise ValueError("BSON nested too deeply")
    try:
        (size,) = struct.unpack_from("<i", data)
        if not 5 <= size <= len(data):
            raise ValueError("bad BSON size")
        offset, out = 4, {}
        while data[offset] != 0:
            kind = data[offset]
            end = data.index(b"\0", offset + 1)
            key = data[offset + 1:end].decode("utf-8", "replace")
            offset = end + 1
            if kind in _BSON_FIXED:
                fmt, width = _BSON_FIXED[kind]
                (out[key],) = struct.unpack_from(fmt, data, offset)
            elif kind == 0x02:
                (length,) = struct.unpack_from("<i", data, offset)
                if length < 1:
                    raise ValueError("bad BSON string")
                width = 4 + length
                out[key] = data[offset + 4:offset + width - 1].decode("utf-8", "replace")
            elif kind in (0x03, 0x04):
                (width,) = struct.unpack_from("<i", data, offset)
                if width < 5:
                    raise ValueError("bad BSON document")
                out[key] = parse_bson(data[offset:offset + width], depth + 1)
            elif kind == 0x05:
                (length,) = struct.unpack_from("<i", data, offset)
                if length < 0:
                    raise ValueError("bad BSON binary")
                width, out[key] = 5 + length, b""
            elif kind == 0x07:
                width, out[key] = 12, ""
            elif kind == 0x08:
                width, out[key] = 1, bool(data[offset])
            elif kind == 0x0A:
                width, out[key] = 0, None
            else:
                raise ValueError(f"unsupported BSON type {kind}")
            offset += width
        return out
    except (struct.error, IndexError) as exc:
        raise ValueError("truncated BSON") from exc


# --- MySQL -------------------------------------------------------------------

def parse_mysql_greeting(data: bytes) -> str | None:
    """Return the server version, "" if it refused us, or None if not MySQL."""
    if len(data) < 6 or data[3] != 0 or int.from_bytes(data[:3], "little") > len(data) + 1024:
        return None
    if data[4] == 0xFF and data[5:7] in (b"\x6a\x04", b"\x69\x04"):  # 1130 host not allowed, 1129 host blocked
        return ""
    if data[4] != 10 or b"\0" not in data[5:80]:
        return None
    return data[5:data.index(b"\0", 5)].decode("ascii", "replace").removeprefix("5.5.5-")


# --- TLS ---------------------------------------------------------------------

LEGACY_TLS = {"TLS 1.0": 0x0301, "TLS 1.1": 0x0302}


def legacy_client_hello(version: int) -> bytes:
    """A ClientHello for one old version.

    It is built by hand because the local OpenSSL may refuse to offer TLS 1.0,
    which would hide the problem on the server.
    """
    ciphers = (0xC014, 0xC013, 0xC00A, 0xC009, 0x0039, 0x0033, 0x0035, 0x002F, 0x000A)
    extensions = (
        struct.pack(">HHHHHH", 10, 8, 6, 23, 24, 29)  # supported groups
        + struct.pack(">HHBB", 11, 2, 1, 0)  # uncompressed points
        + struct.pack(">HHB", 0xFF01, 1, 0)  # secure renegotiation
    )
    body = (
        struct.pack(">H", version) + os.urandom(32) + b"\0"
        + struct.pack(f">H{len(ciphers)}H", len(ciphers) * 2, *ciphers)
        + b"\x01\x00" + struct.pack(">H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack(">BHH", 22, 0x0301, len(handshake)) + handshake


def server_hello_version(reply: bytes) -> int | None:
    if len(reply) < 11 or reply[0] != 22 or reply[5] != 2:
        return None
    return struct.unpack_from(">H", reply, 9)[0]


def der_read(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Read one DER element: its tag, its content and the offset after it."""
    try:
        tag, length = data[offset], data[offset + 1]
    except IndexError as exc:
        raise ValueError("truncated DER") from exc
    offset += 2
    if length & 0x80:
        width = length & 0x7F
        if not 1 <= width <= 4:
            raise ValueError("bad DER length")
        length = int.from_bytes(data[offset:offset + width], "big")
        offset += width
    if offset + length > len(data):
        raise ValueError("truncated DER")
    return tag, data[offset:offset + length], offset + length


def _der_children(data: bytes) -> list[tuple[int, bytes]]:
    children, offset = [], 0
    while offset < len(data):
        tag, content, offset = der_read(data, offset)
        children.append((tag, content))
    return children


def _der_time(tag: int, content: bytes) -> datetime:
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(content.decode("ascii", "replace"), fmt).replace(tzinfo=timezone.utc)


def _common_name(name: bytes) -> str:
    for _, rdn in _der_children(name):
        for _, attribute in _der_children(rdn):
            parts = _der_children(attribute)
            if len(parts) == 2 and parts[0][1] == b"\x55\x04\x03":
                return parts[1][1].decode("utf-8", "replace")
    return ""


_RSA_KEY = bytes.fromhex("2a864886f70d010101")
_WEAK_SIGNATURES = {
    bytes.fromhex("2a864886f70d010104"): "MD5",
    bytes.fromhex("2a864886f70d010105"): "SHA-1",
    bytes.fromhex("2a8648ce3d0401"): "SHA-1",
}


def parse_certificate(der: bytes) -> dict:
    """Extract the few X.509 fields the checks need."""
    try:
        tbs, signature_algorithm = _der_children(der_read(der)[1])[:2]
        fields = _der_children(tbs[1])
        if fields[0][0] == 0xA0:
            fields = fields[1:]
        _, _, issuer, validity, subject, key = fields[:6]
        start, end = _der_children(validity[1])
        algorithm, bits = _der_children(key[1])
        rsa_bits = None
        if _der_children(algorithm[1])[0][1] == _RSA_KEY:
            modulus = _der_children(der_read(bits[1][1:])[1])[0][1]
            rsa_bits = int.from_bytes(modulus, "big").bit_length()
        return {
            "subject": _common_name(subject[1]),
            "issuer": _common_name(issuer[1]),
            "self_signed": issuer[1] == subject[1],
            "not_before": _der_time(*start).isoformat(),
            "not_after": _der_time(*end).isoformat(),
            "rsa_bits": rsa_bits,
            "weak_signature": _WEAK_SIGNATURES.get(_der_children(signature_algorithm[1])[0][1], ""),
        }
    except (IndexError, TypeError) as exc:
        raise ValueError("unexpected certificate structure") from exc
