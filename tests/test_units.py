import struct
from datetime import datetime, timezone

import pytest

from haris import cve, nvd, protocols as proto
from haris.catalog import CATALOG
from haris.checks import run_checks
from haris.diff import compare
from haris.lab import kexinit
from haris.models import SEVERITIES, Finding, HostResult, ScanResult, Service, Target, clean
from haris.ports import parse_ports
from haris.report import render_html
from haris.scope import ScopeError, load_scope_file, resolve_targets

TARGET = Target("10.0.0.5")


def ids(service, **kwargs):
    return {f.id for f in run_checks(TARGET, service, **kwargs)}


def finding(host="10.0.0.5", port=80, id="X", transport="tcp", **kwargs):
    base = dict(severity="high", title_en="t", title_ar="ع", why_ar="w", fix_ar="f", evidence="e", confidence="confirmed")
    return Finding(id=id, host=host, port=port, transport=transport, **{**base, **kwargs})


def scan(findings=(), hosts=("10.0.0.5",), ports=(80,), udp=True):
    return ScanResult(
        "1", "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00", ["10.0.0.0/24"], list(ports), udp, 254,
        [HostResult(h, findings=[f for f in findings if f.host == h]) for h in hosts],
    )


# --- scope -------------------------------------------------------------------

def test_targets_are_expanded():
    assert len(resolve_targets(["192.168.1.0/24"])) == 254
    assert [t.ip for t in resolve_targets(["192.168.1.9-11"])] == ["192.168.1.9", "192.168.1.10", "192.168.1.11"]
    assert len(resolve_targets(["10.0.0.1", "10.0.0.1/32"])) == 1


@pytest.mark.parametrize("spec", ["8.8.8.8", "8.8.8.0/30", "172.32.0.1", "0.0.0.0", "10.0.0.0/8", "10.0.0.9-3", "1.2.3.4/99"])
def test_unauthorized_or_invalid_targets_are_refused(spec):
    with pytest.raises(ScopeError):
        resolve_targets([spec])


def test_scope_file_allows_only_what_it_lists(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("# contract 12\n203.0.113.0/28  # client\n")
    networks = load_scope_file(path)
    assert resolve_targets(["203.0.113.5"], networks)
    with pytest.raises(ScopeError):
        resolve_targets(["203.0.113.99"], networks)


def test_parse_ports():
    assert parse_ports("22,80-82") == [22, 80, 81, 82]
    for bad in ("0", "70000", "9-1", "x", ""):
        with pytest.raises(ValueError):
            parse_ports(bad)


# --- CVE rules ---------------------------------------------------------------

def test_version_order():
    order = ["1.3.5rc4", "1.3.5", "1.3.5b", "1.3.6", "1.3.10"]
    assert sorted(reversed(order), key=cve.version_key) == order
    assert cve.version_key("9.7p1") < cve.version_key("9.8") < cve.version_key("9.8p1") < cve.version_key("9.9p2")


@pytest.mark.parametrize("product, version, rule, expected", [
    ("openssh", "8.4p1", "CVE-2024-6387", False),
    ("openssh", "8.5p1", "CVE-2024-6387", True),
    ("openssh", "9.7p1", "CVE-2024-6387", True),
    ("openssh", "9.8p1", "CVE-2024-6387", False),
    ("openssh", "9.9p1", "CVE-2025-26466", True),
    ("openssh", "9.9p2", "CVE-2025-26466", False),
    ("apache", "2.4.50", "CVE-2021-41773", False),
    ("apache", "2.4.50", "CVE-2021-42013", True),
    ("apache", "2.4.72", "CVE-2026-137827", False),
    ("nginx", "1.30.9", "CVE-2026-137663", False),
    ("nginx", "1.31.10", "CVE-2026-137663", True),
    ("redis", "7.0.15", "CVE-2025-49844", True),
    ("redis", "7.2.11", "CVE-2025-49844", False),
    ("mongodb", "7.0.28", "CVE-2025-14847", False),
    ("exim", "4.99.2", "CVE-2026-45185", True),
    ("exim", "4.99.3", "CVE-2026-45185", False),
])
def test_cve_boundaries(product, version, rule, expected):
    assert (rule in {r["cve"] for r in cve.match(product, version)}) is expected


def test_rules_and_catalog_are_well_formed():
    products = {"openssh", "apache", "nginx", "vsftpd", "proftpd", "exim", "redis", "mongodb"}
    for rule in cve.load_rules()["rules"]:
        assert rule["product"] in products and rule["severity"] in SEVERITIES and rule["ref"].startswith("https://")
        for low, high in rule["ranges"]:
            assert low is None or cve.version_key(low) < cve.version_key(high)
    assert all(issue.severity in SEVERITIES and issue.fix_ar for issue in CATALOG.values())


def test_unknown_versions_do_not_crash():
    assert cve.match("nginx", "") == cve.match("nginx", "abc") == cve.match("other", "1.0") == []


# --- protocols ---------------------------------------------------------------

def test_kexinit_round_trip_and_truncation():
    packet = kexinit("a,b", "c", "d", "e")
    assert proto.parse_kexinit(packet)["kex"] == ["a", "b"]
    with pytest.raises(ValueError):
        proto.parse_kexinit(packet[:22])


def test_smb_replies():
    assert not proto.smb1_accepted(b"")
    accepted = b"\0\0\0\x40\xffSMB\x72" + b"\0" * 27 + b"\x11\0\0" + b"\0" * 20
    assert proto.smb1_accepted(accepted)
    assert not proto.smb1_accepted(accepted[:37] + b"\xff\xff" + accepted[39:])
    reply = b"\0\0\0\0\xfeSMB" + b"\0" * 60 + struct.pack("<HHH", 65, 1, 0x0302) + b"\0" * 10
    assert proto.parse_smb2_negotiate(reply) == {"dialect": "3.0.2", "signing_required": False}
    assert len(proto.smb1_negotiate()) == int.from_bytes(proto.smb1_negotiate()[:4], "big") + 4


def test_rdp_replies():
    assert len(proto.rdp_request()) == 19
    nla = bytes.fromhex("030000130ed000001234000300080005000000")
    tls_only = bytes.fromhex("030000130ed000001234000300080001000000")
    legacy = bytes.fromhex("0300000b06d00000123400")
    assert proto.parse_rdp(nla)["nla_required"]
    assert proto.parse_rdp(tls_only) == {"nla_required": False, "tls_required": True}
    assert not proto.parse_rdp(legacy)["nla_required"]


@pytest.mark.parametrize("parser", [
    proto.parse_bson, proto.parse_mongo, proto.parse_smb2_negotiate, proto.parse_rdp,
    proto.parse_snmp_sysdescr, proto.parse_certificate, proto.parse_kexinit,
])
def test_parsers_reject_garbage_cleanly(parser):
    import random
    rng = random.Random(7)
    for size in (0, 1, 5, 19, 30, 200):
        for _ in range(200):
            try:
                parser(rng.randbytes(size))
            except ValueError:
                pass


def test_bson():
    document = proto.mongo_command("hello")[21:]
    assert proto.parse_bson(document) == {"hello": 1, "$db": "admin"}


def test_mysql_greeting():
    payload = b"\x0a5.5.5-10.6.12-MariaDB\0" + b"\0" * 30
    assert proto.parse_mysql_greeting(len(payload).to_bytes(3, "little") + b"\0" + payload) == "10.6.12-MariaDB"
    assert proto.parse_mysql_greeting(b"SSH-2.0-x\r\n") is None


# --- checks ------------------------------------------------------------------

def ssh_service(ciphers, macs, kex="curve25519-sha256"):
    algorithms = proto.parse_kexinit(kexinit(kex, "ssh-ed25519", ciphers, macs))
    return Service(22, name="ssh", banner="SSH-2.0-x", data={"algorithms": algorithms})


def test_terrapin_needs_an_affected_mode_and_no_strict_kex():
    chacha = "chacha20-poly1305@openssh.com"
    assert "SSH-TERRAPIN" in ids(ssh_service(chacha, "hmac-sha2-256"))
    assert "SSH-TERRAPIN" not in ids(ssh_service(chacha, "hmac-sha2-256", "curve25519-sha256,kex-strict-s-v00@openssh.com"))
    assert "SSH-TERRAPIN" not in ids(ssh_service("aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"))
    assert "SSH-TERRAPIN" in ids(ssh_service("aes256-cbc", "hmac-sha2-256-etm@openssh.com"))
    assert ids(ssh_service("aes256-gcm@openssh.com", "hmac-sha2-256")) == set()


def test_protected_services_are_not_reported_as_open():
    assert ids(Service(6379, name="redis", data={"open": False})) == set()
    assert ids(Service(445, name="smb", data={"smb1": False, "dialect": "3.0.2", "signing_required": True})) == set()
    assert ids(Service(3389, name="rdp", data={"nla_required": True})) == {"RDP-EXPOSED"}


def test_certificate_dates():
    def service(expiry):
        certificate = {"subject": "a", "issuer": "b", "self_signed": False, "not_after": expiry, "rsa_bits": 1024, "weak_signature": "SHA-1"}
        return Service(443, name="tls", tls=True, data={"tls": {"legacy": ["TLS 1.0"], "certificate": certificate}})
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert ids(service("2026-05-01T00:00:00+00:00"), now=now) == {"TLS-LEGACY", "TLS-EXPIRED", "TLS-WEAK-CERT"}
    assert "TLS-EXPIRING" in ids(service("2026-06-20T00:00:00+00:00"), now=now)


# --- output ------------------------------------------------------------------

def test_hostile_banner_cannot_inject_html_or_terminal_codes():
    assert "\x1b" not in clean(b"\x1b[2J\x1b]0;x\x07hi")
    html = render_html(scan([finding(evidence="<script>alert(1)</script>", title_ar="<img src=x>", refs=["javascript:alert(1)"])]))
    assert "<script>alert" not in html and "<img" not in html and 'href="javascript' not in html


def test_diff_does_not_call_unseen_things_fixed():
    old = scan([finding(id="A"), finding(id="B"), finding(id="C", port=9999), finding(id="D", host="10.0.0.6"),
                finding(id="E", port=161, transport="udp")], hosts=("10.0.0.5", "10.0.0.6"))
    changes = compare(old, scan([finding(id="B"), finding(id="N")], udp=False))
    assert [f.id for f in changes.new] == ["N"]
    assert [f.id for f in changes.fixed] == ["A"]
    assert [f.id for f in changes.remaining] == ["B"]
    assert {f.id for f in changes.unverified} == {"C", "D", "E"}


def test_scan_json_round_trip():
    original = scan([finding()])
    assert ScanResult.from_dict(original.to_dict()) == original


def test_nvd_helpers():
    assert nvd.cpe_for("openssh", "9.6p1") == "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"
    assert nvd.cpe_for("nginx", "1.18.0") == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    assert nvd.cpe_for("nginx", "") is None
    payload = {"vulnerabilities": [
        {"cve": {"id": "CVE-1", "descriptions": [{"lang": "en", "value": "d"}],
                 "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}},
        {"cve": {"id": "CVE-2", "vulnStatus": "Rejected"}},
        {"cve": {"id": "CVE-3", "metrics": {}}},
    ]}
    assert [e["cve"] for e in nvd.parse_response(payload)] == ["CVE-1"]
