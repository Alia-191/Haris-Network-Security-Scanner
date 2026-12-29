"""Turn what the probes observed into findings. No network access here."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

from . import cve
from .catalog import CATALOG
from .models import Finding, Service, Target, clean

Hit = tuple[str, str]  # catalog id, evidence

_DATABASES = {"mysql", "postgresql", "mssql", "oracle"}
_WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"}
_WEAK_CIPHER = re.compile(r"^(3des-|arcfour|blowfish-|cast128-|none$)|-cbc(@|$)")
_WEAK_MAC = re.compile(r"md5|^none$|sha1-96")
_WEAK_HOST_KEY = {"ssh-dss"}


def _open_services(service: Service) -> Iterator[Hit]:
    issue = {
        "redis": ("REDIS-OPEN", "PING without a password returned PONG"),
        "mongodb": ("MONGO-OPEN", "listDatabases succeeded without a login"),
        "memcached": ("MEMCACHED-OPEN", f"answered: {service.banner}"),
        "mqtt": ("MQTT-OPEN", "anonymous CONNECT was accepted (return code 0)"),
        "snmp": ("SNMP-PUBLIC", f"sysDescr: {service.banner}"),
    }.get(service.name)
    if issue and service.data.get("open"):
        yield issue
    if service.name == "elasticsearch":
        yield "ELASTIC-OPEN", f"cluster information returned without a login, version {service.version}"
    if service.name == "docker-api" and not service.tls:
        yield "DOCKER-OPEN", f"GET /version returned Docker {service.version} without authentication"


def _remote_access(service: Service) -> Iterator[Hit]:
    data = service.data
    if service.name == "telnet":
        yield "TELNET", f"telnet on port {service.port}: {service.banner}"
    elif service.name == "ftp":
        yield "FTP-PLAIN", service.banner
        if data.get("anonymous"):
            yield "FTP-ANON", "login as 'anonymous' was accepted (reply 230)"
    elif service.name == "rdp":
        if data.get("nla_required"):
            yield "RDP-EXPOSED", "RDP answered; NLA is required"
        else:
            yield "RDP-NO-NLA", "the server accepted a connection without NLA"
    elif service.name == "vnc":
        if 1 in data.get("security_types", []):
            yield "VNC-OPEN", "security type 1 (None) is offered"
        else:
            yield "VNC-EXPOSED", service.banner
    elif service.name in _DATABASES:
        yield "DB-EXPOSED", f"{service.name} {service.version} on port {service.port}".replace("  ", " ")
        if service.name == "postgresql" and data.get("tls_supported") is False:
            yield "PG-NO-TLS", "the server refused an SSLRequest"
    elif service.name == "smb":
        if data.get("smb1"):
            yield "SMB1", "the server accepted the NT LM 0.12 dialect"
        if data.get("signing_required") is False:
            yield "SMB-SIGNING", f"SMB {data['dialect']}: signing is enabled but not required"


def _ssh(service: Service) -> Iterator[Hit]:
    if service.name != "ssh":
        return
    if re.match(r"SSH-1\.", service.banner):
        yield "SSH-V1", service.banner
    algorithms = service.data.get("algorithms")
    if not algorithms:
        return
    ciphers, macs = algorithms["enc_s2c"], algorithms["mac_s2c"]
    weak = (
        [a for a in algorithms["kex"] if a in _WEAK_KEX]
        + [a for a in algorithms["host_key"] if a in _WEAK_HOST_KEY]
        + [a for a in ciphers if _WEAK_CIPHER.search(a)]
        + [a for a in macs if _WEAK_MAC.search(a)]
    )
    if weak:
        yield "SSH-WEAK", ", ".join(weak)
    affected = [a for a in ciphers if a == "chacha20-poly1305@openssh.com"]
    if any("-etm@" in m for m in macs):
        affected += [a for a in ciphers if a.endswith("-cbc")]
    if affected and "kex-strict-s-v00@openssh.com" not in algorithms["kex"]:
        yield "SSH-TERRAPIN", f"no strict key exchange, with {', '.join(affected)}"


def _web(service: Service) -> Iterator[Hit]:
    if service.name not in ("http", "https"):
        return
    data, headers = service.data, service.data["headers"]
    if not service.tls:
        if data["status"] == 401 and headers.get("www-authenticate", "").lower().startswith("basic"):
            yield "HTTP-BASIC-PLAIN", f"401 with {headers['www-authenticate']}"
        if data["password_form"]:
            yield "HTTP-LOGIN-PLAIN", f"password field on the page '{data['title']}'"
    if "/.git/HEAD" in data["exposed_files"]:
        yield "WEB-GIT", "GET /.git/HEAD returned a Git reference"
    if "/.env" in data["exposed_files"]:
        yield "WEB-ENV", "GET /.env returned settings (values were not stored)"
    if data["directory_listing"]:
        yield "WEB-LISTING", f"page title: {data['title']}"
    if data["status"] == 200 and "html" in headers.get("content-type", ""):
        policy = headers.get("content-security-policy", "")
        missing = [
            name for name, present in (
                ("Content-Security-Policy", policy),
                ("X-Content-Type-Options", "x-content-type-options" in headers),
                ("X-Frame-Options", "x-frame-options" in headers or "frame-ancestors" in policy),
                ("Strict-Transport-Security", not service.tls or "strict-transport-security" in headers),
            ) if not present
        ]
        if missing:
            yield "WEB-HEADERS", "missing: " + ", ".join(missing)
    if service.version:
        yield "WEB-VERSION", f"Server: {service.banner}"


def _tls(service: Service, now: datetime) -> Iterator[Hit]:
    details = service.data.get("tls")
    if not details:
        return
    if details["legacy"]:
        yield "TLS-LEGACY", "accepted: " + ", ".join(details["legacy"])
    certificate = details.get("certificate")
    if not certificate:
        return
    expiry = datetime.fromisoformat(certificate["not_after"])
    if expiry < now:
        yield "TLS-EXPIRED", f"expired on {expiry:%Y-%m-%d}, subject {certificate['subject']}"
    elif expiry < now + timedelta(days=30):
        yield "TLS-EXPIRING", f"expires on {expiry:%Y-%m-%d}"
    if certificate["self_signed"]:
        yield "TLS-SELFSIGNED", f"issuer and subject are both '{certificate['subject']}'"
    weak = []
    if certificate["rsa_bits"] and certificate["rsa_bits"] < 2048:
        weak.append(f"RSA {certificate['rsa_bits']} bits")
    if certificate["weak_signature"] and not certificate["self_signed"]:
        weak.append(f"{certificate['weak_signature']} signature")
    if weak:
        yield "TLS-WEAK-CERT", ", ".join(weak)


def run_checks(target: Target, service: Service, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    findings = []
    for check in (_open_services(service), _remote_access(service), _ssh(service), _web(service), _tls(service, now)):
        for issue_id, evidence in check:
            issue = CATALOG[issue_id]
            findings.append(Finding(
                id=issue_id, severity=issue.severity, title_en=issue.title_en, title_ar=issue.title_ar,
                why_ar=issue.why_ar, fix_ar=issue.fix_ar, evidence=clean(evidence, 400), confidence="confirmed",
                host=target.ip, port=service.port, transport=service.transport, refs=list(issue.refs),
            ))
    for rule in cve.match(service.product, service.version):
        findings.append(Finding(
            id=rule["cve"], severity=rule["severity"], title_en=rule["title"],
            title_ar=f"{service.product} {service.version}: إصدار معرّض لـ {rule['cve']}",
            why_ar=rule["ar"],
            fix_ar=f"حدّث {service.product}. الإصدار اللي فيه الإصلاح: {rule['fixed']}. "
                   "اتأكد الأول من تحديثات التوزيعة، لأنها ممكن تكون أصلحت الثغرة من غير ما تغيّر رقم الإصدار.",
            evidence=clean(f"{service.product} {service.version} ({service.banner})", 400),
            confidence="potential", host=target.ip, port=service.port, transport=service.transport,
            refs=list(dict.fromkeys((rule["ref"], f"https://nvd.nist.gov/vuln/detail/{rule['cve']}"))), cvss=rule["cvss"],
        ))
    return findings
