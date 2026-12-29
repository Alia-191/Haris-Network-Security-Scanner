"""Port profiles and what each well-known port is expected to speak."""

from __future__ import annotations

QUICK = [21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 1433, 1883, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9100, 9200, 11211, 27017]
STANDARD = sorted({
    *QUICK, 53, 81, 88, 111, 135, 389, 465, 515, 548, 554, 587, 631, 636, 873, 993, 995, 1080, 1521, 1723,
    2049, 2121, 2222, 2376, 3000, 3128, 5000, 5001, 5060, 5601, 5672, 5901, 5984, 5985, 6443, 7001, 7547,
    8000, 8008, 8081, 8088, 8089, 8888, 9000, 9090, 9443, 10000, 10250, 15672, 27018, 49152,
})
LAB = [12121, 12222, 12323, 16379, 18080, 18443]
PROFILES = {"quick": QUICK, "standard": STANDARD, "all": list(range(1, 65536)), "lab": LAB}

# Used to decide whether an address is alive.
DISCOVERY = [22, 80, 443, 445, 139, 3389, 53, 8080]

# Raw printing: a printer prints whatever arrives here, so never send data.
NEVER_PROBE = set(range(9100, 9108))

PROBE_HINTS = {
    80: "http", 81: "http", 2375: "http", 3000: "http", 5000: "http", 5601: "http", 5984: "http", 5985: "http",
    8000: "http", 8008: "http", 8080: "http", 8081: "http", 8088: "http", 8888: "http", 9000: "http",
    9090: "http", 9200: "http", 631: "http", 15672: "http",
    443: "tls", 465: "tls", 636: "tls", 993: "tls", 995: "tls", 2376: "tls", 6443: "tls", 8443: "tls",
    9443: "tls", 10250: "tls",
    445: "smb", 3389: "rdp", 5432: "postgresql", 6379: "redis", 11211: "memcached", 27017: "mongodb",
    27018: "mongodb", 1883: "mqtt",
}

# Names for ports that no probe identified.
NAMES = {
    53: "dns", 88: "kerberos", 111: "rpcbind", 135: "msrpc", 139: "netbios", 389: "ldap", 515: "printer",
    548: "afp", 554: "rtsp", 873: "rsync", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
    5060: "sip", 5672: "amqp", 7547: "tr-069", 9100: "printer",
}


def parse_ports(text: str) -> list[int]:
    ports: set[int] = set()
    for part in text.split(","):
        first, dash, last = part.strip().partition("-")
        try:
            start, end = int(first), int(last if dash else first)
        except ValueError:
            raise ValueError(f"invalid port '{part.strip()}'") from None
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"invalid port range '{part.strip()}'")
        ports.update(range(start, end + 1))
    return sorted(ports)
