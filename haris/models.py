"""Plain data objects shared by every module."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")


def severity_rank(severity: str) -> int:
    """0 is the most severe."""
    return SEVERITIES.index(severity)


def clean(value: bytes | str, limit: int = 200) -> str:
    """Make text from the network safe to print.

    A hostile server controls its banner, so control characters (terminal
    escape sequences) are replaced and the length is capped.
    """
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    value = "".join(c if c.isprintable() else " " for c in value)
    return " ".join(value.split())[:limit]


@dataclass(frozen=True)
class Target:
    ip: str
    name: str = ""

    @property
    def label(self) -> str:
        return f"{self.name} ({self.ip})" if self.name else self.ip


@dataclass
class Service:
    port: int
    transport: str = "tcp"
    name: str = "unknown"
    product: str = ""
    version: str = ""
    banner: str = ""
    tls: bool = False
    data: dict = field(default_factory=dict)


@dataclass
class Finding:
    id: str
    severity: str
    title_en: str
    title_ar: str
    why_ar: str
    fix_ar: str
    evidence: str
    confidence: str  # "confirmed" (observed directly) or "potential" (inferred from version)
    host: str
    port: int
    transport: str = "tcp"
    refs: list[str] = field(default_factory=list)
    cvss: float | None = None

    @property
    def key(self) -> tuple[str, int, str, str]:
        return (self.host, self.port, self.transport, self.id)


@dataclass
class HostResult:
    ip: str
    name: str = ""
    services: list[Service] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


@dataclass
class ScanResult:
    tool_version: str
    started: str
    finished: str
    targets: list[str]
    ports: list[int]
    udp: bool
    addresses_scanned: int
    hosts: list[HostResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def findings(self) -> list[Finding]:
        found = [f for h in self.hosts for f in h.findings]
        return sorted(found, key=lambda f: (
            severity_rank(f.severity), f.confidence != "confirmed", -(f.cvss or 0), f.host, f.port,
        ))

    def counts(self) -> dict[str, int]:
        totals = dict.fromkeys(SEVERITIES, 0)
        for finding in self.findings:
            totals[finding.severity] += 1
        return totals

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict) -> "ScanResult":
        raw = dict(raw)
        raw["hosts"] = [
            HostResult(
                ip=h["ip"],
                name=h.get("name", ""),
                services=[Service(**s) for s in h["services"]],
                findings=[Finding(**f) for f in h["findings"]],
            )
            for h in raw["hosts"]
        ]
        return cls(**raw)
