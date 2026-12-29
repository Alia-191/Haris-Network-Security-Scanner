"""Compare two scans: what is new, what was fixed, what is still open."""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import Finding, ScanResult


@dataclass
class ScanDiff:
    new: list[Finding] = field(default_factory=list)
    fixed: list[Finding] = field(default_factory=list)
    remaining: list[Finding] = field(default_factory=list)
    # Gone, but the new scan did not look at that host or port: not proof of a fix.
    unverified: list[Finding] = field(default_factory=list)


def compare(old: ScanResult, new: ScanResult) -> ScanDiff:
    before = {f.key: f for f in old.findings}
    after = {f.key: f for f in new.findings}
    seen_hosts = {h.ip for h in new.hosts}
    ports = set(new.ports)
    diff = ScanDiff()
    for key, finding in after.items():
        (diff.remaining if key in before else diff.new).append(finding)
    for key, finding in before.items():
        if key in after:
            continue
        covered = new.udp if finding.transport == "udp" else finding.port in ports
        (diff.fixed if finding.host in seen_hosts and covered else diff.unverified).append(finding)
    return diff
