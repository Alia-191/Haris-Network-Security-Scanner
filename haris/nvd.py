"""Optional online lookup in the US National Vulnerability Database.

Only a product name and a version number leave the machine. No addresses,
host names or findings are sent.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .cve import version_key
from .models import Finding, ScanResult, clean

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CPE = {
    "openssh": "openbsd:openssh", "apache": "apache:http_server", "nginx": "f5:nginx", "redis": "redis:redis",
    "mongodb": "mongodb:mongodb", "exim": "exim:exim", "proftpd": "proftpd:proftpd", "mysql": "oracle:mysql",
    "mariadb": "mariadb:mariadb", "elasticsearch": "elastic:elasticsearch",
}
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


class NvdError(RuntimeError):
    pass


def cpe_for(product: str, version: str) -> str | None:
    if product not in _CPE:
        return None
    try:
        key = version_key(version)
    except ValueError:
        return None
    number, update = version, "*"
    if key[4] == 1:  # OpenSSH: version 9.6, update p1
        number, _, patch = version.partition("p")
        update = f"p{patch}"
    return f"cpe:2.3:a:{_CPE[product]}:{number}:{update}" + ":*" * 6


def parse_response(payload: dict) -> list[dict]:
    found = []
    for item in payload.get("vulnerabilities", []):
        entry = item.get("cve", {})
        if entry.get("vulnStatus") == "Rejected":
            continue
        metrics = entry.get("metrics", {})
        ratings = next((metrics[k] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40") if metrics.get(k)), None)
        if not ratings:
            continue
        rating = next((r for r in ratings if r.get("type") == "Primary"), ratings[0])["cvssData"]
        severity = _SEVERITY.get(str(rating.get("baseSeverity", "")).upper())
        if not severity:
            continue
        description = next((d["value"] for d in entry.get("descriptions", []) if d.get("lang") == "en"), "")
        found.append({"cve": entry["id"], "severity": severity, "cvss": rating.get("baseScore"), "description": clean(description, 500)})
    return sorted(found, key=lambda f: -(f["cvss"] or 0))


def query(cpe: str, timeout: float = 30) -> list[dict]:
    # cpeName makes NVD check the version ranges. virtualMatchString does not:
    # it also returns CVEs that were fixed long before this version.
    url = f"{API_URL}?{urllib.parse.urlencode({'cpeName': cpe, 'resultsPerPage': 500})}"
    headers = {"User-Agent": "haris-scanner"}
    if key := os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = key
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as response:
            return parse_response(json.load(response))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:  # NVD does not list this version
            return []
        raise NvdError(f"NVD lookup failed: HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
        raise NvdError(f"NVD lookup failed: {exc}") from exc


def enrich(result: ScanResult, progress=lambda message: None, limit: int = 10, delay: float = 6.0) -> None:
    """Add up to `limit` critical and high CVEs per product that the local rules lack."""
    cache: dict[str, list[dict]] = {}
    for host in result.hosts:
        for service in host.services:
            cpe = cpe_for(service.product, service.version) if service.version else None
            if not cpe:
                continue
            if cpe not in cache:
                if cache:
                    time.sleep(delay)  # NVD allows 5 requests in 30 seconds without a key
                progress(f"NVD: {service.product} {service.version}")
                cache[cpe] = query(cpe)
                if not cache[cpe]:
                    result.notes.append(f"NVD: no rated CVEs listed for {service.product} {service.version}; the version may be missing from its dictionary")
            known = {f.id for f in host.findings if f.port == service.port}
            fresh = [e for e in cache[cpe] if e["cve"] not in known and e["severity"] in ("critical", "high")]
            if len(fresh) > limit:
                result.notes.append(f"NVD: {service.product} {service.version}: {len(fresh)} critical/high CVEs, top {limit} shown")
            for entry in fresh[:limit]:
                host.findings.append(Finding(
                    id=entry["cve"], severity=entry["severity"], title_en=f"{service.product} {service.version}: {entry['cve']}",
                    title_ar=f"{service.product} {service.version}: إصدار معرّض لـ {entry['cve']}",
                    why_ar=f"الوصف من قاعدة NVD: {entry['description']}",
                    fix_ar=f"حدّث {service.product} لآخر إصدار مستقر، واتأكد من تحديثات الأمان في التوزيعة بتاعتك.",
                    evidence=clean(f"{service.product} {service.version} ({service.banner})", 400), confidence="potential",
                    host=host.ip, port=service.port, transport=service.transport,
                    refs=[f"https://nvd.nist.gov/vuln/detail/{entry['cve']}"], cvss=entry["cvss"],
                ))
