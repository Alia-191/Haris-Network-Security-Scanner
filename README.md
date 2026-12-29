# Haris (حارس)

Haris is a network vulnerability assessment tool that scans networks, discovers devices, identifies open services and known vulnerabilities, and generates Arabic reports containing severity levels, evidence, and remediation steps.

Haris is a defensive network vulnerability assessment tool: host discovery, service fingerprinting, misconfiguration checks, CVE matching, and remediation reports. Python 3.10+, no dependencies.

> **Important:** Only scan your own network or networks for which you have written authorization from the owner. Scanning networks without permission is illegal in many countries. The tool rejects public IP addresses unless they are explicitly included in a scope file.

## Getting Started

Only Python 3.10 or later is required. Run the following commands from the project directory.

### 1. Try the Training Lab

The lab starts services on your local machine that simulate vulnerable services. It does not contain real vulnerabilities.

```bash
# Terminal 1
python -m haris lab

# Terminal 2
python -m haris scan 127.0.0.1 --profile lab
```

Open the `report.html` file generated at the end of the scan.

### 2. Scan Your Network

First, identify your network range using `ipconfig` on Windows or `ip addr` on Linux. For example, if your IP address is `192.168.1.20`, your network range is likely `192.168.1.0/24`.

```bash
python -m haris scan 192.168.1.0/24
```

### 3. Fix and Compare

```bash
python -m haris scan 192.168.1.0/24 --compare reports/OLD/scan.json
```

The new report shows what has been fixed and what is new. If a device was unavailable during the new scan, its vulnerabilities are marked as "Unconfirmed" and are not counted as fixed.

## Useful Options

| Option | Description |
|---|---|
| `--profile quick` | Scans the most important ports only; faster. |
| `--profile all` | Scans all 65,535 ports; significantly slower. |
| `--ports 22,80,8000-8100` | Scans specific ports. |
| `--skip-discovery` | Use when some devices do not respond to discovery. |
| `--concurrency 50` | Reduces the scanning load on weaker routers. |
| `--scope-file scope.txt` | Specifies public IP addresses that you have written authorization to scan. |
| `--nvd` | Retrieves additional vulnerabilities from the NVD database; only the software name and version are sent. |
| `--fail-on high` | Returns exit code 2 if a high-severity or more critical vulnerability is found; useful for automation. |

## What Does Haris Detect?

- **Unprotected Open Services:** Redis, MongoDB, Elasticsearch, Docker API, Memcached, MQTT, VNC, anonymous FTP, and SNMP with the default `public` community string.
- **Insecure Remote Access:** Telnet, FTP, RDP without NLA, SMBv1, and SMB signing issues.
- **SSH:** Weak algorithms and the Terrapin attack.
- **Web Security:** Login pages without encryption, exposed `.git` and `.env` files, directory listing, and security headers.
- **TLS:** Outdated versions and expired or weak certificates.
- **CVE Vulnerabilities:** Version-based CVE matching for OpenSSH, Apache, nginx, vsftpd, ProFTPD, Exim, Redis, and MongoDB. The rules are stored in `haris/data/cve_rules.json` and were reviewed on December 22, 2026.

## Confirmed vs. Potential Findings

- **Confirmed:** The tool directly observed the issue. For example, Redis responded without requiring a password.
- **Potential:** The detected software version falls within an affected version range. Distributions such as Ubuntu and Debian may patch vulnerabilities without changing the version number, so the finding must be verified on the actual device before reporting it.

## Limitations

- Haris does not guess passwords or exploit vulnerabilities. Scanning uses read-only requests. However, any scan may affect a weak device, so start with a small network range.
- The local CVE list is selective and not comprehensive. Haris is not a replacement for Nessus, OpenVAS, or a full penetration test.
- Printer ports 9100–9107 are not sent any data because printers may print anything they receive.
- Report files are sensitive; therefore, the `reports` directory is excluded from Git.

## Code Structure

| File | Purpose |
|---|---|
| `scope.py` | Reads targets and verifies that they are authorized. |
| `scanner.py` | Discovers hosts and ports and manages the scanning process. |
| `probes.py` | Identifies the actual service running behind each port. |
| `protocols.py` | Builds and reads SSH, SMB, RDP, TLS, and other protocol messages. |
| `checks.py`, `catalog.py` | Converts observations into vulnerabilities with explanations and remediation steps. |
| `cve.py`, `nvd.py` | Matches software versions against CVEs. |
| `report.py`, `diff.py` | Generates reports and compares scan results. |
| `lab.py` | Provides the training lab. |

To add a new security misconfiguration check: define it in `catalog.py`, add its detection condition in `checks.py`, and write a test for it.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest
```