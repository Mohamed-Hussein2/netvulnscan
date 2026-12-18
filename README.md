# netvulnscan

[![tests](https://github.com/Mohamed-Hussein2/netvulnscan/actions/workflows/tests.yml/badge.svg)](https://github.com/Mohamed-Hussein2/netvulnscan/actions/workflows/tests.yml)

A lightweight network vulnerability scanner written in Python. It finds open TCP ports, identifies the services behind them, flags common misconfigurations and outdated software, and exports a report you can hand to a client or a team.

I built this to practice the workflow behind a basic vulnerability assessment (the same steps I studied for CEH and CCNA): discovery, service enumeration, vulnerability checks, and reporting. It uses only the Python standard library.

> **Legal notice:** only scan systems you own or have written permission to test. The tool refuses to run unless you pass `--yes` to confirm authorization.

## Features

- Scans a single host, hostname, or CIDR range (up to 1024 hosts)
- Multi-threaded TCP connect scan with configurable timeout and workers
- Banner grabbing and service identification
- Checks included:
  - Risky exposed services (Telnet, FTP, SMB, RDP, VNC, Redis, MongoDB, memcached, Elasticsearch, databases)
  - Outdated software detected from banners (OpenSSH, vsftpd, Apache, nginx, ProFTPD)
  - Anonymous FTP login
  - Missing HTTP security headers and missing HTTPS redirect
  - Deprecated TLS versions (TLS 1.0 / 1.1)
- Optional CVE lookup (`--cve`): detected product versions (OpenSSH, Apache, nginx, vsftpd, ProFTPD) are matched against the NVD 2.0 API and the highest CVSS scores are reported
- Optional UDP scan (`--udp`): protocol-specific probes for DNS, NTP, NetBIOS, SNMP (default community check) and SSDP/UPnP
- Reports in Markdown, HTML or JSON. The HTML report has a severity summary, a per-host section with open ports, and findings sorted by severity with remediation steps
- Exit code `1` if any high or critical finding exists, so it can be used in CI

## Project structure

```
netvulnscan/
  cli.py        argument parsing and orchestration
  targets.py    host and port parsing
  scanner.py    TCP port scanning, banner grabbing, TLS info
  udp.py        UDP probes for common services
  cve.py        NVD CVE lookup for detected versions
  checks.py     vulnerability checks (add new ones here)
  models.py     data classes
  report.py     Markdown / HTML / JSON output
tests/          unit and end-to-end tests
```

## Setup

Requires Python 3.10+. No dependencies.

```bash
git clone https://github.com/Mohamed-Hussein2/netvulnscan.git
cd netvulnscan
python -m netvulnscan --help
```

## Usage

```bash
# Scan the most common ports on one host
python -m netvulnscan 192.168.1.10 --yes

# Scan a subnet, ports 1-1024, write an HTML report
python -m netvulnscan 192.168.1.0/24 -p 1-1024 -f html -o report.html --yes

# Add UDP probes and CVE lookup from NVD
python -m netvulnscan 192.168.1.10 --udp --cve -f html -o report.html --yes

# Specific ports, JSON output
python -m netvulnscan scanme.example.com -p 22,80,443 -f json --yes
```

| Option | Description |
|---|---|
| `-p, --ports` | `top`, a list (`22,80`) or a range (`1-1024`) |
| `-t, --timeout` | Connect timeout in seconds (default 1.0) |
| `-w, --workers` | Threads per host (default 100) |
| `-f, --format` | `md`, `html` or `json` |
| `-o, --output` | Output file (default: stdout) |
| `--udp` | Also scan common UDP ports (53, 123, 137, 161, 1900) |
| `--cve` | Look up CVEs on NVD for detected versions (needs internet) |
| `--yes` | Confirm you are authorized to scan |

## Sample output

```
| Severity | Count |
| High     | 1     |
| Medium   | 1     |

- [HIGH] Exposed telnet service (port 23): Telnet sends credentials in clear text. Fix: Disable Telnet and use SSH.
- [MEDIUM] Outdated OpenSSH (6.6): OpenSSH older than 7.4 has known vulnerabilities. Fix: Upgrade to a supported release.
```

## CVE lookup notes

`--cve` queries the public NVD API. Without a key NVD allows about 5 requests per 30 seconds, so the scanner spaces requests out and caches results. Set `NVD_API_KEY` in your environment (free from nvd.nist.gov) to speed it up. Matching is by product and version only, so a listed CVE is a lead to verify, since distributions often backport fixes without changing the version string.

## Testing

```bash
python -m unittest discover -s tests -v
```

The tests cover target parsing, each check, a local fake SSH server end to end, UDP probing against a local socket, NVD response parsing (with a fake fetcher, so no network is needed) and report rendering.

## Adding a check

Write a function in `checks.py` that takes `(host, PortResult)` and returns a list of `Finding` objects, then add it to `ALL_CHECKS`.

## Limitations

- Version checks are based on banners, which can be spoofed or hidden. Treat findings as leads to verify, not proof.
- UDP scanning covers a small set of well-known services. Silent UDP ports are not reported (open|filtered). No exploit attempts.
- Not a replacement for Nmap, Nessus or OpenVAS. It is a learning project and a base for a larger tool.

## Roadmap

- Full UDP port range scanning
- Local CVE database for offline use
- Scan result diffing between runs

## License

MIT
