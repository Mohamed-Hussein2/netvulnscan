"""Vulnerability checks. Each check takes a host and PortResult and returns Findings."""
import re
import socket

from .models import Finding, PortResult
from .scanner import tls_info
from .udp import check_udp

# Services that should not be exposed in clear text or without authentication.
RISKY_SERVICES = {
    "telnet": ("high", "Telnet sends credentials in clear text.", "Disable Telnet and use SSH."),
    "ftp": ("medium", "FTP transmits credentials and data unencrypted.", "Use SFTP or FTPS."),
    "smb": ("high", "SMB exposed to the network is a common ransomware entry point.",
            "Restrict SMB to internal hosts and disable SMBv1."),
    "rdp": ("high", "RDP exposed to the network is a frequent brute force target.",
            "Place RDP behind a VPN and enable NLA."),
    "vnc": ("high", "VNC often uses weak authentication and no encryption.", "Tunnel VNC over SSH or a VPN."),
    "redis": ("high", "Redis has no authentication by default.", "Bind to localhost and set requirepass."),
    "memcached": ("high", "Exposed memcached can leak data and be abused for DDoS amplification.",
                  "Bind to localhost or firewall the port."),
    "mongodb": ("high", "Exposed MongoDB instances are often unauthenticated.", "Enable auth and restrict access."),
    "elasticsearch": ("high", "Elasticsearch exposed publicly often leaks data.", "Enable security and restrict access."),
    "mysql": ("medium", "Database ports should not be reachable from untrusted networks.", "Firewall the port."),
    "postgresql": ("medium", "Database ports should not be reachable from untrusted networks.", "Firewall the port."),
    "mssql": ("medium", "Database ports should not be reachable from untrusted networks.", "Firewall the port."),
    "netbios": ("medium", "NetBIOS leaks host and user information.", "Block ports 137-139 at the perimeter."),
    "nfs": ("medium", "NFS exports can expose files to the network.", "Restrict exports by host."),
    "rpcbind": ("low", "rpcbind reveals available RPC services.", "Firewall the port if unused."),
}

# (regex, max vulnerable version tuple, title, severity, note)
OUTDATED_BANNERS = [
    (r"OpenSSH[_ ](\d+)\.(\d+)", (7, 3), "Outdated OpenSSH", "medium",
     "OpenSSH older than 7.4 has known vulnerabilities (e.g. user enumeration, CVE-2016-6210)."),
    (r"vsFTPd (\d+)\.(\d+)\.(\d+)", (2, 3, 4), "Outdated vsftpd", "critical",
     "vsftpd 2.3.4 shipped with a backdoor (CVE-2011-2523)."),
    (r"Apache/(\d+)\.(\d+)\.(\d+)", (2, 4, 48), "Outdated Apache httpd", "high",
     "Apache older than 2.4.49 has multiple known CVEs (e.g. CVE-2021-41773 in 2.4.49)."),
    (r"nginx/(\d+)\.(\d+)\.(\d+)", (1, 20, 0), "Outdated nginx", "medium",
     "nginx older than 1.20.1 has known vulnerabilities (e.g. CVE-2021-23017)."),
    (r"ProFTPD (\d+)\.(\d+)\.(\d+)", (1, 3, 5), "Outdated ProFTPD", "high",
     "ProFTPD 1.3.5 and older have known vulnerabilities (e.g. CVE-2015-3306)."),
]
SECURITY_HEADERS = ["Strict-Transport-Security", "X-Content-Type-Options",
                    "X-Frame-Options", "Content-Security-Policy"]


def check_risky_service(host: str, p: PortResult) -> list[Finding]:
    info = RISKY_SERVICES.get(p.service)
    if not info or p.protocol != "tcp":
        return []
    sev, desc, fix = info
    return [Finding(f"Exposed {p.service} service", sev, desc, fix, p.port)]


def check_banner_version(host: str, p: PortResult) -> list[Finding]:
    out = []
    if p.protocol != "tcp":
        return out
    for pattern, limit, title, sev, note in OUTDATED_BANNERS:
        m = re.search(pattern, p.banner)
        if m:
            version = tuple(int(x) for x in m.groups())
            if version <= limit:
                out.append(Finding(f"{title} ({'.'.join(map(str, version))})", sev, note,
                                   "Upgrade to a currently supported release.", p.port))
    return out


def check_http_headers(host: str, p: PortResult) -> list[Finding]:
    if p.service != "http" or p.protocol != "tcp" or not p.banner.startswith("HTTP/"):
        return []
    headers = p.banner.lower()
    missing = [h for h in SECURITY_HEADERS if h.lower() + ":" not in headers]
    out = []
    if missing:
        out.append(Finding("Missing HTTP security headers", "low",
                           "Missing: " + ", ".join(missing),
                           "Add the headers in the web server or application config.", p.port))
    if p.port in (80, 8000, 8080) and "location: https" not in headers:
        out.append(Finding("HTTP without HTTPS redirect", "low",
                           "The service answers over clear text and does not redirect to HTTPS.",
                           "Redirect HTTP to HTTPS and enable HSTS.", p.port))
    return out


def check_tls(host: str, p: PortResult) -> list[Finding]:
    if not p.tls or p.protocol != "tcp":
        return []
    info = tls_info(host, p.port, 3.0)
    if not info:
        return []
    p.banner = f"{info['version']} {info['cipher']}"
    if info["version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        return [Finding(f"Deprecated protocol {info['version']}", "high",
                        "The server negotiated a deprecated TLS version.",
                        "Allow only TLS 1.2 and 1.3.", p.port)]
    return []


def check_ftp_anonymous(host: str, p: PortResult) -> list[Finding]:
    if p.service != "ftp" or p.protocol != "tcp":
        return []
    try:
        with socket.create_connection((host, p.port), timeout=3) as s:
            s.settimeout(3)
            s.recv(512)
            s.sendall(b"USER anonymous\r\n")
            s.recv(512)
            s.sendall(b"PASS scanner@example.com\r\n")
            reply = s.recv(512).decode("latin-1")
    except OSError:
        return []
    if reply.startswith("230"):
        return [Finding("Anonymous FTP login allowed", "high",
                        "The FTP server accepts anonymous logins.",
                        "Disable anonymous access unless it is required.", p.port)]
    return []


ALL_CHECKS = [check_udp, check_risky_service, check_banner_version, check_http_headers, check_tls, check_ftp_anonymous]


def run_checks(host: str, ports: list[PortResult]) -> list[Finding]:
    findings: list[Finding] = []
    for p in ports:
        for check in ALL_CHECKS:
            findings.extend(check(host, p))
    return findings
