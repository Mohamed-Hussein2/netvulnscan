"""UDP scanning of common ports using protocol specific probes.

UDP has no handshake, so a port is reported open only when the service answers.
Silent ports are open|filtered and are not reported. An ICMP port unreachable
(seen as ConnectionRefusedError on a connected socket) means closed.
"""
import socket
from concurrent.futures import ThreadPoolExecutor

from .models import Finding, PortResult

# DNS query for version.bind CHAOS TXT
DNS_PROBE = (b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x07version\x04bind\x00\x00\x10\x00\x03")
# NTP client request (mode 3, version 3)
NTP_PROBE = b"\x1b" + 47 * b"\x00"
# SNMPv1 GetRequest for sysDescr.0 with community "public"
SNMP_PROBE = bytes.fromhex(
    "3029"              # sequence
    "020100"            # version 1
    "04067075626c6963"  # community "public"
    "a01c"              # GetRequest PDU
    "0204711d4b1e"      # request id
    "020100020100"      # error status / index
    "300e300c0608"      # varbind list
    "2b06010201010100"  # OID 1.3.6.1.2.1.1.1.0 (sysDescr)
    "0500"              # null value
)
SSDP_PROBE = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
              b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
NETBIOS_PROBE = (b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01")

UDP_PROBES = {
    53: ("dns", DNS_PROBE),
    123: ("ntp", NTP_PROBE),
    137: ("netbios-ns", NETBIOS_PROBE),
    161: ("snmp", SNMP_PROBE),
    1900: ("ssdp", SSDP_PROBE),
}
UDP_PORTS = sorted(UDP_PROBES)


def probe_udp(host: str, port: int, timeout: float) -> PortResult | None:
    service, payload = UDP_PROBES.get(port, ("unknown", b"\x00"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            sock.send(payload)
            data = sock.recv(1024)
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
    return PortResult(port=port, service=service, protocol="udp",
                      banner=data[:60].decode("latin-1", errors="replace").strip())


def scan_udp(host: str, ports: list[int] | None = None, timeout: float = 1.5) -> list[PortResult]:
    ports = ports or UDP_PORTS
    with ThreadPoolExecutor(max_workers=min(16, len(ports))) as pool:
        results = pool.map(lambda p: probe_udp(host, p, timeout), ports)
    return sorted((r for r in results if r), key=lambda r: r.port)


UDP_FINDINGS = {
    "snmp": ("high", "SNMP answered a request using the default community string 'public'.",
             "Change community strings, use SNMPv3 and restrict access."),
    "ntp": ("low", "NTP service reachable. Servers that allow monlist can be abused for DDoS amplification.",
            "Update ntpd and restrict queries to trusted hosts."),
    "netbios-ns": ("medium", "NetBIOS name service leaks host names and workgroup details.",
                   "Block UDP 137 at the perimeter."),
    "ssdp": ("medium", "UPnP/SSDP exposed. It reveals device details and is abused for amplification attacks.",
             "Disable UPnP on exposed interfaces."),
    "dns": ("info", "DNS service answered. Verify it is not an open resolver and does not reveal its version.",
            "Restrict recursion and hide the version string."),
}


def check_udp(host: str, p: PortResult) -> list[Finding]:
    info = UDP_FINDINGS.get(p.service)
    if not info:
        return []
    sev, desc, fix = info
    return [Finding(f"Exposed {p.service} service (UDP)", sev, desc, fix, p.port)]
