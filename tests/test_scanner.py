import socket
import threading
import unittest

from netvulnscan.checks import check_banner_version, check_http_headers, check_risky_service
from netvulnscan import cve
from netvulnscan.models import HostResult, PortResult
from netvulnscan.udp import SNMP_PROBE, check_udp, probe_udp
from netvulnscan.report import to_html, to_markdown
from netvulnscan.cli import scan_target
from netvulnscan.targets import expand_targets, parse_ports


def start_server(banner: bytes):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.sendall(banner)
            conn.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv


class TargetTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(parse_ports("80,22,100-102"), [22, 80, 100, 101, 102])
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_cidr(self):
        self.assertEqual(len(expand_targets("10.0.0.0/30")), 2)
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/8")


class CheckTests(unittest.TestCase):
    def test_outdated_ssh(self):
        f = check_banner_version("h", PortResult(22, "ssh", "SSH-2.0-OpenSSH_6.6.1"))
        self.assertEqual(f[0].severity, "medium")

    def test_backdoored_vsftpd(self):
        f = check_banner_version("h", PortResult(21, "ftp", "220 (vsFTPd 2.3.4)"))
        self.assertEqual(f[0].severity, "critical")

    def test_modern_ssh_clean(self):
        self.assertEqual(check_banner_version("h", PortResult(22, "ssh", "SSH-2.0-OpenSSH_9.6")), [])

    def test_telnet(self):
        self.assertEqual(check_risky_service("h", PortResult(23, "telnet"))[0].severity, "high")

    def test_headers(self):
        p = PortResult(80, "http", "HTTP/1.0 200 OK\r\nServer: x")
        self.assertEqual(len(check_http_headers("h", p)), 2)


class EndToEndTests(unittest.TestCase):
    def test_scan_local_server(self):
        srv = start_server(b"SSH-2.0-OpenSSH_6.6.1\r\n")
        port = srv.getsockname()[1]
        host = scan_target("127.0.0.1", [port], 1.0, 4)
        srv.close()
        self.assertEqual(host.ports[0].service, "ssh")
        self.assertTrue(any("OpenSSH" in f.title for f in host.findings))
        self.assertIn("OpenSSH", to_markdown([host]))
        self.assertIn("<html", to_html([host]))


class CveTests(unittest.TestCase):
    NVD_SAMPLE = {"vulnerabilities": [
        {"cve": {"id": "CVE-2016-0001", "descriptions": [{"lang": "en", "value": "low one"}],
                 "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 3.0}}]}}},
        {"cve": {"id": "CVE-2016-0002", "descriptions": [{"lang": "en", "value": "bad one"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]}

    def test_identify(self):
        self.assertEqual(cve.identify("SSH-2.0-OpenSSH_6.6.1p1")[3], "6.6.1")
        self.assertIsNone(cve.identify("hello"))

    def test_parse_sorted_by_score(self):
        parsed = cve.parse_response(self.NVD_SAMPLE)
        self.assertEqual(parsed[0]["id"], "CVE-2016-0002")

    def test_severity(self):
        self.assertEqual(cve.severity_from_cvss(9.8), "critical")
        self.assertEqual(cve.severity_from_cvss(5.0), "medium")

    def test_lookup_with_fake_fetcher(self):
        ports = [PortResult(22, "ssh", "SSH-2.0-OpenSSH_6.6.1")]
        seen = []
        findings = cve.lookup("h", ports, fetcher=lambda cpe: seen.append(cpe) or cve.parse_response(self.NVD_SAMPLE))
        self.assertEqual(seen[0], "cpe:2.3:a:openbsd:openssh:6.6.1:*:*:*:*:*:*:*")
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(ports[0].product, "OpenSSH")


class UdpTests(unittest.TestCase):
    def test_probe_responding_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def serve():
            data, addr = srv.recvfrom(100)
            srv.sendto(b"pong", addr)
        threading.Thread(target=serve, daemon=True).start()
        result = probe_udp("127.0.0.1", port, 1.0)
        srv.close()
        self.assertEqual(result.protocol, "udp")
        self.assertEqual(result.banner, "pong")

    def test_closed_port_not_reported(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertIsNone(probe_udp("127.0.0.1", port, 0.5))

    def test_snmp_probe_is_valid_length(self):
        self.assertEqual(SNMP_PROBE[1], len(SNMP_PROBE) - 2)

    def test_snmp_finding(self):
        self.assertEqual(check_udp("h", PortResult(161, "snmp", protocol="udp"))[0].severity, "high")


class ReportTests(unittest.TestCase):
    def test_html_sections(self):
        a = HostResult("10.0.0.1", [PortResult(23, "telnet")], check_risky_service("h", PortResult(23, "telnet")))
        b = HostResult("10.0.0.2", [], [])
        page = to_html([a, b])
        for text in ("Severity summary", "host-0", "host-1", "Remediation", "Disable Telnet"):
            self.assertIn(text, page)

    def test_html_escapes_banner(self):
        h = HostResult("h", [PortResult(80, "http", "<script>alert(1)</script>")])
        self.assertNotIn("<script>alert", to_html([h]))


if __name__ == "__main__":
    unittest.main()
