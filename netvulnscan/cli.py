"""Command line interface."""
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from . import cve
from .checks import run_checks
from .models import HostResult
from .report import RENDERERS
from .scanner import scan_host
from .udp import scan_udp
from .targets import expand_targets, parse_ports

BANNER = "netvulnscan {} - only scan systems you own or have written permission to test."


def positive(cast):
    """argparse type: a number of the given kind that is greater than zero."""
    def parse(text: str):
        try:
            value = cast(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
        if not 0 < value < float("inf"):
            raise argparse.ArgumentTypeError(f"must be greater than 0, got {text}")
        return value
    return parse


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netvulnscan", description="TCP port and service vulnerability scanner.")
    p.add_argument("target", help="hostname, IP address or CIDR range (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default="top", help="ports: 'top', '22,80' or '1-1024' (default: top)")
    p.add_argument("-t", "--timeout", type=positive(float), default=1.0, help="connect timeout in seconds")
    p.add_argument("-w", "--workers", type=positive(int), default=100, help="threads per host")
    p.add_argument("-f", "--format", choices=sorted(RENDERERS), default="md", help="report format")
    p.add_argument("-o", "--output", help="write report to this file (default: stdout)")
    p.add_argument("--udp", action="store_true", help="also scan common UDP ports (DNS, NTP, NetBIOS, SNMP, SSDP)")
    p.add_argument("--cve", action="store_true",
                   help="look up CVEs for detected service versions on NVD (needs internet; set NVD_API_KEY to speed up)")
    p.add_argument("--yes", action="store_true", help="confirm you are authorized to scan the target")
    p.add_argument("--version", action="version", version=__version__)
    return p


def scan_target(address: str, ports: list[int], timeout: float, workers: int,
                udp: bool = False, use_cve: bool = False, fetcher=cve.fetch) -> HostResult:
    open_ports = scan_host(address, ports, timeout, workers)
    if udp:
        open_ports += scan_udp(address, timeout=max(timeout, 1.5))
    host = HostResult(address=address, ports=open_ports)
    host.findings = run_checks(address, open_ports)
    if use_cve:
        host.findings += cve.lookup(address, open_ports, fetcher=fetcher)
    return host


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(BANNER.format(__version__), file=sys.stderr)
    if not args.yes:
        print("Refusing to scan: re-run with --yes to confirm you are authorized.", file=sys.stderr)
        return 2
    try:
        ports = parse_ports(args.ports)
        addresses = expand_targets(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.cve:
        print("CVE lookups are rate limited by NVD and may take a few seconds per service.", file=sys.stderr)
    print(f"Scanning {len(addresses)} host(s), {len(ports)} port(s) each...", file=sys.stderr)
    with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
        hosts = list(pool.map(lambda a: scan_target(a, ports, args.timeout, args.workers, args.udp, args.cve), addresses))
    hosts = [h for h in hosts if h.ports] or hosts[:1]
    report = RENDERERS[args.format](hosts)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)
    return 1 if any(f.severity in ("critical", "high") for h in hosts for f in h.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
