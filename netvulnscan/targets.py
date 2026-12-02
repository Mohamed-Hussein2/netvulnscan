"""Target parsing: single hosts, CIDR ranges, hostnames and port specs."""
import ipaddress
import socket

MAX_HOSTS = 1024
TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
             1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017]


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8100' or 'top' into a sorted list of ports."""
    if spec.strip().lower() == "top":
        return list(TOP_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                raise ValueError(f"invalid port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def expand_targets(target: str) -> list[str]:
    """Expand a hostname, IP or CIDR block into a list of addresses."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        try:
            return [socket.gethostbyname(target)]
        except socket.gaierror as exc:
            raise ValueError(f"cannot resolve target: {target}") from exc
    if net.num_addresses > MAX_HOSTS + 2:
        raise ValueError(f"{target} expands to {net.num_addresses} addresses (limit {MAX_HOSTS})")
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 1 else [net.network_address])]
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"{target} expands to {len(hosts)} hosts (limit {MAX_HOSTS})")
    return hosts
