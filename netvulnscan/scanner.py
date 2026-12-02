"""TCP connect scanning and banner grabbing."""
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

from .models import PortResult

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http",
    8443: "https", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}
HTTP_PORTS = {80, 8000, 8080}
TLS_PORTS = {443, 993, 995, 8443}


def is_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def grab_banner(host: str, port: int, timeout: float, send_http: bool | None = None) -> str:
    """Read a service banner. Sends a minimal HTTP request for web ports."""
    if send_http is None:
        send_http = port in HTTP_PORTS
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if send_http:
                sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            return sock.recv(1024).decode("latin-1", errors="replace").strip()
    except OSError:
        return ""


def probe_port(host: str, port: int, timeout: float) -> PortResult | None:
    if not is_open(host, port, timeout):
        return None
    result = PortResult(port=port, service=COMMON_SERVICES.get(port, "unknown"))
    result.tls = port in TLS_PORTS
    if not result.tls:
        result.banner = grab_banner(host, port, timeout)
        if not result.banner:  # silent service: it may be a web server waiting for a request
            result.banner = grab_banner(host, port, timeout, send_http=True)
        if result.service == "unknown" and result.banner.startswith("SSH-"):
            result.service = "ssh"
        elif result.service == "unknown" and result.banner.startswith("220") and "ftp" in result.banner.lower():
            result.service = "ftp"
        elif result.service == "unknown" and result.banner.startswith("HTTP/"):
            result.service = "http"
    return result


def scan_host(host: str, ports: list[int], timeout: float = 1.0, workers: int = 100) -> list[PortResult]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: probe_port(host, p, timeout), ports)
    return sorted((r for r in results if r), key=lambda r: r.port)


def tls_info(host: str, port: int, timeout: float) -> dict:
    """Return negotiated TLS version and certificate expiry info (no verification)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return {"version": tls.version(), "cipher": (tls.cipher() or ("",))[0]}
    except (OSError, ssl.SSLError):
        return {}
