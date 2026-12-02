"""Data classes shared across the scanner."""
from dataclasses import dataclass, field, asdict

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    title: str
    severity: str
    description: str
    remediation: str
    port: int | None = None


@dataclass
class PortResult:
    port: int
    service: str = "unknown"
    banner: str = ""
    tls: bool = False
    protocol: str = "tcp"
    product: str = ""
    version: str = ""


@dataclass
class HostResult:
    address: str
    ports: list[PortResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.port or 0))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [asdict(f) for f in self.sorted_findings()]
        return d
