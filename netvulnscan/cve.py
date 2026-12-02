"""CVE lookup against the NVD 2.0 API (https://nvd.nist.gov/developers/vulnerabilities).

Uses only urllib. Without an API key NVD allows about 5 requests per 30 seconds,
so requests are cached and spaced out. Set NVD_API_KEY for a higher limit.
"""
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Finding, PortResult

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# regex on banner -> (cpe vendor, cpe product, display name)
PRODUCTS = [
    (r"OpenSSH[_ ](\d+\.\d+(?:\.\d+)?)(?:p(\d+))?", "openbsd", "openssh", "OpenSSH"),
    (r"Apache/(\d+\.\d+\.\d+)", "apache", "http_server", "Apache httpd"),
    (r"nginx/(\d+\.\d+\.\d+)", "f5", "nginx", "nginx"),
    (r"vsFTPd (\d+\.\d+\.\d+)", "vsftpd_project", "vsftpd", "vsftpd"),
    (r"ProFTPD (\d+\.\d+\.\d+)", "proftpd", "proftpd", "ProFTPD"),
]
_cache: dict[str, list[dict]] = {}
_last_request = 0.0


def identify(banner: str) -> tuple[str, str, str, str] | None:
    """Return (vendor, product, display name, version) from a banner, or None."""
    for pattern, vendor, product, name in PRODUCTS:
        m = re.search(pattern, banner)
        if m:
            return vendor, product, name, m.group(1)
    return None


def cpe_for(vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def parse_response(data: dict) -> list[dict]:
    """Reduce an NVD response to [{id, score, summary}] sorted by score."""
    out = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = cve.get("metrics", {}).get(key)
            if metrics:
                score = metrics[0]["cvssData"]["baseScore"]
                break
        summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"id": cve.get("id", "?"), "score": score, "summary": summary})
    return sorted(out, key=lambda c: c["score"] or 0, reverse=True)


def fetch(cpe: str, timeout: float = 15.0) -> list[dict]:
    """Query NVD for CVEs matching a CPE. Returns [] on any network error."""
    global _last_request
    if cpe in _cache:
        return _cache[cpe]
    key = os.environ.get("NVD_API_KEY")
    delay = 0.7 if key else 6.5
    wait = delay - (time.monotonic() - _last_request)
    if wait > 0 and _last_request:
        time.sleep(wait)
    query = urllib.parse.urlencode({"virtualMatchString": cpe, "resultsPerPage": 100})
    req = urllib.request.Request(f"{NVD_URL}?{query}", headers={"User-Agent": "netvulnscan"})
    if key:
        req.add_header("apiKey", key)
    _last_request = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            result = parse_response(json.load(resp))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return []
    _cache[cpe] = result
    return result


def lookup(host: str, ports: list[PortResult], fetcher=fetch, top: int = 5) -> list[Finding]:
    """Create findings for the highest scoring CVEs of each identified service."""
    findings = []
    for p in ports:
        ident = identify(p.banner)
        if not ident:
            continue
        vendor, product, name, version = ident
        p.product, p.version = name, version
        cves = fetcher(cpe_for(vendor, product, version))
        if not cves:
            continue
        worst = cves[0]["score"]
        listing = "; ".join(f"{c['id']} (CVSS {c['score']})" for c in cves[:top])
        findings.append(Finding(
            f"{len(cves)} known CVEs for {name} {version}",
            severity_from_cvss(worst),
            f"Top results: {listing}. Source: NVD. Matches are by version only, so confirm exploitability.",
            "Upgrade to a supported release or apply vendor patches.", p.port))
    return findings
