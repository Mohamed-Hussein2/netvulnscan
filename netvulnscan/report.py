"""Report rendering: Markdown, HTML and JSON."""
import html
import json
from collections import Counter
from datetime import datetime, timezone

from .models import HostResult

COLORS = {"critical": "#7b1fa2", "high": "#d32f2f", "medium": "#f57c00", "low": "#fbc02d", "info": "#1976d2"}

CSS = """
:root{--bg:#f5f6f8;--card:#fff;--text:#1f2933;--muted:#6b7785;--line:#e1e5ea}
*{box-sizing:border-box}body{font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--text);margin:0}
header{background:#12263f;color:#fff;padding:28px 40px}header h1{margin:0 0 4px;font-size:1.6rem}
header p{margin:0;color:#b8c4d3}main{max-width:1000px;margin:24px auto;padding:0 20px}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:18px 22px;margin-bottom:22px}
h2{margin-top:0;font-size:1.25rem}h3{font-size:1rem;margin:18px 0 8px}
.tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{flex:1;min-width:120px;border-radius:8px;padding:12px;color:#fff;text-align:center}
.tile b{display:block;font-size:1.8rem}.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;margin:14px 0;background:var(--line)}
table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left}
th{background:#f0f2f5}.badge{color:#fff;padding:2px 9px;border-radius:10px;font-size:.75rem;font-weight:600}
.finding{border-left:4px solid;padding:8px 14px;margin:10px 0;background:#fafbfc;border-radius:0 6px 6px 0}
.finding p{margin:4px 0}.fix{color:#245c2e}.muted{color:var(--muted)}code{background:#eef0f3;padding:1px 5px;border-radius:3px}
nav a{margin-right:14px}
"""


def _summary(hosts: list[HostResult]) -> Counter:
    return Counter(f.severity for h in hosts for f in h.findings)


def to_json(hosts: list[HostResult]) -> str:
    return json.dumps({"generated": datetime.now(timezone.utc).isoformat(),
                       "summary": dict(_summary(hosts)),
                       "hosts": [h.to_dict() for h in hosts]}, indent=2)


def _banner(p, width: int) -> str:
    return p.banner.splitlines()[0][:width] if p.banner else ""


def to_markdown(hosts: list[HostResult]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["# Vulnerability Scan Report", "", f"Generated: {now}", "", "## Summary", "",
             "| Severity | Count |", "|---|---|"]
    counts = _summary(hosts)
    for sev in COLORS:
        lines.append(f"| {sev.title()} | {counts.get(sev, 0)} |")
    for h in hosts:
        lines += ["", f"## Host {h.address}", "", "### Open ports", ""]
        if not h.ports:
            lines.append("No open ports found.")
        else:
            lines += ["| Port | Proto | Service | Banner |", "|---|---|---|---|"]
            for p in h.ports:
                lines.append(f"| {p.port} | {p.protocol} | {p.service} | {_banner(p, 60).replace('|', '/')} |")
        lines += ["", "### Findings", ""]
        if not h.findings:
            lines.append("No findings.")
        for f in h.sorted_findings():
            lines.append(f"- **[{f.severity.upper()}] {f.title}** (port {f.port}): {f.description} "
                         f"*Fix:* {f.remediation}")
    return "\n".join(lines) + "\n"


def to_html(hosts: list[HostResult]) -> str:
    e = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = _summary(hosts)
    total = sum(counts.values())
    total_ports = sum(len(h.ports) for h in hosts)
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
           f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>Vulnerability Scan Report</title><style>{CSS}</style></head><body>",
           f"<header><h1>Vulnerability Scan Report</h1><p>Generated {now} &middot; "
           f"{len(hosts)} host(s) &middot; {total_ports} open port(s) &middot; {total} finding(s)</p></header><main>",
           "<section><h2>Severity summary</h2><div class='tiles'>"]
    for sev, color in COLORS.items():
        out.append(f"<div class='tile' style='background:{color}'><b>{counts.get(sev, 0)}</b>{sev.title()}</div>")
    out.append("</div><div class='bar'>")
    for sev, color in COLORS.items():
        if counts.get(sev):
            out.append(f"<div style='width:{counts[sev] / total * 100:.1f}%;background:{color}' title='{sev}'></div>")
    out.append("</div>")
    if len(hosts) > 1:
        out.append("<nav>" + "".join(f"<a href='#host-{i}'>{e(h.address)}</a>" for i, h in enumerate(hosts)) + "</nav>")
    out.append("</section>")
    for i, h in enumerate(hosts):
        hc = Counter(f.severity for f in h.findings)
        badges = " ".join(f"<span class='badge' style='background:{COLORS[s]}'>{hc[s]} {s}</span>"
                          for s in COLORS if hc.get(s))
        out.append(f"<section id='host-{i}'><h2>Host {e(h.address)} {badges}</h2><h3>Open ports</h3>")
        if h.ports:
            out.append("<table><tr><th>Port</th><th>Proto</th><th>Service</th><th>Banner</th></tr>")
            for p in h.ports:
                out.append(f"<tr><td>{p.port}</td><td>{p.protocol}</td><td>{e(p.service)}</td>"
                           f"<td><code>{e(_banner(p, 80))}</code></td></tr>")
            out.append("</table>")
        else:
            out.append("<p class='muted'>No open ports found.</p>")
        out.append("<h3>Findings and remediation</h3>")
        for f in h.sorted_findings():
            c = COLORS[f.severity]
            where = f" &middot; port {f.port}" if f.port else ""
            out.append(f"<div class='finding' style='border-color:{c}'>"
                       f"<span class='badge' style='background:{c}'>{f.severity.upper()}</span> "
                       f"<b>{e(f.title)}</b><span class='muted'>{where}</span>"
                       f"<p>{e(f.description)}</p><p class='fix'><b>Remediation:</b> {e(f.remediation)}</p></div>")
        if not h.findings:
            out.append("<p class='muted'>No findings.</p>")
        out.append("</section>")
    out.append("</main></body></html>")
    return "\n".join(out)


RENDERERS = {"md": to_markdown, "html": to_html, "json": to_json}
