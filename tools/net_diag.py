#!/usr/bin/env python3
"""First-60-seconds OSI layer-by-layer network troubleshooting script.

Designed for everyday IT, sysadmin, and network troubleshooting:
  - Layer 3 (Local): Detects active local IP & default gateway and tests gateway reachability
  - Layer 3 (Routed): Tests external/target IP reachability + packet loss & RTT latency
  - Layer 7 (DNS): Resolves a hostname and measures lookup time in milliseconds
  - Layer 4 (TCP): Tests target service port reachability (e.g. 22, 53, 80, 443)
  - Root-Cause Verdict: Pinpoints which layer failed and prints exact next commands to inspect

Zero third-party dependencies (Python 3 standard library only; works on Windows & Linux/macOS).

Usage examples:
  python tools/net_diag.py
  python tools/net_diag.py --host github.com --ports 443,22
  python tools/net_diag.py --host 192.168.10.1 --ports 22,23 --md ticket-diag.md
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class PingResult:
    target: str
    reachable: bool
    loss_pct: Optional[float]
    avg_ms: Optional[float]
    raw_summary: str


@dataclass
class DnsResult:
    hostname: str
    resolved: bool
    addresses: List[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    error: str = ""


@dataclass
class PortCheck:
    target: str
    port: int
    open: bool
    elapsed_ms: float
    detail: str


@dataclass
class Diagnosis:
    verdict: str  # HEALTHY | DEGRADED | FAULT
    layer: str
    summary: str
    next_steps: List[str] = field(default_factory=list)


@dataclass
class DiagReport:
    timestamp_utc: str
    os_name: str
    local_ip: Optional[str]
    default_gateway: Optional[str]
    gateway_ping: Optional[PingResult]
    external_ping: Optional[PingResult]
    dns: Optional[DnsResult]
    target_host: str
    target_ip: Optional[str]
    ports: List[PortCheck]
    diagnosis: Diagnosis


def is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def detect_local_ip() -> Optional[str]:
    """Find the primary outbound local IPv4 address without sending packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))
            return str(s.getsockname()[0])
    except OSError:
        return None


def parse_default_gateway(output: str, is_windows: bool) -> Optional[str]:
    """Extract the IPv4 default gateway from Windows `route print` or Linux `ip route` output."""
    if is_windows:
        for line in output.splitlines():
            m = re.match(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+", line)
            if m:
                return m.group(1)
        return None
    m = re.search(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", output)
    return m.group(1) if m else None


def detect_default_gateway() -> Optional[str]:
    is_win = platform.system().lower().startswith("win")
    cmd = ["route", "print", "0.0.0.0"] if is_win else ["ip", "route", "show", "default"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=5)
        if proc.returncode != 0:
            return None
        return parse_default_gateway(proc.stdout, is_windows=is_win)
    except (OSError, subprocess.SubprocessError):
        return None


def parse_ping_output(target: str, output: str, returncode: int) -> PingResult:
    """Parse packet loss (%) and average RTT (ms) from Windows or Linux/macOS ping output."""
    loss_pct: Optional[float] = None
    avg_ms: Optional[float] = None

    # Windows: (0% loss) or (25% perte)
    m_loss = re.search(r"\((\d+(?:\.\d+)?)%\s*(?:loss|perte)\)", output, re.IGNORECASE)
    if not m_loss:
        # Linux/macOS: 0% packet loss
        m_loss = re.search(r"(\d+(?:\.\d+)?)%\s*packet\s+loss", output, re.IGNORECASE)
    if m_loss:
        loss_pct = float(m_loss.group(1))

    # Windows English/French: Average = 12ms | Moyenne = 12ms
    m_avg = re.search(r"(?:Average|Moyenne)\s*=\s*(\d+(?:\.\d+)?)\s*ms", output, re.IGNORECASE)
    if not m_avg:
        # Linux/macOS: rtt min/avg/max/mdev = 1.1/2.3/3.4/0.5 ms
        m_avg = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", output)
    if m_avg:
        avg_ms = float(m_avg.group(1))

    reachable = returncode == 0 and (loss_pct is None or loss_pct < 100.0)
    if reachable:
        parts = []
        if loss_pct is not None:
            parts.append(f"{loss_pct:.0f}% loss")
        if avg_ms is not None:
            parts.append(f"avg {avg_ms:.1f} ms")
        summary = ", ".join(parts) if parts else "reachable"
    else:
        summary = "unreachable (100% loss)" if loss_pct == 100.0 else "unreachable"

    return PingResult(
        target=target,
        reachable=reachable,
        loss_pct=loss_pct,
        avg_ms=avg_ms,
        raw_summary=summary,
    )


def run_ping(target: str, count: int = 2, timeout_sec: int = 2) -> PingResult:
    is_win = platform.system().lower().startswith("win")
    if is_win:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_sec * 1000), target]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=count * timeout_sec + 5)
        return parse_ping_output(target, proc.stdout + "\n" + proc.stderr, proc.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        return PingResult(target=target, reachable=False, loss_pct=100.0, avg_ms=None, raw_summary=str(exc))


def run_dns_check(hostname: str) -> DnsResult:
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(hostname, None, family=socket.AF_INET)
        elapsed = (time.perf_counter() - start) * 1000.0
        addrs = sorted({info[4][0] for info in infos})
        return DnsResult(hostname=hostname, resolved=bool(addrs), addresses=addrs, elapsed_ms=round(elapsed, 2))
    except socket.gaierror as exc:
        elapsed = (time.perf_counter() - start) * 1000.0
        return DnsResult(hostname=hostname, resolved=False, elapsed_ms=round(elapsed, 2), error=str(exc))


def check_tcp_port(target_ip: str, port: int, timeout: float = 2.0) -> PortCheck:
    start = time.perf_counter()
    try:
        with socket.create_connection((target_ip, port), timeout=timeout):
            elapsed = (time.perf_counter() - start) * 1000.0
            return PortCheck(target=target_ip, port=port, open=True, elapsed_ms=round(elapsed, 2), detail="open")
    except socket.timeout:
        elapsed = (time.perf_counter() - start) * 1000.0
        return PortCheck(target=target_ip, port=port, open=False, elapsed_ms=round(elapsed, 2), detail="filtered/timeout")
    except OSError as exc:
        elapsed = (time.perf_counter() - start) * 1000.0
        return PortCheck(target=target_ip, port=port, open=False, elapsed_ms=round(elapsed, 2), detail=f"closed ({exc.strerror or exc})")


def diagnose(
    local_ip: Optional[str],
    gateway: Optional[str],
    gw_ping: Optional[PingResult],
    ext_ping: Optional[PingResult],
    dns: Optional[DnsResult],
    ports: List[PortCheck],
) -> Diagnosis:
    """Compute a crisp OSI layer-by-layer root-cause diagnosis from probe results."""
    if not local_ip:
        return Diagnosis(
            verdict="FAULT",
            layer="Layer 1 / Layer 2 (Interface / Link)",
            summary="No active outbound IPv4 address detected on this host.",
            next_steps=[
                "Check cable / Wi-Fi association and NIC link status (ipconfig /all or ip a).",
                "Verify DHCP server availability or static IP configuration.",
            ],
        )

    if gateway and gw_ping and not gw_ping.reachable:
        return Diagnosis(
            verdict="FAULT",
            layer="Layer 2 / Layer 3 (Local LAN / Gateway)",
            summary=f"Default gateway {gateway} is unreachable from local IP {local_ip}.",
            next_steps=[
                f"Verify ARP entry for gateway (arp -a | findstr {gateway} or ip neigh).",
                "Check switch VLAN assignment, port-security err-disable state, or subnet mask mismatch.",
            ],
        )

    if ext_ping and not ext_ping.reachable:
        return Diagnosis(
            verdict="FAULT",
            layer="Layer 3 (Upstream Routing / WAN / NAT)",
            summary=f"Gateway {gateway or 'local LAN'} responds, but routed IP {ext_ping.target} is unreachable.",
            next_steps=[
                f"Trace where packets stop (tracert -d {ext_ping.target} or traceroute -n {ext_ping.target}).",
                "Verify router default route (show ip route), NAT/PAT translation, and outbound firewall rules.",
            ],
        )

    if dns and not dns.resolved:
        return Diagnosis(
            verdict="FAULT",
            layer="Layer 7 (DNS Resolution)",
            summary=f"IP routing works, but DNS failed to resolve '{dns.hostname}' ({dns.error}).",
            next_steps=[
                f"Test an alternate resolver directly (nslookup {dns.hostname} 1.1.1.1).",
                "Check configured DNS servers (ipconfig /all or /etc/resolv.conf) and UDP/TCP port 53 firewall rules.",
            ],
        )

    closed_ports = [p for p in ports if not p.open]
    if ports and closed_ports:
        closed_list = ", ".join(f"{p.port}/tcp ({p.detail})" for p in closed_ports)
        return Diagnosis(
            verdict="DEGRADED" if len(closed_ports) < len(ports) else "FAULT",
            layer="Layer 4 (Firewall / Service Port)",
            summary=f"Network & DNS succeeded, but target port(s) did not accept connections: {closed_list}.",
            next_steps=[
                "Confirm the service is listening on the destination host (ss -tulnp or Get-NetTCPConnection -State Listen).",
                "Inspect router ACLs and host firewall rules along the path for dropped TCP SYN packets.",
            ],
        )

    high_loss = any(
        p is not None and p.loss_pct is not None and p.loss_pct > 0 for p in (gw_ping, ext_ping)
    )
    high_latency = any(
        p is not None and p.avg_ms is not None and p.avg_ms > 120 for p in (gw_ping, ext_ping)
    )
    if high_loss or high_latency:
        return Diagnosis(
            verdict="DEGRADED",
            layer="Layer 2 / Layer 3 (Packet Loss or Latency)",
            summary="Connectivity succeeded, but elevated packet loss or latency was measured.",
            next_steps=[
                "Check interface error/CRC counters (show interfaces on Cisco; netstat -e on Windows).",
                "Run a path trace to locate the congested or dropping hop.",
            ],
        )

    return Diagnosis(
        verdict="HEALTHY",
        layer="Layers 1-7",
        summary="Local IP, gateway, routing, DNS, and requested TCP service port(s) all passed.",
        next_steps=["No network fault detected; if an app still fails, check application logs or TLS/auth layer."],
    )


def parse_ports(raw: Optional[str]) -> List[int]:
    if not raw:
        return []
    out = []
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        p = int(item)
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid port: {p}")
        out.append(p)
    return out


def format_terminal(rep: DiagReport) -> str:
    lines = [
        f"Network Quick Diagnostics (OSI Layer-by-Layer) :: {rep.timestamp_utc}",
        f"Host OS : {rep.os_name}  |  Local IP: {rep.local_ip or 'NONE'}  |  Gateway: {rep.default_gateway or 'NONE'}",
        "-" * 82,
    ]
    if rep.gateway_ping:
        st = "PASS" if rep.gateway_ping.reachable else "FAIL"
        lines.append(f"[{st}] L3 Gateway ({rep.gateway_ping.target:<15}) : {rep.gateway_ping.raw_summary}")
    if rep.external_ping:
        st = "PASS" if rep.external_ping.reachable else "FAIL"
        lines.append(f"[{st}] L3 Routed  ({rep.external_ping.target:<15}) : {rep.external_ping.raw_summary}")
    if rep.dns:
        st = "PASS" if rep.dns.resolved else "FAIL"
        detail = f"{', '.join(rep.dns.addresses)} ({rep.dns.elapsed_ms} ms)" if rep.dns.resolved else rep.dns.error
        lines.append(f"[{st}] L7 DNS     ({rep.dns.hostname:<15}) : {detail}")
    for p in rep.ports:
        st = "PASS" if p.open else "FAIL"
        lines.append(f"[{st}] L4 TCP     ({p.target}:{p.port}) : {p.detail} ({p.elapsed_ms} ms)")

    lines.append("-" * 82)
    lines.append(f"VERDICT : {rep.diagnosis.verdict}  |  Layer: {rep.diagnosis.layer}")
    lines.append(f"SUMMARY : {rep.diagnosis.summary}")
    if rep.diagnosis.next_steps:
        lines.append("NEXT STEPS:")
        for step in rep.diagnosis.next_steps:
            lines.append(f"  - {step}")
    return "\n".join(lines)


def format_markdown(rep: DiagReport) -> str:
    lines = [
        "# Network Troubleshooting Report",
        "",
        f"- **Timestamp (UTC):** {rep.timestamp_utc}",
        f"- **Host OS:** {rep.os_name} · **Local IP:** `{rep.local_ip or 'NONE'}` · **Default Gateway:** `{rep.default_gateway or 'NONE'}`",
        f"- **Verdict:** **{rep.diagnosis.verdict}** ({rep.diagnosis.layer})",
        f"- **Summary:** {rep.diagnosis.summary}",
        "",
        "## Probe Results",
        "",
        "| Layer | Check | Status | Result |",
        "| :--- | :--- | :---: | :--- |",
    ]
    if rep.gateway_ping:
        lines.append(
            f"| L3 LAN | Gateway `{rep.gateway_ping.target}` | {'PASS' if rep.gateway_ping.reachable else '**FAIL**'} | {rep.gateway_ping.raw_summary} |"
        )
    if rep.external_ping:
        lines.append(
            f"| L3 Routed | Target `{rep.external_ping.target}` | {'PASS' if rep.external_ping.reachable else '**FAIL**'} | {rep.external_ping.raw_summary} |"
        )
    if rep.dns:
        detail = f"`{', '.join(rep.dns.addresses)}` ({rep.dns.elapsed_ms} ms)" if rep.dns.resolved else rep.dns.error
        lines.append(f"| L7 DNS | `{rep.dns.hostname}` | {'PASS' if rep.dns.resolved else '**FAIL**'} | {detail} |")
    for p in rep.ports:
        lines.append(f"| L4 TCP | `{p.target}:{p.port}` | {'PASS' if p.open else '**FAIL**'} | {p.detail} ({p.elapsed_ms} ms) |")

    if rep.diagnosis.next_steps:
        lines.extend(["", "## Recommended Next Steps", ""])
        for step in rep.diagnosis.next_steps:
            lines.append(f"- {step}")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--host", default="github.com", help="Target hostname or IP to diagnose (default: github.com)")
    ap.add_argument("--probe-ip", default="1.1.1.1", help="Routed IPv4 probe to isolate routing vs DNS (default: 1.1.1.1)")
    ap.add_argument("--ports", default="443", help="Comma-separated TCP ports to verify on --host (default: 443; pass '' to skip)")
    ap.add_argument("--count", type=int, default=2, help="ICMP echo count per ping check (default: 2)")
    ap.add_argument("--skip-external", action="store_true", help="Skip routed external IP probe (useful on isolated offline labs)")
    ap.add_argument("--md", type=Path, help="Write ticket-ready Markdown diagnostic report")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report")
    args = ap.parse_args(argv)

    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    local_ip = detect_local_ip()
    gateway = detect_default_gateway()

    gw_ping = run_ping(gateway, count=args.count) if gateway else None
    ext_target = args.host if is_ip_literal(args.host) else args.probe_ip
    ext_ping = None if args.skip_external else run_ping(ext_target, count=args.count)

    dns_res: Optional[DnsResult] = None
    target_ip: Optional[str] = None
    if is_ip_literal(args.host):
        target_ip = args.host
    else:
        dns_res = run_dns_check(args.host)
        if dns_res.resolved:
            target_ip = dns_res.addresses[0]

    port_checks: List[PortCheck] = []
    if target_ip:
        for port in parse_ports(args.ports):
            port_checks.append(check_tcp_port(target_ip, port))

    verdict = diagnose(local_ip, gateway, gw_ping, ext_ping, dns_res, port_checks)
    report = DiagReport(
        timestamp_utc=ts,
        os_name=platform.system(),
        local_ip=local_ip,
        default_gateway=gateway,
        gateway_ping=gw_ping,
        external_ping=ext_ping,
        dns=dns_res,
        target_host=args.host,
        target_ip=target_ip,
        ports=port_checks,
        diagnosis=verdict,
    )

    print(format_terminal(report))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(report), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    return 0 if verdict.verdict == "HEALTHY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
