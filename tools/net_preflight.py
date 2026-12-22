#!/usr/bin/env python3
"""Authorized network & crypto pre-flight verification script.

Designed to run BEFORE active lab scans, deployments, or service handoffs:
  1. Fail-closed target scope guard (only allows RFC1918 / loopback by default)
  2. Local security tooling readiness check (nmap, tshark, ssh, git)
  3. Safe SSH banner & protocol check (verifies SSH-2.0, flags SSH-1.x)
  4. Safe TLS protocol & certificate expiry check (flags < TLS 1.2 or expiring certs)
  5. Expected-open / expected-closed TCP port policy verification (e.g. SSH open, Telnet closed)

Usage examples:
  python tools/net_preflight.py --check-tools
  python tools/net_preflight.py --target 192.168.10.1 --expect-open 22 --expect-closed 23,80 --check-ssh
  python tools/net_preflight.py --target 127.0.0.1 --check-tls 443 --md preflight.md
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import shutil
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class CheckItem:
    check_id: str
    status: str  # PASS | FAIL | WARN
    severity: str
    detail: str


@dataclass
class PreflightReport:
    target: Optional[str]
    resolved_ip: Optional[str]
    scope_allowed: bool
    tools: Dict[str, Optional[str]] = field(default_factory=dict)
    checks: List[CheckItem] = field(default_factory=list)


def is_private_or_loopback(ip_str: str) -> bool:
    """Return True only for loopback, RFC1918 private, or link-local lab addresses."""
    addr = ipaddress.ip_address(ip_str)
    return bool(addr.is_loopback or addr.is_private or addr.is_link_local)


def validate_target_scope(target: str, allow_public: bool = False) -> Tuple[bool, str, str]:
    """Fail-closed scope guard preventing accidental probes against unauthorized public IPs."""
    if target.lower() == "localhost":
        return True, "127.0.0.1", "Loopback target permitted."

    try:
        ip_str = str(ipaddress.ip_address(target))
    except ValueError:
        try:
            ip_str = socket.gethostbyname(target)
        except socket.gaierror as exc:
            return False, "", f"DNS resolution failed for '{target}': {exc}"

    if is_private_or_loopback(ip_str):
        return True, ip_str, f"Authorized lab/private address ({ip_str})."
    if allow_public:
        return True, ip_str, f"Public target ({ip_str}) explicitly authorized via --allow-public."
    return (
        False,
        ip_str,
        f"BLOCKED: '{target}' resolves to public IP {ip_str}. Pass --allow-public only for targets you have written authorization to test.",
    )


def check_local_tools() -> Dict[str, Optional[str]]:
    tool_map: Dict[str, Optional[str]] = {}
    fallbacks = {
        "nmap": [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"],
        "tshark": [r"C:\Program Files\Wireshark\tshark.exe"],
    }
    for name in ("python", "git", "ssh", "nmap", "tshark"):
        path = shutil.which(name)
        if not path and name in fallbacks:
            path = next((p for p in fallbacks[name] if Path(p).exists()), None)
        tool_map[name] = path
    return tool_map


def check_tcp_port(ip_str: str, port: int, timeout: float = 1.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip_str, port)) == 0


def probe_ssh_banner(ip_str: str, port: int = 22, timeout: float = 2.0) -> CheckItem:
    try:
        with socket.create_connection((ip_str, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(256).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        return CheckItem("PRE-SSH-001", "FAIL", "HIGH", f"Could not read SSH banner on {ip_str}:{port} ({exc}).")

    if banner.startswith("SSH-2.0-"):
        return CheckItem("PRE-SSH-001", "PASS", "INFO", f"SSHv2 verified ({banner}).")
    if banner.startswith("SSH-1."):
        return CheckItem("PRE-SSH-001", "FAIL", "CRITICAL", f"Insecure legacy SSHv1 detected ({banner}).")
    return CheckItem("PRE-SSH-001", "WARN", "MEDIUM", f"Unexpected banner on SSH port {port}: '{banner}'.")


def probe_tls_endpoint(host: str, port: int = 443, timeout: float = 3.0) -> List[CheckItem]:
    items: List[CheckItem] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                version = tls_sock.version() or "UNKNOWN"
                cipher = tls_sock.cipher()
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return [CheckItem("PRE-TLS-001", "FAIL", "HIGH", f"TLS certificate verification failed: {exc}")]
    except OSError as exc:
        return [CheckItem("PRE-TLS-001", "FAIL", "HIGH", f"TLS connection failed on {host}:{port}: {exc}")]

    if version in ("TLSv1.2", "TLSv1.3"):
        cipher_name = cipher[0] if cipher else "unknown"
        items.append(CheckItem("PRE-TLS-001", "PASS", "INFO", f"Negotiated {version} ({cipher_name})."))
    else:
        items.append(CheckItem("PRE-TLS-001", "FAIL", "HIGH", f"Weak TLS protocol negotiated: {version}."))

    not_after = cert.get("notAfter") if cert else None
    if not_after:
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        if days_left < 0:
            items.append(CheckItem("PRE-TLS-002", "FAIL", "CRITICAL", f"TLS certificate expired {-days_left} day(s) ago."))
        elif days_left < 14:
            items.append(CheckItem("PRE-TLS-002", "WARN", "MEDIUM", f"TLS certificate expires soon ({days_left} day(s) left)."))
        else:
            items.append(CheckItem("PRE-TLS-002", "PASS", "INFO", f"TLS certificate valid ({days_left} day(s) remaining)."))
    return items


def parse_port_csv(raw: Optional[str]) -> List[int]:
    if not raw:
        return []
    ports = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        p = int(part)
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid TCP port: {p}")
        ports.append(p)
    return ports


def format_terminal(rep: PreflightReport) -> str:
    lines = ["Network & Crypto Pre-Flight Check", "-" * 72]
    if rep.tools:
        lines.append("Local tooling:")
        for name, path in rep.tools.items():
            state = f"OK ({path})" if path else "MISSING"
            lines.append(f"  - {name:<8}: {state}")
    if rep.target:
        lines.append(f"Target: {rep.target} (resolved: {rep.resolved_ip or 'N/A'}) | Scope allowed: {rep.scope_allowed}")
    for c in rep.checks:
        lines.append(f"[{c.status:<4}] {c.check_id:<12} ({c.severity:<8}) {c.detail}")
    return "\n".join(lines)


def format_markdown(rep: PreflightReport) -> str:
    out = ["# Network & Crypto Pre-Flight Report", ""]
    if rep.target:
        out.append(f"- **Target:** `{rep.target}` (`{rep.resolved_ip or 'unresolved'}`)")
        out.append(f"- **Scope Guard:** {'Allowed' if rep.scope_allowed else '**BLOCKED**'}")
        out.append("")
    if rep.checks:
        out.extend(["| Status | Check ID | Severity | Detail |", "| :---: | :--- | :---: | :--- |"])
        for c in rep.checks:
            out.append(f"| {c.status} | `{c.check_id}` | `{c.severity}` | {c.detail} |")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--check-tools", action="store_true", help="Verify local security tooling readiness")
    ap.add_argument("--target", help="Authorized IP or hostname to verify")
    ap.add_argument(
        "--allow-public",
        action="store_true",
        help="Explicitly permit probing a public IP (only with written authorization)",
    )
    ap.add_argument("--expect-open", help="Comma-separated TCP ports that MUST be open (e.g. 22,443)")
    ap.add_argument("--expect-closed", help="Comma-separated TCP ports that MUST be closed (e.g. 23,80)")
    ap.add_argument("--check-ssh", action="store_true", help="Verify SSHv2 banner on TCP port 22")
    ap.add_argument("--ssh-port", type=int, default=22, help="SSH port (default: 22)")
    ap.add_argument("--check-tls", type=int, help="Verify TLS protocol & cert expiry on given port (e.g. 443)")
    ap.add_argument("--md", type=Path, help="Write Markdown report")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report")
    args = ap.parse_args(argv)

    if not args.check_tools and not args.target:
        ap.print_help()
        return 0

    report = PreflightReport(target=args.target, resolved_ip=None, scope_allowed=True)

    if args.check_tools:
        report.tools = check_local_tools()

    if args.target:
        allowed, ip_str, reason = validate_target_scope(args.target, allow_public=args.allow_public)
        report.resolved_ip = ip_str or None
        report.scope_allowed = allowed
        report.checks.append(
            CheckItem("PRE-SCOPE-01", "PASS" if allowed else "FAIL", "INFO" if allowed else "CRITICAL", reason)
        )
        if not allowed:
            print(format_terminal(report))
            return 1

        for port in parse_port_csv(args.expect_open):
            is_open = check_tcp_port(ip_str, port)
            report.checks.append(
                CheckItem(
                    f"PRE-PORT-{port}",
                    "PASS" if is_open else "FAIL",
                    "INFO" if is_open else "HIGH",
                    f"Port {port}/tcp is {'OPEN (expected)' if is_open else 'CLOSED (expected OPEN)'}.",
                )
            )

        for port in parse_port_csv(args.expect_closed):
            is_open = check_tcp_port(ip_str, port)
            report.checks.append(
                CheckItem(
                    f"PRE-PORT-{port}",
                    "PASS" if not is_open else "FAIL",
                    "INFO" if not is_open else "CRITICAL",
                    f"Port {port}/tcp is {'CLOSED/FILTERED (expected)' if not is_open else 'OPEN (expected CLOSED)'}.",
                )
            )

        if args.check_ssh:
            report.checks.append(probe_ssh_banner(ip_str, port=args.ssh_port))

        if args.check_tls:
            report.checks.extend(probe_tls_endpoint(args.target, port=args.check_tls))

    print(format_terminal(report))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(report), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    return 1 if any(c.status == "FAIL" for c in report.checks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
