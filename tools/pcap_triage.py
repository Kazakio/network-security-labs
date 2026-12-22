#!/usr/bin/env python3
"""Defensive pre-analysis PCAP triage wrapper around tshark.

Runs a fast security check over a .pcap/.pcapng capture before deep Wireshark
inspection:
  - Flags cleartext protocols (Telnet, HTTP, FTP, SNMPv1/v2c, LDAP)
  - Detects weak TLS versions (SSLv3, TLS 1.0, TLS 1.1)
  - Flags ARP spoofing indicators (multiple MACs claiming one IP)
  - Screens DNS queries for unusually long / high-entropy labels (tunneling heuristic)
  - Summarizes top talkers and destination ports

Usage examples:
  python tools/pcap_triage.py capture.pcapng
  python tools/pcap_triage.py capture.pcap --md triage.md --json triage.json --fail-on high
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Counter, Dict, List, Optional, Set

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

CLEARTEXT_PORTS = {
    "21": ("FTP", "HIGH"),
    "23": ("Telnet", "CRITICAL"),
    "80": ("HTTP", "MEDIUM"),
    "161": ("SNMP", "HIGH"),
    "389": ("LDAP", "HIGH"),
}

WEAK_TLS_VERSIONS = {
    "0x0300": "SSLv3",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
}

TSHARK_FIELDS = [
    "ip.src",
    "ip.dst",
    "tcp.dstport",
    "udp.dstport",
    "dns.qry.name",
    "arp.src.proto_ipv4",
    "arp.src.hw_mac",
    "tls.handshake.version",
    "_ws.col.Protocol",
]


@dataclass
class PcapFinding:
    rule_id: str
    severity: str
    category: str
    detail: str


@dataclass
class PcapTriageReport:
    target: str
    packet_count: int
    top_talkers: List[List[object]] = field(default_factory=list)
    top_ports: List[List[object]] = field(default_factory=list)
    findings: List[PcapFinding] = field(default_factory=list)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def locate_tshark() -> Optional[str]:
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def extract_records_with_tshark(pcap_path: Path, tshark_bin: str) -> List[Dict[str, str]]:
    cmd = [tshark_bin, "-r", str(pcap_path), "-T", "fields", "-E", "separator=\t"]
    for field_name in TSHARK_FIELDS:
        cmd.extend(["-e", field_name])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"tshark exited with code {proc.returncode}")

    records: List[Dict[str, str]] = []
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        while len(cols) < len(TSHARK_FIELDS):
            cols.append("")
        records.append(dict(zip(TSHARK_FIELDS, cols)))
    return records


def analyze_records(records: List[Dict[str, str]], target_label: str) -> PcapTriageReport:
    talkers: Counter[str] = collections.Counter()
    ports: Counter[str] = collections.Counter()
    cleartext_hits: Dict[str, int] = collections.defaultdict(int)
    weak_tls_hits: Dict[str, int] = collections.defaultdict(int)
    arp_ip_to_macs: Dict[str, Set[str]] = collections.defaultdict(set)
    suspicious_dns: Set[str] = set()

    for rec in records:
        src = rec.get("ip.src", "").strip()
        dst_port = (rec.get("tcp.dstport", "") or rec.get("udp.dstport", "")).strip()
        proto = rec.get("_ws.col.Protocol", "").strip().upper()
        dns_q = rec.get("dns.qry.name", "").strip()
        arp_ip = rec.get("arp.src.proto_ipv4", "").strip()
        arp_mac = rec.get("arp.src.hw_mac", "").strip().lower()
        tls_ver = rec.get("tls.handshake.version", "").strip().lower()

        if src:
            talkers[src] += 1
        if dst_port:
            ports[dst_port] += 1
            if dst_port in CLEARTEXT_PORTS:
                cleartext_hits[dst_port] += 1
        elif proto in ("TELNET", "FTP", "HTTP"):
            cleartext_hits[proto] += 1

        if tls_ver in WEAK_TLS_VERSIONS:
            weak_tls_hits[WEAK_TLS_VERSIONS[tls_ver]] += 1

        if arp_ip and arp_mac:
            arp_ip_to_macs[arp_ip].add(arp_mac)

        if dns_q:
            leftmost = dns_q.split(".")[0]
            if len(leftmost) >= 28 and shannon_entropy(leftmost) >= 3.7:
                suspicious_dns.add(dns_q)

    findings: List[PcapFinding] = []

    for key, count in sorted(cleartext_hits.items()):
        if key in CLEARTEXT_PORTS:
            name, sev = CLEARTEXT_PORTS[key]
            detail = f"Cleartext {name} (port {key}) observed in {count} packet(s)."
        else:
            sev = "CRITICAL" if key == "TELNET" else "MEDIUM"
            detail = f"Cleartext {key} traffic observed in {count} packet(s)."
        findings.append(PcapFinding("PCAP-CLEAR-001", sev, "Cleartext Traffic", detail))

    for ver_name, count in sorted(weak_tls_hits.items()):
        findings.append(
            PcapFinding(
                "PCAP-TLS-001",
                "HIGH",
                "Weak Cryptography",
                f"Deprecated {ver_name} handshake observed in {count} packet(s).",
            )
        )

    for ip_addr, macs in sorted(arp_ip_to_macs.items()):
        if len(macs) > 1:
            findings.append(
                PcapFinding(
                    "PCAP-ARP-001",
                    "CRITICAL",
                    "Layer 2 Anomaly",
                    f"Potential ARP spoofing: IP {ip_addr} claimed by {len(macs)} MACs ({', '.join(sorted(macs))}).",
                )
            )

    if suspicious_dns:
        sample = ", ".join(sorted(suspicious_dns)[:5])
        findings.append(
            PcapFinding(
                "PCAP-DNS-001",
                "MEDIUM",
                "DNS Tunneling Heuristic",
                f"{len(suspicious_dns)} high-entropy long DNS label(s) detected (sample: {sample}).",
            )
        )

    return PcapTriageReport(
        target=target_label,
        packet_count=len(records),
        top_talkers=[[ip, cnt] for ip, cnt in talkers.most_common(5)],
        top_ports=[[port, cnt] for port, cnt in ports.most_common(5)],
        findings=findings,
    )


def format_terminal(rep: PcapTriageReport) -> str:
    lines = [
        f"PCAP Security Pre-Triage :: {rep.target}",
        f"Packets analyzed: {rep.packet_count}  |  Findings: {len(rep.findings)}",
        "-" * 80,
    ]
    if rep.findings:
        for f in rep.findings:
            lines.append(f"[{f.severity:<8}] {f.rule_id:<14} ({f.category}) {f.detail}")
    else:
        lines.append("PASS — No cleartext, weak TLS, ARP spoofing, or DNS tunneling indicators found.")
    if rep.top_talkers:
        lines.append("\nTop source IPs: " + ", ".join(f"{ip} ({c})" for ip, c in rep.top_talkers))
    if rep.top_ports:
        lines.append("Top dst ports : " + ", ".join(f"{p} ({c})" for p, c in rep.top_ports))
    return "\n".join(lines)


def format_markdown(rep: PcapTriageReport) -> str:
    out = [
        f"# PCAP Security Triage — `{rep.target}`",
        "",
        f"- **Packets analyzed:** {rep.packet_count} · **Findings:** {len(rep.findings)}",
        "",
    ]
    if rep.findings:
        out.extend(
            [
                "| Severity | Rule ID | Category | Detail |",
                "| :---: | :--- | :--- | :--- |",
            ]
        )
        for f in rep.findings:
            out.append(f"| `{f.severity}` | `{f.rule_id}` | {f.category} | {f.detail} |")
    else:
        out.append("No suspicious indicators detected.")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("pcap", type=Path, help="Path to .pcap or .pcapng capture file")
    ap.add_argument("--md", type=Path, help="Write Markdown summary")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON summary")
    ap.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit 1 if any finding meets or exceeds this severity",
    )
    args = ap.parse_args(argv)

    if not args.pcap.exists():
        print(f"ERROR: Capture file not found: {args.pcap}", file=sys.stderr)
        return 2

    tshark_bin = locate_tshark()
    if not tshark_bin:
        print("ERROR: tshark not found in PATH or Wireshark install directory.", file=sys.stderr)
        return 2

    records = extract_records_with_tshark(args.pcap, tshark_bin)
    rep = analyze_records(records, target_label=str(args.pcap))
    print(format_terminal(rep))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(rep), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(rep), indent=2), encoding="utf-8")

    if args.fail_on:
        min_rank = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK.get(f.severity, 0) >= min_rank for f in rep.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
