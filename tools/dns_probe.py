#!/usr/bin/env python3
"""Zero-dependency multi-resolver DNS consistency & hijack checker (RFC 1035).

Queries your system resolver alongside public/custom DNS resolvers (default:
1.1.1.1, 8.8.8.8, 9.9.9.9) over raw UDP wire-format DNS to catch:
  - Local DNS hijacking / stale hosts overrides (private/loopback answer vs. public)
  - NXDOMAIN splits (propagation lag, RPZ/DNS sinkhole, or resolver blocking)
  - Disjoint answer sets or stale DNS caches across resolvers
  - UDP/53 timeouts or blocked resolvers + latency comparison

Zero third-party dependencies (Python 3 standard library only; works on Windows & Linux/macOS).

Usage examples:
  python tools/dns_probe.py github.com
  python tools/dns_probe.py github.com --type AAAA --resolvers 1.1.1.1,8.8.8.8,9.9.9.9
  python tools/dns_probe.py example.com --type TXT --md dns-report.md
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import secrets
import socket
import struct
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

RECORD_TYPES: Dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}

RCODE_NAMES: Dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]


@dataclass
class ResolverResult:
    resolver: str
    rcode: str
    records: List[str] = field(default_factory=list)
    ttl_min: Optional[int] = None
    elapsed_ms: float = 0.0
    error: str = ""


@dataclass
class DnsFinding:
    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    detail: str


@dataclass
class DnsProbeReport:
    domain: str
    record_type: str
    results: List[ResolverResult]
    findings: List[DnsFinding] = field(default_factory=list)


def encode_dns_name(domain: str) -> bytes:
    """Encode a domain name into RFC 1035 length-prefixed labels."""
    clean = domain.strip().rstrip(".")
    if not clean:
        return b"\x00"
    parts = []
    for label in clean.split("."):
        raw = label.encode("ascii")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"Invalid DNS label length: '{label}'")
        parts.append(bytes([len(raw)]) + raw)
    return b"".join(parts) + b"\x00"


def build_dns_query(domain: str, qtype: int, txid: Optional[int] = None) -> Tuple[int, bytes]:
    """Build a standard recursive RFC 1035 UDP DNS query packet."""
    tid = secrets.randbits(16) if txid is None else (txid & 0xFFFF)
    # Standard query with Recursion Desired (RD=0x0100), QDCOUNT=1
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = encode_dns_name(domain) + struct.pack("!HH", qtype, 1)  # QCLASS=IN (1)
    return tid, header + question


def decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode an RFC 1035 domain name with compression-pointer cycle protection."""
    labels: List[str] = []
    jumped = False
    end_offset = offset
    seen_offsets: Set[int] = set()

    while True:
        if offset >= len(packet):
            raise ValueError("Truncated DNS name")
        if offset in seen_offsets:
            raise ValueError("DNS compression pointer loop detected")
        seen_offsets.add(offset)

        length = packet[offset]
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        if offset + length > len(packet):
            raise ValueError("Truncated DNS label")
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels), end_offset


def parse_dns_response(packet: bytes, expected_txid: int, requested_qtype: int) -> Tuple[str, List[str], Optional[int]]:
    """Parse an RFC 1035 UDP DNS response and return (rcode, records, min_ttl)."""
    if len(packet) < 12:
        raise ValueError("DNS response shorter than 12-byte header")

    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise ValueError(f"Transaction ID mismatch (got {txid}, expected {expected_txid})")

    rcode_num = flags & 0x000F
    rcode = RCODE_NAMES.get(rcode_num, f"RCODE_{rcode_num}")

    offset = 12
    for _ in range(qdcount):
        _, offset = decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("Truncated DNS question section")
        offset += 4

    records: List[str] = []
    ttls: List[int] = []

    for _ in range(ancount):
        _, offset = decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("Truncated DNS answer RR header")
        rtype, _, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise ValueError("Truncated DNS answer RDATA")
        rdata = packet[offset : offset + rdlength]
        rdata_start = offset
        offset += rdlength

        if rtype != requested_qtype and not (requested_qtype in (1, 28) and rtype == 5):
            continue

        ttls.append(ttl)
        if rtype == 1 and rdlength == 4:
            records.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlength == 16:
            records.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype in (2, 5):
            name, _ = decode_dns_name(packet, rdata_start)
            prefix = "CNAME:" if (rtype == 5 and requested_qtype != 5) else ""
            records.append(f"{prefix}{name}")
        elif rtype == 15 and rdlength >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = decode_dns_name(packet, rdata_start + 2)
            records.append(f"{pref} {exchange}")
        elif rtype == 16:
            idx = 0
            chunks = []
            while idx < len(rdata):
                seg_len = rdata[idx]
                idx += 1
                chunks.append(rdata[idx : idx + seg_len].decode("utf-8", errors="replace"))
                idx += seg_len
            records.append("".join(chunks))

    return rcode, sorted(set(records)), (min(ttls) if ttls else None)


def query_udp_resolver(resolver_ip: str, domain: str, record_type: str, timeout: float = 2.5) -> ResolverResult:
    qtype = RECORD_TYPES[record_type]
    txid, payload = build_dns_query(domain, qtype)
    start = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(payload, (resolver_ip, 53))
            data, _ = sock.recvfrom(4096)
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        rcode, records, ttl_min = parse_dns_response(data, txid, qtype)
        return ResolverResult(
            resolver=resolver_ip,
            rcode=rcode,
            records=records,
            ttl_min=ttl_min,
            elapsed_ms=elapsed,
        )
    except socket.timeout:
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return ResolverResult(resolver=resolver_ip, rcode="TIMEOUT", elapsed_ms=elapsed, error="UDP/53 timed out")
    except (OSError, ValueError) as exc:
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return ResolverResult(resolver=resolver_ip, rcode="ERROR", elapsed_ms=elapsed, error=str(exc))


def query_system_resolver(domain: str, record_type: str) -> Optional[ResolverResult]:
    """Query the OS resolver for A or AAAA records to spot local hosts/DNS hijacking."""
    if record_type not in ("A", "AAAA"):
        return None
    family = socket.AF_INET if record_type == "A" else socket.AF_INET6
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(domain, None, family=family)
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        addrs = sorted({info[4][0] for info in infos})
        return ResolverResult(resolver="system-os", rcode="NOERROR", records=addrs, elapsed_ms=elapsed)
    except socket.gaierror as exc:
        elapsed = round((time.perf_counter() - start) * 1000.0, 2)
        return ResolverResult(resolver="system-os", rcode="NXDOMAIN", elapsed_ms=elapsed, error=str(exc))


def _is_private_ip(val: str) -> bool:
    try:
        addr = ipaddress.ip_address(val)
        return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified)
    except ValueError:
        return False


def analyze_probe(domain: str, record_type: str, results: List[ResolverResult]) -> DnsProbeReport:
    findings: List[DnsFinding] = []

    # 1. Timeouts / unreachable resolvers
    for res in results:
        if res.rcode in ("TIMEOUT", "ERROR", "SERVFAIL", "REFUSED"):
            findings.append(
                DnsFinding(
                    "DNS-TIMEOUT-001",
                    "HIGH",
                    f"Resolver {res.resolver} returned {res.rcode} ({res.error or 'query failed'}).",
                )
            )

    # 2. NXDOMAIN split across resolvers
    nx_resolvers = [r.resolver for r in results if r.rcode == "NXDOMAIN"]
    ok_resolvers = [r for r in results if r.rcode == "NOERROR" and r.records]
    if nx_resolvers and ok_resolvers:
        findings.append(
            DnsFinding(
                "DNS-NXDOMAIN-SPLIT",
                "HIGH",
                f"NXDOMAIN split: {', '.join(nx_resolvers)} returned NXDOMAIN while {', '.join(r.resolver for r in ok_resolvers)} resolved records (check DNS blocking, sinkhole, or propagation).",
            )
        )

    # 3. Local hijack / private override check (system resolver returns private/loopback while public resolvers return public IPs)
    if record_type in ("A", "AAAA"):
        sys_res = next((r for r in results if r.resolver == "system-os" and r.records), None)
        pub_res = [r for r in results if r.resolver != "system-os" and r.rcode == "NOERROR" and r.records]
        if sys_res and pub_res:
            sys_ips = [ip for ip in sys_res.records if not ip.startswith("CNAME:")]
            pub_ips = [ip for r in pub_res for ip in r.records if not ip.startswith("CNAME:")]
            if sys_ips and pub_ips and all(_is_private_ip(ip) for ip in sys_ips) and all(
                not _is_private_ip(ip) for ip in pub_ips
            ):
                findings.append(
                    DnsFinding(
                        "DNS-HIJACK-001",
                        "CRITICAL",
                        f"System resolver returned private/loopback IP(s) ({', '.join(sys_ips)}) while public resolvers returned public IP(s) — check Windows hosts file, captive portal, or DNS hijack.",
                    )
                )

    # 4. Disjoint answer sets across NOERROR resolvers (ignoring minor CDN subset overlaps)
    if len(ok_resolvers) >= 2:
        ip_sets = [
            {rec for rec in r.records if not rec.startswith("CNAME:")}
            for r in ok_resolvers
        ]
        non_empty = [s for s in ip_sets if s]
        if len(non_empty) >= 2:
            # Check if any resolver shares ZERO answers with the first resolver AND has different /24 prefix (beyond CDN LB)
            base_set = non_empty[0]
            base_prefixes = {".".join(ip.split(".")[:2]) for ip in base_set if "." in ip}
            disjoint = []
            for res, rset in zip(ok_resolvers[1:], non_empty[1:]):
                if base_set.isdisjoint(rset):
                    r_prefixes = {".".join(ip.split(".")[:2]) for ip in rset if "." in ip}
                    if record_type != "A" or base_prefixes.isdisjoint(r_prefixes):
                        disjoint.append(res.resolver)
            if disjoint:
                findings.append(
                    DnsFinding(
                        "DNS-MISMATCH-001",
                        "MEDIUM",
                        f"Disjoint DNS answers across resolvers ({', '.join(disjoint)} vs {ok_resolvers[0].resolver}) — could be GeoDNS/CDN, split-horizon, or stale cache.",
                    )
                )

    # 5. High latency notice
    for res in results:
        if res.rcode == "NOERROR" and res.elapsed_ms > 250.0:
            findings.append(
                DnsFinding(
                    "DNS-LATENCY-001",
                    "LOW",
                    f"Slow DNS response from {res.resolver}: {res.elapsed_ms} ms (> 250 ms).",
                )
            )

    return DnsProbeReport(domain=domain, record_type=record_type, results=results, findings=findings)


def format_terminal(rep: DnsProbeReport) -> str:
    lines = [
        f"Multi-Resolver DNS Consistency Probe :: {rep.domain} ({rep.record_type})",
        "-" * 90,
        f"{'RESOLVER':<16} {'RCODE':<10} {'RTT(ms)':<9} {'TTL':<7} ANSWERS",
        "-" * 90,
    ]
    for r in rep.results:
        ttl_txt = str(r.ttl_min) if r.ttl_min is not None else "-"
        ans_txt = ", ".join(r.records) if r.records else (r.error or "-")
        lines.append(f"{r.resolver:<16} {r.rcode:<10} {r.elapsed_ms:<9.1f} {ttl_txt:<7} {ans_txt}")
    lines.append("-" * 90)
    if not rep.findings:
        lines.append("PASS — All queried resolvers returned consistent, healthy answers.")
    else:
        for f in rep.findings:
            lines.append(f"[{f.severity:<8}] {f.rule_id:<18} {f.detail}")
    return "\n".join(lines)


def format_markdown(rep: DnsProbeReport) -> str:
    out = [
        f"# DNS Consistency & Hijack Probe — `{rep.domain}` (`{rep.record_type}`)",
        "",
        "| Resolver | RCODE | RTT (ms) | Min TTL | Answers |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ]
    for r in rep.results:
        ttl_txt = str(r.ttl_min) if r.ttl_min is not None else "-"
        ans_txt = ", ".join(f"`{a}`" for a in r.records) if r.records else (r.error or "-")
        out.append(f"| `{r.resolver}` | `{r.rcode}` | {r.elapsed_ms:.1f} | {ttl_txt} | {ans_txt} |")

    out.append("")
    if not rep.findings:
        out.append("**Verdict:** PASS — All queried resolvers agree.")
    else:
        out.extend(["## Findings", "", "| Severity | Rule ID | Detail |", "| :---: | :--- | :--- |"])
        for f in rep.findings:
            out.append(f"| `{f.severity}` | `{f.rule_id}` | {f.detail} |")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("domain", help="Domain name to probe (e.g. github.com)")
    ap.add_argument(
        "--type",
        dest="rtype",
        choices=sorted(RECORD_TYPES.keys()),
        default="A",
        help="DNS record type (default: A)",
    )
    ap.add_argument(
        "--resolvers",
        default=",".join(DEFAULT_RESOLVERS),
        help="Comma-separated IPv4 DNS resolvers (default: 1.1.1.1,8.8.8.8,9.9.9.9)",
    )
    ap.add_argument("--no-system", action="store_true", help="Skip OS system resolver comparison")
    ap.add_argument("--timeout", type=float, default=2.5, help="UDP timeout per resolver in seconds (default: 2.5)")
    ap.add_argument("--md", type=Path, help="Write Markdown report")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report")
    args = ap.parse_args(argv)

    results: List[ResolverResult] = []
    if not args.no_system:
        sys_res = query_system_resolver(args.domain, args.rtype)
        if sys_res is not None:
            results.append(sys_res)

    for raw_ip in args.resolvers.split(","):
        ip = raw_ip.strip()
        if not ip:
            continue
        results.append(query_udp_resolver(ip, args.domain, args.rtype, timeout=args.timeout))

    report = analyze_probe(args.domain, args.rtype, results)
    print(format_terminal(report))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(report), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    has_fail = any(f.severity in ("CRITICAL", "HIGH") for f in report.findings)
    return 1 if has_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
