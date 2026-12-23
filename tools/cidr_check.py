#!/usr/bin/env python3
"""Pre-deploy CIDR, VLAN subnet overlap & gateway addressing validator.

Validates IP addressing plans before configuring routers, switches, or DHCP pools:
  - Flags invalid CIDR syntax or host bits set on a network address
  - Detects duplicate or overlapping subnets across VLANs / WAN links
  - Validates gateway IPs (must be inside the subnet and not network/broadcast)
  - Verifies usable host capacity against needed_hosts and mask/broadcast consistency
  - Checks containment within an optional --base supernet and computes free CIDR blocks
  - Flags accidental public IP space in private LAN plans (unless --allow-public)

Zero third-party dependencies (Python 3 standard library only).

Usage examples:
  python tools/cidr_check.py --csv labs/01-two-site-ospf/addressing-plan.csv --base 192.168.10.0/24
  python tools/cidr_check.py Sales=192.168.10.0/26@192.168.10.1 IT=192.168.10.64/27@192.168.10.65
  python tools/cidr_check.py --csv plan.csv --md cidr-audit.md --json cidr-audit.json
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple


@dataclass
class SubnetEntry:
    name: str
    cidr: str
    gateway: Optional[str] = None
    needed_hosts: Optional[int] = None
    expected_mask: Optional[str] = None
    expected_broadcast: Optional[str] = None


@dataclass
class CidrFinding:
    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    entry: str
    detail: str


@dataclass
class CidrReport:
    source: str
    base_network: Optional[str]
    entries_checked: int
    findings: List[CidrFinding] = field(default_factory=list)
    free_blocks: List[str] = field(default_factory=list)


def parse_cli_spec(spec: str) -> SubnetEntry:
    """Parse NAME=CIDR or NAME=CIDR@GATEWAY (or bare CIDR)."""
    if "=" in spec:
        name, rhs = spec.split("=", 1)
    else:
        name, rhs = spec, spec

    gateway: Optional[str] = None
    if "@" in rhs:
        cidr, gateway = rhs.split("@", 1)
        gateway = gateway.strip() or None
    else:
        cidr = rhs

    return SubnetEntry(name=name.strip(), cidr=cidr.strip(), gateway=gateway)


def load_csv_entries(csv_path: Path) -> List[SubnetEntry]:
    """Load addressing plan rows (compatible with tools/vlsm.py --csv output)."""
    entries: List[SubnetEntry] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for idx, raw_row in enumerate(reader, start=1):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items()}
            cidr = row.get("subnet") or row.get("cidr") or row.get("network") or ""
            if not cidr:
                continue
            name = row.get("name") or row.get("vlan") or f"row-{idx}"
            gateway = row.get("gateway") or row.get("gw") or None
            needed_raw = row.get("needed_hosts") or row.get("needed") or ""
            needed = int(needed_raw) if needed_raw.isdigit() else None
            expected_mask = row.get("mask") or row.get("netmask") or None
            expected_bcast = row.get("broadcast") or None
            entries.append(
                SubnetEntry(
                    name=name,
                    cidr=cidr,
                    gateway=gateway,
                    needed_hosts=needed,
                    expected_mask=expected_mask,
                    expected_broadcast=expected_bcast,
                )
            )
    return entries


def usable_host_count(net: ipaddress.IPv4Network) -> int:
    if net.prefixlen == 32:
        return 1
    if net.prefixlen == 31:
        return 2  # RFC 3021 point-to-point
    return max(0, net.num_addresses - 2)


def compute_free_blocks(
    base: ipaddress.IPv4Network, allocated: List[ipaddress.IPv4Network]
) -> List[str]:
    """Subtract all allocated subnets inside `base` and return remaining summarized CIDR blocks."""
    remaining: List[ipaddress.IPv4Network] = [base]
    for alloc in allocated:
        if not alloc.subnet_of(base):
            continue
        next_rem: List[ipaddress.IPv4Network] = []
        for block in remaining:
            if alloc == block:
                continue
            if alloc.subnet_of(block):
                next_rem.extend(block.address_exclude(alloc))
            elif block.subnet_of(alloc):
                continue
            else:
                next_rem.append(block)
        remaining = next_rem
    collapsed = list(ipaddress.collapse_addresses(remaining))
    return [str(n) for n in collapsed]


def validate_plan(
    entries: List[SubnetEntry],
    source_label: str,
    base_cidr: Optional[str] = None,
    allow_public: bool = False,
) -> CidrReport:
    findings: List[CidrFinding] = []
    parsed: List[Tuple[SubnetEntry, ipaddress.IPv4Network]] = []

    base_net: Optional[ipaddress.IPv4Network] = None
    if base_cidr:
        try:
            base_net = ipaddress.IPv4Network(base_cidr, strict=True)
        except ValueError as exc:
            findings.append(
                CidrFinding("CIDR-SYNTAX-001", "CRITICAL", "--base", f"Invalid base network '{base_cidr}': {exc}")
            )

    for entry in entries:
        try:
            net = ipaddress.IPv4Network(entry.cidr, strict=True)
        except ValueError as exc:
            findings.append(
                CidrFinding(
                    "CIDR-SYNTAX-001",
                    "CRITICAL",
                    entry.name,
                    f"Invalid CIDR '{entry.cidr}' (check prefix or clear host bits): {exc}",
                )
            )
            continue

        parsed.append((entry, net))

        # 1. Base supernet containment
        if base_net is not None and not net.subnet_of(base_net):
            findings.append(
                CidrFinding(
                    "CIDR-SUPERNET-001",
                    "HIGH",
                    entry.name,
                    f"Subnet {net} falls outside declared base supernet {base_net}.",
                )
            )

        # 2. Private RFC1918 scope hygiene
        if not allow_public and not (net.is_private or net.is_loopback or net.is_link_local):
            findings.append(
                CidrFinding(
                    "CIDR-SCOPE-001",
                    "MEDIUM",
                    entry.name,
                    f"Subnet {net} uses public IP space (pass --allow-public if intentional).",
                )
            )

        # 3. Mask & broadcast consistency (for CSV plans)
        if entry.expected_mask and str(net.netmask) != entry.expected_mask:
            findings.append(
                CidrFinding(
                    "CIDR-MASK-001",
                    "HIGH",
                    entry.name,
                    f"Declared mask '{entry.expected_mask}' does not match /{net.prefixlen} ({net.netmask}).",
                )
            )
        if entry.expected_broadcast and str(net.broadcast_address) != entry.expected_broadcast:
            findings.append(
                CidrFinding(
                    "CIDR-MASK-001",
                    "HIGH",
                    entry.name,
                    f"Declared broadcast '{entry.expected_broadcast}' does not match {net} ({net.broadcast_address}).",
                )
            )

        # 4. Host capacity check
        usable = usable_host_count(net)
        if entry.needed_hosts is not None and entry.needed_hosts > usable:
            findings.append(
                CidrFinding(
                    "CIDR-CAPACITY-001",
                    "HIGH",
                    entry.name,
                    f"Subnet {net} provides {usable} usable host(s), below required {entry.needed_hosts}.",
                )
            )

        # 5. Gateway IP check
        if entry.gateway:
            try:
                gw = ipaddress.IPv4Address(entry.gateway)
            except ValueError:
                findings.append(
                    CidrFinding(
                        "CIDR-GW-001",
                        "CRITICAL",
                        entry.name,
                        f"Gateway '{entry.gateway}' is not a valid IPv4 address.",
                    )
                )
            else:
                if gw not in net:
                    findings.append(
                        CidrFinding(
                            "CIDR-GW-001",
                            "CRITICAL",
                            entry.name,
                            f"Gateway {gw} is outside subnet {net}.",
                        )
                    )
                elif net.prefixlen <= 30 and gw in (net.network_address, net.broadcast_address):
                    findings.append(
                        CidrFinding(
                            "CIDR-GW-001",
                            "CRITICAL",
                            entry.name,
                            f"Gateway {gw} cannot use the network or broadcast address of {net}.",
                        )
                    )

    # 6. Pairwise subnet overlap & duplicate detection
    for i in range(len(parsed)):
        entry_a, net_a = parsed[i]
        for j in range(i + 1, len(parsed)):
            entry_b, net_b = parsed[j]
            if net_a.overlaps(net_b):
                kind = "Duplicate" if net_a == net_b else "Overlapping"
                findings.append(
                    CidrFinding(
                        "CIDR-OVERLAP-001",
                        "CRITICAL",
                        f"{entry_a.name} <-> {entry_b.name}",
                        f"{kind} subnets detected: {entry_a.name} ({net_a}) overlaps {entry_b.name} ({net_b}).",
                    )
                )

    free_blocks = compute_free_blocks(base_net, [n for _, n in parsed]) if base_net else []

    return CidrReport(
        source=source_label,
        base_network=str(base_net) if base_net else None,
        entries_checked=len(entries),
        findings=findings,
        free_blocks=free_blocks,
    )


def format_terminal(rep: CidrReport) -> str:
    lines = [
        f"CIDR & Subnet Plan Validator :: {rep.source}",
        f"Subnets checked: {rep.entries_checked}  |  Findings: {len(rep.findings)}"
        + (f"  |  Base: {rep.base_network}" if rep.base_network else ""),
        "-" * 86,
    ]
    if not rep.findings:
        lines.append("PASS — Zero subnet overlaps, gateway errors, or capacity conflicts detected.")
    else:
        for f in rep.findings:
            lines.append(f"[{f.severity:<8}] {f.rule_id:<17} ({f.entry}) {f.detail}")

    if rep.base_network:
        if rep.free_blocks:
            lines.append("\nUnused CIDR blocks inside " + rep.base_network + ": " + ", ".join(rep.free_blocks))
        else:
            lines.append("\nBase network " + rep.base_network + " is 100% allocated.")
    return "\n".join(lines)


def format_markdown(rep: CidrReport) -> str:
    src_md = rep.source.replace("\\", "/")
    out = [
        f"# CIDR & Subnet Validation Report — `{src_md}`",
        "",
        f"- **Subnets checked:** {rep.entries_checked} · **Findings:** {len(rep.findings)}",
    ]
    if rep.base_network:
        out.append(f"- **Base supernet:** `{rep.base_network}`")
    out.append("")

    if not rep.findings:
        out.append("All subnets passed overlap, gateway, mask, and capacity validation.")
    else:
        out.extend(["| Severity | Rule ID | Target | Detail |", "| :---: | :--- | :--- | :--- |"])
        for f in rep.findings:
            out.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.entry}` | {f.detail} |")

    if rep.base_network:
        out.append("")
        free_txt = ", ".join(f"`{b}`" for b in rep.free_blocks) if rep.free_blocks else "None (fully allocated)"
        out.append(f"**Free blocks in `{rep.base_network}`:** {free_txt}")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "subnets",
        nargs="*",
        help="Optional inline entries: NAME=CIDR or NAME=CIDR@GATEWAY (e.g. Sales=192.168.10.0/26@192.168.10.1)",
    )
    ap.add_argument("--csv", type=Path, help="CSV addressing plan to validate (compatible with vlsm.py --csv)")
    ap.add_argument("--base", help="Optional parent supernet (e.g. 192.168.10.0/24) to check bounds & free blocks")
    ap.add_argument("--allow-public", action="store_true", help="Allow public (non-RFC1918) IP ranges without warning")
    ap.add_argument("--md", type=Path, help="Write Markdown report")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report")
    args = ap.parse_args(argv)

    entries: List[SubnetEntry] = []
    source_parts: List[str] = []

    if args.csv:
        if not args.csv.exists():
            print(f"ERROR: CSV file not found: {args.csv}", file=sys.stderr)
            return 2
        entries.extend(load_csv_entries(args.csv))
        source_parts.append(str(args.csv))

    if args.subnets:
        entries.extend(parse_cli_spec(s) for s in args.subnets)
        source_parts.append("CLI specs")

    if not entries:
        ap.print_help()
        return 0

    rep = validate_plan(
        entries,
        source_label=" + ".join(source_parts),
        base_cidr=args.base,
        allow_public=args.allow_public,
    )
    print(format_terminal(rep))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(rep), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(rep), indent=2), encoding="utf-8")

    return 1 if rep.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
