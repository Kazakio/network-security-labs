#!/usr/bin/env python3
"""Pre-deploy Cisco IOS Standard & Extended ACL security linter.

Catches common ACL mistakes before pasting them onto routers or switches:
  - Overly broad 'permit ip any any' / 'permit any'
  - Unrestricted VTY management ACLs
  - Shadowed / unreachable rules placed after a catch-all or duplicate rule
  - Subnet masks accidentally typed instead of wildcard masks (e.g., 255.255.255.0)
  - Missing explicit 'deny any log' visibility
  - Unreferenced ACL definitions or missing ACL targets on interfaces / VTY lines

Usage examples:
  python tools/acl_lint.py labs/01-two-site-ospf/security/hardening-R1.txt
  python tools/acl_lint.py R1.txt --overlay hardening-R1.txt --fail-on high --md acl-report.md
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


@dataclass
class AclRule:
    line_no: int
    raw: str
    action: str  # permit | deny
    protocol: str
    src: str
    dst: str
    has_log: bool


@dataclass
class AclFinding:
    rule_id: str
    severity: str
    acl_name: str
    line_no: int
    message: str
    entry: str


@dataclass
class AclLintResult:
    target: str
    acls_found: int
    bindings_found: int
    findings: List[AclFinding] = field(default_factory=list)


def _is_inverted_subnet_mask(wildcard: str) -> bool:
    """Flag masks like 255.255.255.0 that look like subnet masks used as wildcards."""
    try:
        addr = int(ipaddress.IPv4Address(wildcard))
    except ValueError:
        return False
    # Exclude valid all-wildcard 255.255.255.255 (which means 'any') and 0.0.0.0 (host)
    if addr in (0, 0xFFFFFFFF):
        return False
    # A contiguous subnet mask has leading 1-bits followed by trailing 0-bits
    inverted = (~addr) & 0xFFFFFFFF
    is_contiguous_subnet_mask = (inverted & (inverted + 1)) == 0
    return is_contiguous_subnet_mask


def _parse_standard_ace(tokens: List[str], line_no: int, raw: str) -> Optional[AclRule]:
    action = tokens[0].lower()
    if action not in ("permit", "deny"):
        return None
    has_log = "log" in [t.lower() for t in tokens[1:]]
    rest = [t for t in tokens[1:] if t.lower() not in ("log", "log-input")]
    if not rest:
        return None
    if rest[0].lower() == "any":
        src = "any"
    elif rest[0].lower() == "host" and len(rest) >= 2:
        src = f"host {rest[1]}"
    elif len(rest) >= 2:
        src = f"{rest[0]} {rest[1]}"
    else:
        src = rest[0]
    return AclRule(line_no=line_no, raw=raw, action=action, protocol="ip", src=src, dst="any", has_log=has_log)


def _consume_endpoint(tokens: List[str], idx: int) -> Tuple[str, int]:
    if idx >= len(tokens):
        return ("", idx)
    tok = tokens[idx].lower()
    if tok == "any":
        return ("any", idx + 1)
    if tok == "host" and idx + 1 < len(tokens):
        return (f"host {tokens[idx + 1]}", idx + 2)
    if idx + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx]) and re.match(
        r"^\d+\.\d+\.\d+\.\d+$", tokens[idx + 1]
    ):
        return (f"{tokens[idx]} {tokens[idx + 1]}", idx + 2)
    return (tokens[idx], idx + 1)


def _parse_extended_ace(tokens: List[str], line_no: int, raw: str) -> Optional[AclRule]:
    action = tokens[0].lower()
    if action not in ("permit", "deny") or len(tokens) < 4:
        return None
    has_log = any(t.lower() in ("log", "log-input") for t in tokens[1:])
    protocol = tokens[1].lower()
    src, idx = _consume_endpoint(tokens, 2)
    # Skip optional source port matcher before dst
    if idx < len(tokens) and tokens[idx].lower() in ("eq", "neq", "gt", "lt"):
        idx += 2
    elif idx < len(tokens) and tokens[idx].lower() == "range":
        idx += 3
    dst, _ = _consume_endpoint(tokens, idx)
    return AclRule(
        line_no=line_no,
        raw=raw,
        action=action,
        protocol=protocol,
        src=src,
        dst=dst or "any",
        has_log=has_log,
    )


def _is_any_endpoint(ep: str) -> bool:
    return ep.lower() == "any" or ep.endswith(" 255.255.255.255")


def parse_acls_from_text(text: str) -> Tuple[Dict[str, Tuple[str, List[AclRule]]], Dict[str, Set[str]]]:
    """Extract ACL definitions and where each ACL is bound (vty vs interface)."""
    acls: Dict[str, Tuple[str, List[AclRule]]] = {}
    bindings: Dict[str, Set[str]] = {}

    current_acl: Optional[str] = None
    current_acl_type: Optional[str] = None
    current_block: str = ""

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("!"):
            continue
        low = stripped.lower()

        if low in ("exit", "end"):
            current_acl = None
            current_acl_type = None
            current_block = ""
            continue

        # Named ACL header
        named = re.match(r"^ip\s+access-list\s+(standard|extended)\s+(\S+)", stripped, re.IGNORECASE)
        if named:
            current_acl_type = named.group(1).lower()
            current_acl = named.group(2)
            acls.setdefault(current_acl, (current_acl_type, []))
            current_block = stripped
            continue

        # Interface / line context tracking
        if low.startswith(("line ", "interface ")):
            current_acl = None
            current_acl_type = None
            current_block = stripped
            continue

        # Track bindings
        vty_bind = re.match(r"^access-class\s+(\S+)\s+(in|out)\b", stripped, re.IGNORECASE)
        if vty_bind:
            bindings.setdefault(vty_bind.group(1), set()).add(f"vty:{current_block}")
            continue

        if_bind = re.match(r"^ip\s+access-group\s+(\S+)\s+(in|out)\b", stripped, re.IGNORECASE)
        if if_bind:
            bindings.setdefault(if_bind.group(1), set()).add(f"interface:{current_block}")
            continue

        # Numbered ACL entry
        num_m = re.match(r"^access-list\s+(\d+)\s+(permit|deny)\s+(.+)$", stripped, re.IGNORECASE)
        if num_m:
            acl_num = num_m.group(1)
            n = int(acl_num)
            kind = "standard" if (1 <= n <= 99 or 1300 <= n <= 1999) else "extended"
            acls.setdefault(acl_num, (kind, []))
            toks = [num_m.group(2)] + num_m.group(3).split()
            rule = (
                _parse_standard_ace(toks, line_no, stripped)
                if kind == "standard"
                else _parse_extended_ace(toks, line_no, stripped)
            )
            if rule:
                acls[acl_num][1].append(rule)
            continue

        # Named ACL entry
        if current_acl and current_acl_type:
            toks = stripped.split()
            # Optional sequence number
            if toks and toks[0].isdigit():
                toks = toks[1:]
            if not toks or toks[0].lower() not in ("permit", "deny"):
                if not raw_line.startswith((" ", "\t")):
                    current_acl = None
                    current_acl_type = None
                continue
            rule = (
                _parse_standard_ace(toks, line_no, stripped)
                if current_acl_type == "standard"
                else _parse_extended_ace(toks, line_no, stripped)
            )
            if rule:
                acls[current_acl][1].append(rule)

    return acls, bindings


def lint_acls(text: str, target_label: str) -> AclLintResult:
    acls, bindings = parse_acls_from_text(text)
    findings: List[AclFinding] = []

    # Check bindings referencing undefined ACLs
    for acl_name, targets in bindings.items():
        if acl_name not in acls:
            findings.append(
                AclFinding(
                    rule_id="ACL-MISSING-DEF-001",
                    severity="HIGH",
                    acl_name=acl_name,
                    line_no=0,
                    message=f"ACL '{acl_name}' is applied ({', '.join(sorted(targets))}) but not defined in this config.",
                    entry=acl_name,
                )
            )

    for acl_name, (kind, rules) in acls.items():
        acl_targets = bindings.get(acl_name, set())
        is_vty = any(t.startswith("vty:") for t in acl_targets)

        if not acl_targets:
            findings.append(
                AclFinding(
                    rule_id="ACL-UNUSED-001",
                    severity="LOW",
                    acl_name=acl_name,
                    line_no=rules[0].line_no if rules else 0,
                    message=f"ACL '{acl_name}' is defined but not bound to any interface or VTY line.",
                    entry=acl_name,
                )
            )

        seen_catch_all: Optional[AclRule] = None
        seen_exact: Set[Tuple[str, str, str, str]] = set()

        for rule in rules:
            # 1. Shadowed by earlier catch-all
            if seen_catch_all is not None:
                findings.append(
                    AclFinding(
                        rule_id="ACL-SHADOW-001",
                        severity="HIGH",
                        acl_name=acl_name,
                        line_no=rule.line_no,
                        message=f"Unreachable rule shadowed by earlier catch-all at line {seen_catch_all.line_no} ('{seen_catch_all.raw}').",
                        entry=rule.raw,
                    )
                )

            # 2. Exact duplicate ACE
            sig = (rule.action, rule.protocol, rule.src.lower(), rule.dst.lower())
            if sig in seen_exact:
                findings.append(
                    AclFinding(
                        rule_id="ACL-SHADOW-001",
                        severity="HIGH",
                        acl_name=acl_name,
                        line_no=rule.line_no,
                        message="Duplicate ACL entry (shadowed by an identical earlier rule).",
                        entry=rule.raw,
                    )
                )
            seen_exact.add(sig)

            # 3. Inverted subnet mask typed as wildcard
            for ep in (rule.src, rule.dst):
                parts = ep.split()
                if len(parts) == 2 and parts[0].lower() != "host" and _is_inverted_subnet_mask(parts[1]):
                    findings.append(
                        AclFinding(
                            rule_id="ACL-WILDCARD-001",
                            severity="HIGH",
                            acl_name=acl_name,
                            line_no=rule.line_no,
                            message=f"'{parts[1]}' looks like a subnet mask instead of an inverted Cisco wildcard mask.",
                            entry=rule.raw,
                        )
                    )

            # 4. Overly broad permit any / permit ip any any
            is_full_any = _is_any_endpoint(rule.src) and _is_any_endpoint(rule.dst) and rule.protocol == "ip"
            if rule.action == "permit" and is_full_any:
                sev = "CRITICAL"
                rule_id = "ACL-VTY-001" if is_vty else "ACL-BROAD-001"
                msg = (
                    "VTY management ACL permits 'any' — remote management is open to all networks."
                    if is_vty
                    else "Overly permissive 'permit any' / 'permit ip any any' bypasses least-privilege filtering."
                )
                findings.append(
                    AclFinding(
                        rule_id=rule_id,
                        severity=sev,
                        acl_name=acl_name,
                        line_no=rule.line_no,
                        message=msg,
                        entry=rule.raw,
                    )
                )

            if is_full_any and seen_catch_all is None:
                seen_catch_all = rule

        # 5. Explicit deny any with log at end of ACL
        if rules:
            last = rules[-1]
            is_explicit_deny_any = (
                last.action == "deny"
                and last.protocol == "ip"
                and _is_any_endpoint(last.src)
                and _is_any_endpoint(last.dst)
            )
            if not is_explicit_deny_any:
                findings.append(
                    AclFinding(
                        rule_id="ACL-DENY-LOG-001",
                        severity="MEDIUM",
                        acl_name=acl_name,
                        line_no=last.line_no,
                        message=f"ACL '{acl_name}' relies on implicit deny without an explicit 'deny any log' for audit visibility.",
                        entry=last.raw,
                    )
                )
            elif not last.has_log:
                findings.append(
                    AclFinding(
                        rule_id="ACL-DENY-LOG-001",
                        severity="LOW",
                        acl_name=acl_name,
                        line_no=last.line_no,
                        message=f"Explicit catch-all deny in '{acl_name}' has no 'log' keyword (dropped hits won't be logged).",
                        entry=last.raw,
                    )
                )

    return AclLintResult(
        target=target_label,
        acls_found=len(acls),
        bindings_found=sum(len(v) for v in bindings.values()),
        findings=findings,
    )


def format_terminal(res: AclLintResult) -> str:
    lines = [
        f"Cisco ACL Security Lint :: {res.target}",
        f"ACLs parsed: {res.acls_found}  |  Bindings: {res.bindings_found}  |  Findings: {len(res.findings)}",
        "-" * 88,
    ]
    if not res.findings:
        lines.append("PASS — No ACL security issues detected.")
        return "\n".join(lines)
    for f in res.findings:
        loc = f"line {f.line_no}" if f.line_no else "global"
        lines.append(f"[{f.severity:<8}] {f.rule_id:<19} ({f.acl_name} @ {loc}) {f.message}")
    return "\n".join(lines)


def format_markdown(res: AclLintResult) -> str:
    out = [
        f"# Cisco ACL Security Lint — `{res.target}`",
        "",
        f"- **ACLs parsed:** {res.acls_found} · **Bindings:** {res.bindings_found} · **Findings:** {len(res.findings)}",
        "",
    ]
    if not res.findings:
        out.append("All inspected ACLs passed without findings.")
        return "\n".join(out) + "\n"
    out.extend(
        [
            "| Severity | Rule ID | ACL | Line | Finding |",
            "| :---: | :--- | :--- | :---: | :--- |",
        ]
    )
    for f in res.findings:
        out.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.acl_name}` | {f.line_no} | {f.message} |")
    return "\n".join(out) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("config", type=Path, help="Cisco config file containing ACLs")
    ap.add_argument("--overlay", type=Path, action="append", default=[], help="Additional config overlay(s)")
    ap.add_argument("--md", type=Path, help="Write Markdown report")
    ap.add_argument("--json", dest="json_out", type=Path, help="Write JSON report")
    ap.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        help="Exit 1 if any finding meets or exceeds this severity",
    )
    args = ap.parse_args(argv)

    paths = [args.config, *args.overlay]
    chunks = []
    for p in paths:
        if not p.exists():
            print(f"ERROR: File not found: {p}", file=sys.stderr)
            return 2
        chunks.append(p.read_text(encoding="utf-8", errors="replace"))

    res = lint_acls("\n".join(chunks), target_label=" + ".join(str(p) for p in paths))
    print(format_terminal(res))

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(format_markdown(res), encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(asdict(res), indent=2), encoding="utf-8")

    if args.fail_on:
        min_rank = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK.get(f.severity, 0) >= min_rank for f in res.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
